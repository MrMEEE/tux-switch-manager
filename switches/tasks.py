from datetime import timedelta
import logging
import socket
from types import SimpleNamespace
import uuid

from celery import shared_task
from django.db import transaction
from django.db.models import Q
from django.utils import timezone

from .models import ConfigChange, ConfigRevision, DiscoveryRun, Job, Switch
from .permissions import can_access
from .discovery import probe_candidate
from .drivers.base import DriverError, PartialApply
from .profiles import annotate, resolve
from .services import ACTION_ROLES, action_role, notify_live, notify_switch, publish_job, record_revision, validate_network

logger = logging.getLogger(__name__)


@shared_task
def check_switches_online():
    for switch_id in Switch.objects.filter(active=True).values_list("pk", flat=True):
        check_switch_online.apply_async(args=[switch_id], expires=120)


@shared_task(time_limit=15)
def check_switch_online(switch_id):
    device = Switch.objects.filter(pk=switch_id, active=True).values("address", "port").first()
    if device is None:
        return
    try:
        with socket.create_connection((device["address"], device["port"]), timeout=3):
            reachable = True
    except OSError:
        reachable = False
    updated = Switch.objects.filter(pk=switch_id, active=True, **device).update(
        reachable=reachable, last_checked=timezone.now(),
    )
    if updated:
        notify_switch(switch_id)


def get_driver(device):
    from .drivers.registry import get_driver as factory

    return factory(device)


def acquire_switch(switch_id):
    token = uuid.uuid4()
    acquired = Switch.objects.filter(pk=switch_id).filter(
        Q(operation_token__isnull=True) | Q(locked_until__lt=timezone.now())
    ).update(operation_token=token, locked_until=timezone.now() + timedelta(seconds=900))
    return token if acquired else None


def synchronize(switch, driver, source="poll", user=None):
    driver.report_progress("Reading committed configuration.")
    config = driver.get_config()
    driver.report_progress("Collecting device snapshot and monitoring sections. This may take several seconds.")
    snapshot = driver.snapshot()
    driver.report_progress("Reading device identity.")
    facts = driver.get_facts()
    if switch.snmp_enabled:
        from .snmp import poll_interfaces

        driver.report_progress("Collecting read-only SNMP telemetry.")
        try:
            snapshot["snmp_interfaces"] = poll_interfaces(switch)
        except Exception:
            snapshot["snmp_error"] = "SNMP polling failed; SSH telemetry remains available."
    driver.report_progress("Saving synchronized configuration and telemetry.")
    with transaction.atomic():
        record_revision(switch, config, source, user, structured_config=(
            snapshot.get("config_xml", "") if snapshot.get("config") == config else ""
        ))
        Switch.objects.filter(pk=switch.pk).update(
            snapshot=snapshot, model=facts.get("model", switch.model), status="online",
            last_synced=timezone.now(), last_error="",
        )
    return "Switch synchronized."


def job_progress(job_id, message):
    try:
        if Job.objects.filter(pk=job_id, status="running").update(output=f"In progress: {message}"):
            notify_live("job")
    except Exception as error:
        # Progress persistence must never interrupt a device transaction.
        logger.warning("Could not update progress for job %s (%s).", job_id, type(error).__name__)


@shared_task
def execute_job(job_id):
    if not Job.objects.filter(pk=job_id, status="queued").update(
        status="running", started_at=timezone.now(), output="In progress: checking access and acquiring the device lock.",
    ):
        return
    job = Job.objects.select_related("switch", "created_by").get(pk=job_id)
    notify_live("job")
    switch = job.switch
    token = None
    change = None
    driver = None
    try:
        if job.action not in ACTION_ROLES or not switch.active:
            raise DriverError("Operation is no longer available. No connection to the switch was attempted.")
        if job.created_by is None:
            if job.action != "sync":
                raise DriverError("Operation has no authorized user. No connection to the switch was attempted.")
        elif not can_access(job.created_by, switch, action_role(job.action, job.payload)):
            raise DriverError("Permission was revoked before operation execution. No connection to the switch was attempted.")
        token = acquire_switch(switch.pk)
        if token is None:
            raise DriverError(
                "This switch is busy with another operation (possibly automatic synchronization). "
                "No connection to the switch was attempted and no configuration was applied by this job. "
                "Wait for the running job to finish, then submit again."
            )
        job_progress(job.pk, "Connecting to the switch.")
        driver = get_driver(switch)
        driver.progress_callback = lambda message: job_progress(job.pk, message)
        with driver:
            job_progress(job.pk, "Connected. Executing the requested operation.")
            if job.action in {"https_enable", "https_use"}:
                from .https_setup import execute_https
                output = execute_https(switch, driver, job)
            elif job.action == "sync" and token is not None:
                output = synchronize(switch, driver)
            elif job.action == "verify":
                from .verification import verify_outcome
                output = verify_outcome(switch, driver, job)
            elif job.action == "reverse_external":
                from .drift import reverse_outcome
                output = reverse_outcome(switch, driver, job)
            elif job.action == "monitor":
                output = driver.monitor(job.payload["section"])
            elif job.action == "command":
                output = driver.run_command(job.payload["command"])
            elif job.action in ("ping", "traceroute", "reboot"):
                if job.action == "ping" and "count" in job.payload:
                    output = driver.diagnostic(job.action, job.payload.get("target", ""), count=job.payload["count"])
                else:
                    output = driver.diagnostic(job.action, job.payload.get("target", ""))
            elif job.action in ("preview", "apply"):
                ids = job.payload.get("change_ids", [job.payload.get("change_id")])
                if not driver.combined_changes and len(ids) != 1:
                    raise DriverError("This profile has no combined transaction. Commit one staged item at a time.")
                changes = list(ConfigChange.objects.filter(pk__in=ids, switch=switch).order_by("pk"))
                if not changes or len(changes) != len(ids) or any(item.status != f"{job.action}ing" for item in changes):
                    raise ValueError("Change is no longer available.")
                change = changes[0]
                if any(item.base_revision_id != change.base_revision_id for item in changes):
                    raise ValueError("Combined changes must share one baseline.")
                commands = [line for item in changes for line in item.commands.splitlines()]
                if job.action == "preview":
                    job_progress(job.pk, "Checking the synchronized baseline before preview.")
                    if driver.get_config() != change.base_revision.config:
                        raise ValueError("Configuration changed. Synchronize and stage a new change.")
                    output = driver.preview(commands)
                    ConfigChange.objects.filter(pk__in=ids).update(status="pending")
                else:
                    if switch.external_change:
                        raise DriverError("External configuration changes require review before applying staged changes.")
                    job_progress(job.pk, "Validating and applying configuration. Waiting for device acknowledgement; do not retry.")
                    output = driver.apply(commands, expected_config=change.base_revision.config)
                    job_progress(job.pk, "The switch acknowledged the configuration write. Reading back committed configuration.")
                    ConfigChange.objects.filter(pk__in=ids).update(status="committed")
                    # Persist the new revision even if subsequent telemetry collection fails.
                    record_revision(switch, driver.get_config(), "commit", job.created_by)
                    synchronize(switch, driver, "poll", job.created_by)
            elif job.action == "restore":
                if switch.external_change:
                    raise DriverError("External configuration changes require review before restoring.")
                revision = ConfigRevision.objects.get(pk=job.payload["revision_id"], switch=switch)
                baseline = ConfigRevision.objects.get(pk=job.payload["base_id"], switch=switch)
                job_progress(job.pk, "Restoring configuration and waiting for device acknowledgement; do not retry.")
                output = driver.restore(revision.config, expected_config=baseline.config)
                record_revision(switch, driver.get_config(), "restore", job.created_by)
                synchronize(switch, driver, "poll", job.created_by)
        job.status = "success"
        job.output = output
    except Exception as error:
        job.status = "failed"
        job.output = str(error) if isinstance(error, DriverError) else (
            "Operation failed or access was revoked. Check connectivity, credentials, trusted host keys "
            "and driver support. Synchronize before retrying: a remote commit may already have succeeded."
        )
        Switch.objects.filter(pk=switch.pk).update(last_error="An operation failed; check job history.")
        if job.action == "sync" and token is not None:
            Switch.objects.filter(pk=switch.pk).update(status="offline")
        if job.action in ("preview", "apply"):
            ConfigChange.objects.filter(
                pk__in=job.payload.get("change_ids", [job.payload.get("change_id")]), switch=switch, status=f"{job.action}ing"
            ).update(status="uncertain" if isinstance(error, PartialApply) else "pending")
        if job.action == "reverse_external":
            from .models import ExternalChange
            ExternalChange.objects.filter(pk=job.payload.get("external_id"), status="reversing").update(status="pending")
        logger.warning("Switch job %s failed (%s).", job.pk, type(error).__name__)
    finally:
        diagnostics = getattr(driver, "transaction_diagnostics", None)
        if job.action in {"preview", "apply", "restore", "reverse_external"} and isinstance(diagnostics, list) and diagnostics:
            job.output += "\n\nNETCONF transaction diagnostics (configuration values omitted):\n" + "\n".join(diagnostics)
        job.completed_at = timezone.now()
        job.save(update_fields=["status", "output", "completed_at"])
        if token is not None:
            Switch.objects.filter(pk=switch.pk, operation_token=token).update(
                operation_token=None, locked_until=None,
            )
        notify_switch(switch.pk)


@shared_task
def poll_switches():
    stale_syncs = Job.objects.filter(
        action="sync", created_by__isnull=True, status="queued",
        created_at__lt=timezone.now() - timedelta(seconds=900),
    )
    for job_id, switch_id in stale_syncs.values_list("pk", "switch_id"):
        if stale_syncs.filter(pk=job_id).update(
            status="failed", completed_at=timezone.now(),
            output="Automatic synchronization expired in the queue before execution. Check the worker and broker.",
        ):
            notify_switch(switch_id)
    for expired in Job.objects.filter(
        status="running", started_at__lt=timezone.now() - timedelta(seconds=900),
    ):
        expired.status = "failed"
        expired.output = "Worker operation timed out. Synchronize before retrying any configuration change."
        expired.completed_at = timezone.now()
        expired.save(update_fields=["status", "output", "completed_at"])
        if expired.action in ("preview", "apply"):
            ConfigChange.objects.filter(
                pk__in=expired.payload.get("change_ids", [expired.payload.get("change_id")]), switch_id=expired.switch_id,
                status=f"{expired.action}ing",
            ).update(status="uncertain" if expired.action == "apply" else "pending")
        if expired.action == "reverse_external":
            from .models import ExternalChange
            ExternalChange.objects.filter(pk=expired.payload.get("external_id"), status="reversing").update(status="uncertain")
        notify_switch(expired.switch_id)
    for switch in Switch.objects.filter(active=True, monitoring_enabled=True).defer("snapshot"):
        with transaction.atomic():
            switch = Switch.objects.select_for_update().defer("snapshot").filter(pk=switch.pk, active=True, monitoring_enabled=True).first()
            if switch is None or switch.jobs.filter(status__in=["queued", "running"]).exists():
                continue
            job = Job.objects.create(switch=switch, action="sync")
            transaction.on_commit(lambda job_id=job.pk: publish_job(job_id))


@shared_task(time_limit=21600)
def discover_switches(run_id):
    if not DiscoveryRun.objects.filter(pk=run_id, status="queued").update(status="running"):
        return
    notify_live("discovery")
    run = DiscoveryRun.objects.select_related("created_by").get(pk=run_id)
    results = []
    run.error = ""
    try:
        if run.created_by is None or not run.created_by.is_active or not run.created_by.has_perm("switches.discover_switches"):
            raise ValueError("Discovery permission was revoked.")
        network = validate_network(run.network)
        for scanned, address in enumerate(network.hosts(), start=1):
            run.scanned = scanned
            if not run.credential_id and not run.credential_env:
                if Switch.objects.filter(address=str(address)).exists():
                    DiscoveryRun.objects.filter(pk=run.pk).update(results=results, scanned=scanned)
                    notify_live("discovery")
                    continue
                candidate = probe_candidate(str(address), run.port)
                if candidate:
                    results.append(annotate(candidate))
                DiscoveryRun.objects.filter(pk=run.pk).update(results=results, scanned=scanned)
                notify_live("discovery")
                continue
            existing = Switch.objects.filter(address=str(address)).first()
            if existing is not None:
                # Discovery must never overwrite an existing switch's credentials or access.
                DiscoveryRun.objects.filter(pk=run.pk).update(scanned=scanned)
                notify_live("discovery")
                continue
            slug, port = run.driver, run.port
            if slug == "auto":
                candidate = probe_candidate(str(address), run.port)
                if not candidate:
                    DiscoveryRun.objects.filter(pk=run.pk).update(scanned=scanned)
                    continue
                candidate = annotate(candidate)
                if not candidate["profile"]:
                    results.append(candidate)
                    DiscoveryRun.objects.filter(pk=run.pk).update(results=results, scanned=scanned)
                    notify_live("discovery")
                    continue
                slug, port = resolve(candidate)
            device = SimpleNamespace(
                address=str(address), driver=slug, port=port, username=run.username,
                credential_env=run.credential_env, model="",
                credential=run.credential,
            )
            try:
                with get_driver(device) as driver:
                    facts = driver.get_facts()
                    config = driver.get_config()
                with transaction.atomic():
                    switch, created = Switch.objects.get_or_create(
                        address=str(address),
                        defaults={
                            "name": str(facts.get("hostname", address))[:100],
                            "model": str(facts.get("model", ""))[:100],
                            "driver": slug, "port": port, "username": run.username,
                            "credential_env": run.credential_env,
                            "credential": run.credential,
                        },
                    )
                    if created:
                        record_revision(switch, config, "discovery", run.created_by)
                        from .models import SwitchAccess

                        SwitchAccess.objects.create(switch=switch, user=run.created_by, role="admin")
                results.append({"address": str(address), "switch_id": switch.pk, "status": "found",
                                "profile": slug, "verified": True})
            except DriverError as error:
                logger.warning("Discovery verification failed for run %s: %s", run.pk, error)
                results.append({
                    "address": str(address), "status": "unreachable or unsupported",
                    "error": str(error),
                })
            except Exception as error:
                logger.error("Unexpected discovery verification failure for run %s (%s).", run.pk, type(error).__name__)
                results.append({
                    "address": str(address), "status": "unreachable or unsupported",
                    "error": "Unexpected verification failure. Check the worker logs.",
                })
            DiscoveryRun.objects.filter(pk=run.pk).update(results=results, scanned=scanned)
            notify_live("discovery")
        run.status = "success"
    except Exception:
        run.status = "failed"
        run.error = "Discovery could not complete. Check scanning permission, network input and worker logs."
    finally:
        run.results = results
        run.save(update_fields=["status", "results", "error", "scanned"])
