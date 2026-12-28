# OKD / OpenShift

The template deploys one web, worker and scheduler process, PostgreSQL 16 and
Valkey. All three runtime images are built with S2I on UBI 10. PostgreSQL and
Valkey have UBI 10 Docker-strategy bootstrap builders because their server
packages are not provided by the Python S2I image. The Valkey builder compiles a
SHA-256-pinned upstream release because UBI's public repositories do not include
the Valkey package. The S2I builds run after the corresponding builder image is available. The app S2I build installs the
project requirements and the OpenShift-only PostgreSQL driver.

The app and Valkey use persistent authenticated connections; Valkey has an
append-only volume. PostgreSQL and Valkey each have their own PVC and are
restricted to application pods by a NetworkPolicy. Use storage suitable for
PostgreSQL and its durability requirements. A backup of both the database
volume and `switch-manager-runtime` Secret is essential: the encryption key is
required to read stored configurations and credentials. Protect backups and
keep them off-cluster. Volumes are not backups.

All components use arbitrary non-root UIDs and the restricted SCC. The web
Route terminates TLS at the OpenShift router and supports WebSockets; install a
trusted ingress certificate for the selected hostname. The deployment has one
web replica and uses `Recreate` to avoid concurrent migration and scheduler
instances. Do not scale beat above one. The template creates worker and beat
with zero replicas so an existing instance can be migrated safely.

Automatic synchronization jobs that remain queued for 15 minutes are marked
failed so the scheduler can try again. User-initiated jobs are not retried
automatically. If jobs remain queued, check the worker and Valkey health.

## Install

Publish the repository and select the intended commit or branch. Never upload
local configuration, databases, keys, or credentials as build inputs. The
included ignore files exclude local runtime data, but review any additional
untracked files before a binary build.

```sh
oc new-project tux-switch-manager
oc process --local -f deploy/openshift/stack.yaml \
  -p HOST=tux-switch-manager.apps.example.com \
  -p STORAGE_CLASS=nfs-backup \
  -p SOURCE_REPOSITORY_REF=main | oc create -f -
```

Run this **only once**. Reprocessing the template generates new database and
broker passwords; replacing Secrets on an existing installation can make its
data inaccessible. Create `switch-manager-runtime` with `DJANGO_SECRET_KEY`
and a valid Fernet `CONFIG_ENCRYPTION_KEY`, and any `SWITCH_CREDENTIAL_*`,
`SWITCH_POLL_SECONDS`, or `DISCOVERY_NETWORKS` settings needed by your
installation. Create `switch-manager-trusted-hosts` with a `known_hosts` file,
even if empty. Use secret files or a secret manager, not command-line literals,
and protect those secrets. An existing installation's original encryption key
must accompany its database.

```sh
oc create secret generic switch-manager-runtime --from-env-file=/secure/path/runtime.env
oc create secret generic switch-manager-trusted-hosts --from-file=known_hosts=/secure/path/known_hosts
oc start-build switch-manager-app
oc start-build switch-manager-database-builder
oc start-build switch-manager-redis-builder
oc get builds -w
oc rollout status deployment/database --timeout=15m
oc rollout status deployment/redis --timeout=15m
oc rollout status deployment/web --timeout=15m
```

The app runs Django migrations at web startup. For a fresh installation create
a superuser with `oc exec deploy/web -- python manage.py createsuperuser`.
After restoring data and verifying there is no other active installation:

```sh
oc scale deployment/worker deployment/beat --replicas=1
oc rollout status deployment/worker
oc rollout status deployment/beat
```

## Moving an existing installation

Stop new local requests and wait for every running and queued job to finish.
Shut down the local scheduler, worker and web server before taking a consistent
SQLite backup. Do not run both schedulers against the same switches. Copy the
original encryption key, referenced environment credentials, trusted host
keys, and configured polling/discovery settings to the OpenShift Secrets.

On the local host, use SQLite's backup API to create a private backup file.
Transfer it to a private temporary path in the web pod via `oc exec -i`, then
run `python -m deploy.openshift.import_sqlite /tmp/backup.sqlite3` there. The
import requires an empty destination with identical migrations and table
schemas; it copies the encrypted values as-is, preserves primary keys, checks
row counts and adjusts PostgreSQL sequences in one transaction. It refuses to
overwrite an installation containing users or switch data. Verify counts,
login, credentials and trusted keys before starting the worker and scheduler.
Remove the temporary backup from the pod and keep a protected offline backup.
If the source has any uncertain or active jobs, reconcile them before moving.

For ongoing builds, `oc start-build switch-manager-app` builds the configured
Git ref. Rebuild a bootstrap builder when its Dockerfile changes; its image
change triggers the associated S2I runtime build. ImageStream updates roll out
only the matching component. Review active switch operations before rebuilding
or restarting workers; never automatically retry an uncertain device write.
