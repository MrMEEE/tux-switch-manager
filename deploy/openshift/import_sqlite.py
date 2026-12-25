"""Import a stopped installation's SQLite backup into an empty PostgreSQL database."""
import os
import sqlite3
import sys

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "tux_switch.openshift_settings")

import django

django.setup()

from django.db import connection, transaction
from psycopg import sql


def main(path):
    source = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        source_tables = {
            row[0] for row in source.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
            )
        }
        source_migrations = set(source.execute("SELECT app, name FROM django_migrations"))
        for table, states in (
            ("switches_job", ("queued", "running")),
            ("switches_configchange", ("previewing", "applying")),
            ("switches_externalchange", ("reversing",)),
        ):
            placeholders = ", ".join("?" for _ in states)
            if source.execute(f'SELECT EXISTS(SELECT 1 FROM "{table}" WHERE status IN ({placeholders}))', states).fetchone()[0]:
                raise RuntimeError(f"Unfinished operations in {table}; reconcile them before importing.")
        with transaction.atomic(), connection.cursor() as target:
            target.execute("SELECT app, name FROM django_migrations")
            if source_migrations != set(target.fetchall()):
                raise RuntimeError("SQLite and PostgreSQL migrations differ; import stopped.")
            target.execute(
                "SELECT table_name FROM information_schema.tables "
                "WHERE table_schema = current_schema() AND table_type = 'BASE TABLE'"
            )
            target_tables = {row[0] for row in target.fetchall()}
            if source_tables != target_tables:
                raise RuntimeError("SQLite and PostgreSQL table sets differ; import stopped.")
            tables = sorted(source_tables - {"django_migrations"})
            for table in set(tables) - {"django_content_type", "auth_permission"}:
                target.execute(sql.SQL("SELECT EXISTS(SELECT 1 FROM {})").format(sql.Identifier(table)))
                if target.fetchone()[0]:
                    raise RuntimeError("The destination is not empty; import stopped.")
            target.execute(sql.SQL("TRUNCATE {} RESTART IDENTITY CASCADE").format(
                sql.SQL(", ").join(map(sql.Identifier, tables))
            ))
            target.execute("SET CONSTRAINTS ALL DEFERRED")
            total = 0
            for table in tables:
                source_columns = [row[1] for row in source.execute(
                    'PRAGMA table_info("' + table.replace('"', '""') + '")'
                )]
                target.execute(
                    "SELECT column_name, data_type FROM information_schema.columns "
                    "WHERE table_schema = current_schema() AND table_name = %s",
                    [table],
                )
                target_columns = dict(target.fetchall())
                if set(source_columns) != set(target_columns):
                    raise RuntimeError(f"Column mismatch in {table}; import stopped.")
                columns = sql.SQL(", ").join(map(sql.Identifier, source_columns))
                placeholders = sql.SQL(", ").join(
                    sql.SQL("%s::jsonb") if target_columns[column] == "jsonb" else sql.Placeholder()
                    for column in source_columns
                )
                insert = sql.SQL("INSERT INTO {} ({}) VALUES ({})").format(
                    sql.Identifier(table), columns, placeholders
                )
                query = 'SELECT ' + ', '.join('"' + name.replace('"', '""') + '"' for name in source_columns)
                query += ' FROM "' + table.replace('"', '""') + '"'
                rows = source.execute(query)
                count = 0
                while batch := rows.fetchmany(500):
                    converted = [
                        tuple(bool(value) if value is not None and target_columns[column] == "boolean" else value
                              for column, value in zip(source_columns, row))
                        for row in batch
                    ]
                    target.executemany(insert, converted)
                    count += len(batch)
                target.execute(sql.SQL("SELECT count(*) FROM {}").format(sql.Identifier(table)))
                if target.fetchone()[0] != count:
                    raise RuntimeError(f"Row count mismatch in {table}; import stopped.")
                if "id" in source_columns:
                    target.execute("SELECT pg_get_serial_sequence(%s, 'id')", [table])
                    sequence = target.fetchone()[0]
                    if sequence:
                        target.execute(
                            sql.SQL("SELECT setval(%s, COALESCE(MAX(id), 1), MAX(id) IS NOT NULL) FROM {}")
                            .format(sql.Identifier(table)), [sequence]
                        )
                total += count
            print(f"Imported {total} rows across {len(tables)} tables.")
    finally:
        source.close()


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("Usage: import_sqlite.py /path/to/backup.sqlite3")
    main(sys.argv[1])
