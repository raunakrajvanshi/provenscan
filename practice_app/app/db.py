"""Database access and reset."""

import sys
from collections.abc import Generator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import psycopg
from psycopg import sql
from psycopg.rows import dict_row

from practice_app.app import seed as seed_data
from practice_app.app.settings import UNUSABLE_MARKER, Settings

Connection = psycopg.Connection[dict[str, Any]]
_SCHEMA = Path(__file__).with_name("schema.sql")


@contextmanager
def connect(dsn: str) -> Generator[Connection]:
    with Connection.connect(
        dsn, row_factory=dict_row, connect_timeout=5, options="-c statement_timeout=5000"
    ) as conn:
        yield conn


def reset(dsn: str, seed: int) -> None:
    """Restore the original data in one transaction, so a failure never leaves half a reset."""
    with connect(dsn) as conn:
        conn.execute(_SCHEMA.read_bytes())
        for table, (columns, table_rows) in seed_data.rows(seed).items():
            names = [sql.Identifier(c.strip()) for c in columns.split(",")]
            query = sql.SQL("INSERT INTO {} ({}) VALUES ({})").format(
                sql.Identifier(table),
                sql.SQL(", ").join(names),
                sql.SQL(", ").join(sql.Placeholder() for _ in names),
            )
            with conn.cursor() as cursor:
                cursor.executemany(query, table_rows)


def reset_or_mark_unusable(settings: Settings) -> None:
    """Block the app if a reset fails, so nobody evaluates against dirty data."""
    UNUSABLE_MARKER.touch()
    reset(settings.dsn, settings.flaws.seed)
    UNUSABLE_MARKER.unlink()


if __name__ == "__main__":
    try:
        reset_or_mark_unusable(Settings.from_env())
    except Exception as error:  # noqa: BLE001 - report any failure and leave the marker in place
        sys.exit(f"Reset failed. The app now refuses requests. Cause: {error}")
    print("Reset complete")
