"""Lectura de marcadores de canales al arrancar (la escritura va por el escritor)."""

from __future__ import annotations

import sqlite3

from tangie.storage.db import DEFAULT_QUERY_SECONDS, query_budget


def load_bookmarks(
    conn: sqlite3.Connection, *, budget_seconds: float = DEFAULT_QUERY_SECONDS
) -> dict[str, str]:
    """Devuelve ``{canal: bookmark_xml}``. Las escrituras son ``BookmarkRecord`` vía el escritor."""
    with query_budget(conn, budget_seconds):
        rows = conn.execute("SELECT channel, bookmark_xml FROM bookmarks").fetchall()
    return {str(channel): str(xml) for channel, xml in rows}
