"""Enroll one R4-owned client in the local Komari SQLite database.

The install guide does not serve the agent or admin APIs. Komari creates
the clients table before that guide. Run as the panel user, never the
manager, and keep this operation independent of the administrator account.
"""

import contextlib
import json
import os
from pathlib import Path
import secrets
import sqlite3
import sys
import uuid


def enroll(folder, node_id, name):
    if str(uuid.UUID(node_id, version=4)) != node_id or not 1 <= len(name) <= 100:
        raise ValueError("Invalid local monitor identity")
    data = folder / "data"
    path = data / "komari.db"
    for item in (folder, data, path):
        info = item.lstat()
        if item.is_symlink() or info.st_uid != os.geteuid() or info.st_mode & 0o022:
            raise ValueError("Untrusted Komari data path")
    if not path.is_file() or path.stat().st_nlink != 1:
        raise ValueError("Missing Komari database")
    # mode=rw never creates a database. Parameterized SQL and a single
    # writer transaction handle concurrent changes made through the panel.
    with contextlib.closing(sqlite3.connect(path.absolute().as_uri() + "?mode=rw",
                                           uri=True, timeout=5)) as db, db:
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("BEGIN IMMEDIATE")
        columns = {row[1]: row for row in db.execute("PRAGMA table_info(clients)")}
        if (not {"uuid", "token", "name", "hidden", "created_at", "updated_at"} <= columns.keys()
                or columns["uuid"][5] != 1 or not columns["token"][3]
                or db.execute("SELECT 1 FROM sqlite_master WHERE tbl_name='clients' "
                              "AND type IN ('view','trigger')").fetchone()):
            raise ValueError("Unknown Komari client schema")
        # Identity comes only from R4's private manifest, never a hostname
        # or display name. Preserve renames, visibility and panel token changes.
        existing = db.execute("SELECT token FROM clients WHERE uuid=?", (node_id,)).fetchone()
        if existing:
            return existing[0]
        if db.execute("SELECT 1 FROM clients WHERE name=?", (name,)).fetchone():
            raise ValueError("Unmanaged client with the requested name")
        token = secrets.token_hex(16)
        db.execute("INSERT INTO clients (uuid, token, name, hidden, created_at, updated_at) "
                   "VALUES (?, ?, ?, 1, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)", (node_id, token, name))
        return token


if __name__ == "__main__":
    os.umask(0o077)
    if os.geteuid() == 0:
        sys.exit(2)
    try:
        request = json.load(sys.stdin)
        result = enroll(Path.cwd(), request["id"], request["name"])
        sys.stdout.write(result)
    except (OSError, KeyError, TypeError, ValueError, sqlite3.Error):
        sys.exit(1)
