from __future__ import annotations

import sqlite3
import tempfile
from contextlib import closing
from pathlib import Path

from .. import codec as c
from ..collections import staff
from . import checkpoint, safeio


def verify_objects(desk, vault, actor, reference, expected, *, after, limit):
    staff.require(desk, actor, "curator")
    with safeio.open_root(reference.parent) as folder:
        saved = safeio.read_at(folder, reference.name, max_size=checkpoint.MAX_INDEX, private=True)
    c.required(expected == saved.digest, "checkpoint_integrity", "无法确认要对照的索引副本")
    with tempfile.TemporaryDirectory(prefix="conservault-compare-") as temporary:
        data = Path(temporary) / "saved.sqlite"
        data.write_bytes(saved.bytes_)
        with closing(sqlite3.connect(data.as_uri() + "?mode=ro", uri=True)) as archived:
            archived.execute("PRAGMA trusted_schema=OFF")
            archived.execute("PRAGMA query_only=ON")
            scope = checkpoint.verify_db(archived)
            snapshot = archived.execute("SELECT digest,length,held,restricted FROM blob WHERE digest>? "
                                        "ORDER BY digest LIMIT ?", (after, limit+1)).fetchall()
            rows = []
            for prior in snapshot[:limit]:
                info = desk.row("SELECT length,held,restricted FROM blob WHERE digest=?", (prior["digest"],))
                rows.append(compare_one(prior, info, vault))
            return {
                "checkpoint": saved.digest, "matched_as_of": scope["audit_through"],
                "objects": rows, "next": rows[-1]["digest"] if len(snapshot)>limit else None,
            }


def compare_one(prior, info, vault):
    descriptor = {"digest": prior["digest"], "previously_held": bool(prior["held"]),
                  "previously_restricted": bool(prior["restricted"])}
    if info is None:
        return {**descriptor, "state": "not_in_current_catalog"}
    if info["length"] != prior["length"]:
        return {**descriptor, "state": "catalog_size_conflict"}
    try:
        vault.check_blob(prior["digest"], prior["length"])
    except c.Error as error:
        if error.code != "blob_integrity":
            raise
        result = {"state": "file_missing_or_changed"}
    else:
        result = {"state": "verified"}
    return {**descriptor, **result,
            "currently_held": bool(info["held"]), "currently_restricted": bool(info["restricted"])}
