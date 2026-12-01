from __future__ import annotations

import hashlib
import os
import sqlite3
import tempfile
import time
from itertools import groupby
from contextlib import closing
from pathlib import Path

from .. import codec as c
from ..collections import staff
from ..registry import VERSION
from . import manifest, safeio

TABLES = ("item", "staff", "blob", "revision", "material", "packet", "export", "condition",
          "audit", "handoff", "tray", "scrub", "scrub_member")
MAX_INDEX = 128 * 1024 * 1024


def verify_manifests(db):
    query = (
        "SELECT r.item,r.number,r.parent,r.identity,r.reason,r.fingerprint,m.path,"
        "m.classification,m.digest,m.derived_from,m.display,b.length "
        "FROM revision r LEFT JOIN material m ON m.item=r.item AND m.revision=r.number "
        "LEFT JOIN blob b ON b.digest=m.digest ORDER BY r.item,r.number,m.path"
    )
    for _revision, group in groupby(db.execute(query), key=lambda row: (row["item"], row["number"])):
        rows = list(group)
        version = rows[0]
        statement = {
            "format": manifest.FORMAT, "item": version["item"], "parent": version["parent"],
            "submission": version["identity"], "reason": version["reason"],
            "files": [{key: row[key] for key in ("path","classification","digest","derived_from","display","length")}
                      for row in rows if row["path"] is not None],
        }
        try:
            normalized = manifest.declaration(statement)
        except c.Error as error:
            raise c.Error("checkpoint_integrity", "历史清单结构无效", item=version["item"],
                          version=version["number"]) from error
        c.required(c.checksum(normalized) == version["fingerprint"],
                   "checkpoint_integrity", "历史清单的内容与封存指纹不符",
                   item=version["item"], version=version["number"])


def verify_history_bindings(db):
    item = db.execute(
        "SELECT id FROM export WHERE state='ready' AND (digest IS NULL OR completed_at IS NULL) LIMIT 1",
    ).fetchone()
    c.required(item is None, "checkpoint_integrity", "已就绪交付缺少完成记录")
    item = db.execute(
        "SELECT h.id FROM handoff h JOIN export e ON h.export=e.id "
        "WHERE h.completed IS NOT NULL AND h.digest IS NOT e.digest LIMIT 1",
    ).fetchone()
    c.required(item is None, "checkpoint_integrity", "完成的移交引用不同交付指纹")
    item = db.execute(
        "SELECT m.digest FROM material m JOIN blob b USING(digest) "
        "WHERE m.classification<>'preview' AND b.restricted=0 LIMIT 1",
    ).fetchone()
    c.required(item is None, "checkpoint_integrity", "原件引用缺少内容受限状态")


def verify_db(db):
    db.row_factory = sqlite3.Row
    c.required(db.execute("PRAGMA user_version").fetchone()[0] == VERSION,
               "checkpoint_format", "索引副本版本不符")
    errors = [row[0] for row in db.execute("PRAGMA quick_check")]
    c.required(errors == ["ok"], "checkpoint_integrity", "副本 SQLite 结构有偏差")
    c.required(db.execute("PRAGMA foreign_key_check").fetchone() is None,
               "checkpoint_integrity", "副本存在断开的引用")
    refs = db.execute(
        "SELECT i.code FROM item i LEFT JOIN revision r ON i.code=r.item GROUP BY i.code "
        "HAVING i.head<>coalesce(max(r.number),0) OR i.head<>count(r.number) LIMIT 1",
    ).fetchone()
    c.required(refs is None, "checkpoint_integrity", "封存版本链发生断裂")
    refs = db.execute(
        "SELECT r.item FROM revision r WHERE r.parent<>r.number-1 LIMIT 1",
    ).fetchone()
    c.required(refs is None, "checkpoint_integrity", "封存版本来源记录不符")
    refs = db.execute(
        "SELECT b.digest FROM blob b LEFT JOIN condition c ON b.digest=c.digest AND c.state='open' "
        "WHERE b.held<>(c.id IS NOT NULL) LIMIT 1",
    ).fetchone()
    c.required(refs is None, "checkpoint_integrity", "隔离状态与复核索引不符")
    verify_history_bindings(db)
    verify_manifests(db)
    counts = {table: db.execute(f"SELECT count(*) FROM {table}").fetchone()[0] for table in TABLES}
    last = db.execute("SELECT coalesce(max(id),0) FROM audit").fetchone()[0]
    timestamp = db.execute("SELECT tick FROM clock WHERE id=1").fetchone()[0]
    return {"version": VERSION, "counts": counts, "audit_through": last, "clock_floor": timestamp}


def verify_bytes(value):
    with tempfile.TemporaryDirectory(prefix="conservault-inspect-") as scratch:
        filename = Path(scratch) / "readonly.sqlite"
        filename.write_bytes(value)
        with closing(sqlite3.connect(filename.as_uri() + "?mode=ro", uri=True)) as db:
            db.execute("PRAGMA trusted_schema=OFF")
            db.execute("PRAGMA query_only=ON")
            return verify_db(db)


def backup(registry, output, actor, now):
    output = Path(os.path.abspath(output))
    c.required(not output.is_relative_to(Path(os.path.abspath(registry.root))),
               "checkpoint_path", "索引副本须写到仓库外")
    with registry.transaction(now, writable=False) as desk:
        staff.require(desk, actor, "curator")
        started = time.monotonic()
        def bounded(_code, _remaining, _total):
            if time.monotonic() - started > 35:
                raise c.Error("checkpoint_timeout", "制作索引副本超过时限")
        with tempfile.TemporaryDirectory(prefix="conservault-save-") as scratch:
            template = Path(scratch) / "checkpoint.sqlite"
            with closing(sqlite3.connect(template)) as destination:
                desk.db.backup(destination, pages=64, progress=bounded, sleep=0.05)
                destination.execute("PRAGMA journal_mode=DELETE")
                review = verify_db(destination)
            with template.open("rb") as stream:
                content = stream.read(MAX_INDEX + 1)
    c.required(len(content) <= MAX_INDEX, "checkpoint_size", "索引副本超出容量限制")
    with safeio.open_root(output.parent, private=True) as folder:
        try:
            safeio.install_bytes(folder, output.name, content)
        except FileExistsError:
            raise c.Error("checkpoint_exists", "副本目标文件已存在") from None
    return {**review, "sha256": hashlib.sha256(content).hexdigest(), "length": len(content)}


def inspect(path, expected: str | None):
    with safeio.open_root(path.parent) as folder:
        data = safeio.read_at(folder, path.name, max_size=MAX_INDEX, private=True)
    if expected is not None:
        c.required(expected == data.digest, "checkpoint_integrity", "索引副本与外部封存指纹不符")
    return {**verify_bytes(data.bytes_), "sha256": data.digest, "length": data.size}


def workload(tx, vault, actor, *, after, limit):
    staff.require(tx, actor, "curator")
    refs = tx.list("SELECT digest,length,held FROM blob WHERE digest>? ORDER BY digest LIMIT ?", (after, limit+1))
    inventory = []
    for item in refs[:limit]:
        try:
            vault.check_blob(item["digest"], item["length"])
        except c.Error as error:
            if error.code != "blob_integrity":
                raise
            state = "missing_or_changed"
        else:
            state = "held" if item["held"] else "verified"
        inventory.append({"digest": item["digest"], "size": item["length"], "state": state})
    return {"objects": inventory, "next": inventory[-1]["digest"] if len(refs) > limit else None}
