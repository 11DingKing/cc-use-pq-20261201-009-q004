from __future__ import annotations

import os
from pathlib import Path

from .. import codec as c
from ..files import safeio
from ..files.vault import PACKET_LIMIT
from ..registry import audit
from . import staff, transfers


def destination(vault, raw):
    folder = Path(os.path.abspath(raw))
    managed = Path(os.path.abspath(vault.root))
    c.required(not folder.is_relative_to(managed), "unsafe_output", "交付目录须独立于私有保管仓")
    return folder


def identity(desc: int):
    result = os.fstat(desc)
    return str(result.st_dev), str(result.st_ino)


def record(desk, selector):
    existing = desk.row("SELECT * FROM handoff WHERE id=?", (c.identifier(selector),))
    if existing is None:
        raise c.Error("handoff_missing", "找不到已登记的交付尝试")
    return existing


def reserve(desk, vault, actor, selector, export_id, raw):
    entry = transfers.lookup(desk, export_id)
    transfers.check_access(desk, actor, entry)
    c.required(entry["state"] == "ready", "not_ready", "交付包还未核验完成")
    with safeio.open_root(destination(vault, raw), private=True) as folder:
        device, inode = identity(folder)
    prior = desk.row("SELECT * FROM handoff WHERE id=?", (selector,))
    if prior:
        c.required((prior["export"], prior["actor"], prior["directory_device"], prior["directory_inode"])
                   == (export_id, actor, device, inode), "handoff_conflict", "交付编号绑定不同位置或经办人")
        return dict(prior)
    desk.run("INSERT INTO handoff(id,export,actor,directory_device,directory_inode,requested) VALUES (?,?,?,?,?,?)",
             (selector, export_id, actor, device, inode, desk.now))
    audit(desk, "handoff_started", actor, selector, {"export": export_id})
    return dict(record(desk, selector))


def deliver(registry, vault, actor, selector, export_id, raw, now):
    with registry.transaction(now) as desk:
        reserve(desk, vault, actor, selector, export_id, raw)
    with registry.transaction(now) as desk:
        staged = record(desk, selector)
        with safeio.open_root(destination(vault, raw), private=True) as folder:
            c.required(identity(folder) == (staged["directory_device"], staged["directory_inode"]),
                       "handoff_conflict", "交付目录已经更换")
            if staged["completed"] is not None:
                name = vault.packet_name(export_id)
                c.required(safeio.exists_at(folder, name), "delivered_copy_missing",
                           "已确认交付的副本不在原处，另行登记下一次移交")
                observed = safeio.read_at(folder, name, private=True, max_size=PACKET_LIMIT)
                c.required(observed.digest == staged["digest"], "output_conflict", "交付副本不再与原确认相符")
                return {"export": export_id, "file": name, "created": False, "digest": observed.digest,
                        "handoff": selector, "replayed": True}
            issue = transfers.issue(desk, vault, actor, export_id, folder)
        desk.run("UPDATE handoff SET completed=?,digest=? WHERE id=?", (desk.now, issue["digest"], selector))
        audit(desk, "handoff_completed", actor, selector, {"export": export_id, "digest": issue["digest"]})
        return {**issue, "handoff": selector, "replayed": False}


def status(desk, actor, selector):
    worker = staff.require(desk, actor)
    attempt = record(desk, selector)
    c.required(attempt["actor"] == actor or worker["role"] == "curator", "outside_scope", "当前岗位不能查阅该交付尝试")
    public = {key: attempt[key] for key in ("id", "export", "actor", "requested", "completed", "digest")}
    public["state"] = "completion_unconfirmed" if attempt["completed"] is None else "completed"
    return public


def listing(desk, actor, *, export_id, after, limit, unfinished):
    worker = staff.require(desk, actor)
    transfers.lookup(desk, export_id)
    predicates = ["h.export=?","h.id>?"]
    args = [export_id, after]
    if worker["role"] != "curator":
        predicates.append("h.actor=?")
        args.append(actor)
    if unfinished:
        predicates.append("h.completed IS NULL")
    rows = desk.list(
        "SELECT h.id,h.export,h.actor,h.requested,h.completed,h.digest,e.state AS export_state "
        "FROM handoff h JOIN export e ON h.export=e.id WHERE " + " AND ".join(predicates) + " ORDER BY h.id LIMIT ?",
        (*args, limit+1),
    )
    reports = []
    for row in rows[:limit]:
        status = "completion_unconfirmed" if row["completed"] is None else "completed"
        reports.append({**dict(row), "state": status})
    return {"handoffs": reports, "next": reports[-1]["id"] if len(rows)>limit else None}
