from __future__ import annotations

from types import SimpleNamespace

from .. import codec as c
from ..files import manifest
from ..registry import audit
from . import accessions, staff

MAX_OPEN = 20


def lookup(desk, draft):
    row = desk.row("SELECT * FROM tray WHERE id=?", (c.identifier(draft),))
    if row is None:
        raise c.Error("draft_missing", "收件台未登记此材料包")
    return row


def owner(desk, actor, row):
    worker = staff.require(desk, actor)
    c.required(row["actor"] == actor or worker["role"] == "curator",
               "outside_scope", "当前工作人员不能办理此待入库材料")


def view(row):
    restricted = {key: value for key, value in dict(row).items() if key != "spec"}
    restricted["files"] = len(c.decode(row["spec"])["files"])
    return restricted


def put(registry, vault, actor, draft, raw, source, now):
    document, files = manifest.load(raw, source)
    with registry.transaction(now) as desk:
        return stage(desk, vault, actor, draft, document, files)


def stage(desk, vault, actor, draft, document, files):
    staff.require(desk, actor, "restorer", "curator")
    item = accessions.require_open(desk, document["item"])
    token = c.checksum(document)
    old = desk.row("SELECT * FROM tray WHERE id=?", (draft,))
    if old:
        c.required((old["actor"], old["fingerprint"]) == (actor, token),
                   "draft_conflict", "收件编号已有不同内容")
        return {**view(old), "replayed": True}
    c.required(item["head"] == document["parent"], "stale_parent", "收件所依据的版本已更新",
               current=item["head"])
    num_open = desk.row("SELECT count(*) FROM tray WHERE item=? AND state='queued'", (item["code"],))[0]
    c.required(num_open < MAX_OPEN, "tray_capacity", "该件等待处理的来件达到上限")
    for meta in document["files"]:
        digest = meta["digest"]
        stored = desk.row("SELECT held FROM blob WHERE digest=?", (digest,))
        c.required(not stored or not stored["held"], "blob_held", "来件内容已隔离", digest=digest)
        vault.store_blob(digest, files[meta["path"]].bytes_)
    desk.run(
        "INSERT INTO tray(id,item,parent,actor,fingerprint,spec,queued_at,state) VALUES (?,?,?,?,?,?,?,'queued')",
        (draft, item["code"], item["head"], actor, token, c.serialize(document), desk.now),
    )
    audit(desk, "draft_staged", actor, item["code"], {"draft": draft, "fingerprint": token})
    return {**view(lookup(desk, draft)), "replayed": False}


def existing_content(desk, vault, row):
    spec = manifest.declaration(c.decode(row["spec"]))
    c.required(c.checksum(spec) == row["fingerprint"], "draft_integrity", "待入库清单与登记指纹不一致")
    found = {}
    for item in spec["files"]:
        data = vault.check_blob(item["digest"], item["length"])
        found[item["path"]] = SimpleNamespace(bytes_=data, size=len(data))
    return spec, found


def finish(desk, vault, actor, draft):
    row = lookup(desk, draft)
    owner(desk, actor, row)
    if row["state"] == "admitted":
        return {**view(row), "replayed": True}
    c.required(row["state"] == "queued", "invalid_state", "来件已取消")
    staff.require(desk, row["actor"], "restorer", "curator")
    spec, content = existing_content(desk, vault, row)
    result = accessions.admit(desk, vault, row["actor"], spec, content)
    desk.run("UPDATE tray SET state='admitted',revision=?,settled_at=? WHERE id=?",
             (result["revision"], desk.now, draft))
    audit(desk, "draft_admitted", actor, row["item"], {"draft": draft, "revision": result["revision"]})
    return {**view(lookup(desk, draft)), "replayed": False}


def abandon(desk, actor, draft, reason):
    row = lookup(desk, draft)
    owner(desk, actor, row)
    if row["state"] == "cancelled":
        return {**view(row), "replayed": True}
    c.required(row["state"] == "queued", "invalid_state", "已经入库的版本不能退回")
    desk.run("UPDATE tray SET state='cancelled',settled_at=? WHERE id=?", (desk.now, draft))
    audit(desk, "draft_cancelled", actor, row["item"], {"draft": draft, "reason": reason})
    return {**view(lookup(desk, draft)), "replayed": False}


def preview(desk, vault, actor, draft):
    row = lookup(desk, draft)
    owner(desk, actor, row)
    item = accessions.item_record(desk, row["item"])
    chosen, _ = existing_content(desk, vault, row)
    planned = [{"path": obj["path"], "digest": obj["digest"], "classification": obj["classification"]}
               for obj in chosen["files"]]
    return {
        **view(row), "current": item["head"], "matches_parent": item["head"] == row["parent"],
        "item_frozen": bool(item["frozen"]), "incoming": planned,
    }


def menu(desk, actor, *, item, after, limit, state):
    worker = staff.require(desk, actor)
    where = ["id>?"]
    values = [after]
    if worker["role"] != "curator":
        where.append("actor=?")
        values.append(actor)
    for key, condition in (("item", item), ("state", state)):
        if condition is not None:
            where.append(key + "=?")
            values.append(condition)
    rows = desk.list("SELECT * FROM tray WHERE " + " AND ".join(where) + " ORDER BY id LIMIT ?",
                     (*values, limit+1))
    result = [view(item) for item in rows[:limit]]
    return {"drafts": result, "next": result[-1]["id"] if len(rows) > limit else None}
