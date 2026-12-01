from __future__ import annotations

from .. import codec as c
from ..files import manifest
from ..registry import audit
from . import staff


def item_record(desk, code):
    item = desk.row("SELECT * FROM item WHERE code=?", (code,))
    if item is None:
        raise c.Error("item_missing", "未登记此修复材料")
    return item


def require_open(desk, code):
    item = item_record(desk, code)
    if item["frozen"]:
        raise c.Error("item_frozen", "修复材料记录目前已冻结")
    return item


def register(desk, actor, code, title):
    staff.require(desk, actor, "curator")
    existing = desk.row("SELECT * FROM item WHERE code=?", (code,))
    if existing:
        c.required(existing["title"] == title, "item_conflict", "编号已有另一材料登记")
        return dict(existing)
    desk.run("INSERT INTO item(code,title) VALUES (?,?)", (code, title))
    audit(desk, "item_registered", actor, code, {"title": title})
    return dict(item_record(desk, code))


def freeze(desk, actor, code, frozen, reason):
    staff.require(desk, actor, "curator")
    prior = item_record(desk, code)
    if bool(prior["frozen"]) != frozen:
        desk.run("UPDATE item SET frozen=? WHERE code=?", (int(frozen), code))
        audit(desk, "item_frozen" if frozen else "item_reopened", actor, code, {"reason": reason})
    return dict(item_record(desk, code))


def revision_record(desk, code, number):
    row = desk.row("SELECT * FROM revision WHERE item=? AND number=?", (code, number))
    if row is None:
        raise c.Error("revision_missing", "找不到该件的封存版本")
    return row


def material_records(desk, code, number):
    return desk.list(
        "SELECT m.*,b.length,b.held,b.restricted FROM material m JOIN blob b USING(digest) "
        "WHERE m.item=? AND m.revision=? ORDER BY m.path", (code, number),
    )


def list_revisions(desk, actor, code, after, limit):
    staff.require(desk, actor)
    state = item_record(desk, code)
    rows = desk.list("SELECT * FROM revision WHERE item=? AND number>? ORDER BY number LIMIT ?",
                     (code, after, limit + 1))
    revisions = [dict(row) for row in rows[:limit]]
    return {"item": dict(state), "revisions": revisions, "next": revisions[-1]["number"] if len(rows) > limit else None}


def list_items(desk, actor, after, limit, include_frozen):
    staff.require(desk, actor)
    clause = "" if include_frozen else " AND frozen=0"
    rows = desk.list("SELECT * FROM item WHERE code>?" + clause + " ORDER BY code LIMIT ?", (after, limit+1))
    records = [dict(row) for row in rows[:limit]]
    return {"items": records, "next": records[-1]["code"] if len(rows) > limit else None}


def snapshot(desk, actor, code, number):
    staff.require(desk, actor)
    info = revision_record(desk, code, number)
    materials = [dict(row) for row in material_records(desk, code, number)]
    return {
        "version": dict(info), "materials": materials,
        "held_count": sum(row["held"] for row in materials),
    }


def admit(desk, vault, actor, document, data):
    staff.require(desk, actor, "restorer", "curator")
    code, identity = document["item"], document["submission"]
    record = require_open(desk, code)
    digest = c.checksum(document)
    previous = desk.row("SELECT * FROM revision WHERE item=? AND identity=?", (code, identity))
    if previous:
        c.required(previous["fingerprint"] == digest and previous["submitted_by"] == actor,
                   "submission_conflict", "申报编号已有不同版本")
        return {"revision": previous["number"], "fingerprint": digest, "replayed": True}
    c.required(document["parent"] == record["head"], "stale_parent", "档案已经封存后续版本",
               current=record["head"])
    number = c.sequence(record["head"] + 1)
    for row in document["files"]:
        reference = row["digest"]
        found = desk.row("SELECT * FROM blob WHERE digest=?", (reference,))
        if found and found["held"]:
            raise c.Error("blob_held", "材料引用正在隔离的内容", digest=reference)
        store = data[row["path"]]
        vault.store_blob(reference, store.bytes_)
        restricted = int(row["classification"] != "preview")
        desk.run(
            "INSERT INTO blob(digest,length,held,restricted,introduced) VALUES (?,?,0,?,?) "
            "ON CONFLICT(digest) DO UPDATE SET restricted=max(blob.restricted,excluded.restricted)",
            (reference, store.size, restricted, desk.now),
        )
    desk.run("INSERT INTO revision VALUES (?,?,?,?,?,?,?,?)",
             (code, number, document["parent"], identity, actor, desk.now, document["reason"], digest))
    for row in document["files"]:
        desk.run("INSERT INTO material VALUES (?,?,?,?,?,?,?)",
                 (code, number, row["path"], row["classification"], row["digest"], row["derived_from"], row["display"]))
    desk.run("UPDATE item SET head=? WHERE code=?", (number, code))
    audit(desk, "revision_admitted", actor, code, {"revision": number, "files": len(document["files"]), "fingerprint": digest})
    return {"revision": number, "fingerprint": digest, "replayed": False}


def intake(registry, vault, actor, raw, source, now):
    document, data = manifest.load(raw, source)
    with registry.transaction(now) as desk:
        return admit(desk, vault, actor, document, data)
