from __future__ import annotations

from .. import codec as c
from ..registry import audit
from . import accessions, condition, staff

MAX_SCOPE = 5000


def job(desk, code):
    row = desk.row("SELECT * FROM scrub WHERE id=?", (code,))
    if row is None:
        raise c.Error("scrub_missing", "不存在此完整性检查")
    return row


def view(desk, code):
    row = job(desk, code)
    counts = desk.list(
        "SELECT coalesce(verdict,'pending') AS key,count(*) AS count FROM scrub_member WHERE run=? GROUP BY key", (code,),
    )
    results = {key: 0 for key in ("pending", "verified", "unhealthy", "held")}
    results.update({entry["key"]: entry["count"] for entry in counts})
    return {**dict(row), "counts": results, "total": sum(results.values())}


def begin(desk, actor, code, item):
    staff.require(desk, actor, "curator", "reviewer")
    if item is not None:
        accessions.item_record(desk, item)
    previous = desk.row("SELECT * FROM scrub WHERE id=?", (code,))
    if previous:
        c.required((previous["item"], previous["actor"]) == (item, actor),
                   "scrub_conflict", "检查编号已有不同受理范围")
        return view(desk, code)
    if item is None:
        refs = desk.list("SELECT digest,length FROM blob ORDER BY digest LIMIT ?", (MAX_SCOPE+1,))
    else:
        refs = desk.list(
            "SELECT DISTINCT b.digest,b.length FROM material m JOIN blob b USING(digest) "
            "WHERE m.item=? ORDER BY b.digest LIMIT ?", (item, MAX_SCOPE+1),
        )
    c.required(0 < len(refs) <= MAX_SCOPE, "scrub_scope", "请按材料缩小检查范围，或先封存材料")
    desk.run("INSERT INTO scrub VALUES (?,?,?,?,NULL,?)", (code, item, actor, desk.now, refs[-1]["digest"]))
    desk.db.executemany("INSERT INTO scrub_member(run,digest,length) VALUES (?,?,?)",
                        [(code, row["digest"], row["length"]) for row in refs])
    audit(desk, "scrub_started", actor, code, {"item": item, "objects": len(refs)})
    return view(desk, code)


def advance(desk, vault, actor, code, limit):
    staff.require(desk, actor, "curator", "reviewer")
    started = job(desk, code)
    if started["completed"] is not None:
        return {**view(desk, code), "processed": 0}
    candidates = desk.list(
        "SELECT digest,length FROM scrub_member WHERE run=? AND verdict IS NULL ORDER BY digest LIMIT ?", (code, limit),
    )
    for row in candidates:
        digest = row["digest"]
        try:
            vault.check_blob(digest, row["length"])
        except c.Error as error:
            if error.code != "blob_integrity":
                raise
            protected = condition.hold(desk, actor, digest, "分批完整性检查发现偏差")
            verdict, ref = "unhealthy", protected["id"]
        else:
            protected = condition.current(desk, digest)
            verdict, ref = ("held", protected["id"]) if protected else ("verified", None)
        desk.run("UPDATE scrub_member SET verdict=?,inspected=?,condition=? WHERE run=? AND digest=?",
                 (verdict, desk.now, ref, code, digest))
    status = view(desk, code)
    if not status["counts"]["pending"]:
        desk.run("UPDATE scrub SET completed=? WHERE id=?", (desk.now, code))
        audit(desk, "scrub_completed", actor, code, status["counts"])
        status["completed"] = desk.now
    return {**status, "processed": len(candidates)}


def results(desk, actor, code, after, limit, verdict):
    staff.require(desk, actor, "curator", "reviewer")
    status = view(desk, code)
    condition_sql = "" if verdict is None else " AND verdict=?"
    params = (code, after, limit+1) if verdict is None else (code, after, verdict, limit+1)
    records = [dict(row) for row in desk.list(
        "SELECT digest,length,verdict,inspected,condition FROM scrub_member WHERE run=? AND digest>?"
        + condition_sql + " ORDER BY digest LIMIT ?", params,
    )]
    status["entries"] = records[:limit]
    status["next"] = records[limit-1]["digest"] if len(records) > limit else None
    return status
