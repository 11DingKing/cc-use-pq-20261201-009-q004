from __future__ import annotations

from pathlib import Path

from .. import codec as c
from ..files import safeio
from ..registry import audit
from . import accessions, staff


def object_record(desk, digest):
    value = desk.row("SELECT * FROM blob WHERE digest=?", (c.sha(digest),))
    if value is None:
        raise c.Error("blob_missing", "未登记此内容指纹")
    return value


def current(desk, digest):
    return desk.row("SELECT * FROM condition WHERE digest=? AND state='open'", (digest,))


def hold(desk, actor, digest, reason):
    staff.require(desk, actor, "curator", "reviewer")
    blob = object_record(desk, digest)
    open_case = current(desk, digest)
    if open_case:
        return {**dict(open_case), "replayed": True}
    c.required(not blob["held"], "condition_conflict", "隔离状态与档案不一致")
    ticket = desk.run("INSERT INTO condition(digest,opened,reason,state,opened_by) VALUES (?,?,?,'open',?)",
                      (digest, desk.now, reason, actor)).lastrowid
    desk.run("UPDATE blob SET held=1 WHERE digest=?", (digest,))
    count = desk.row("SELECT count(*) FROM material WHERE digest=?", (digest,))[0]
    audit(desk, "blob_held", actor, digest, {"reason": reason, "condition": ticket, "references": count})
    return {**dict(current(desk, digest)), "replayed": False}


def check_revision(desk, vault, actor, item, revision, quarantine):
    worker = staff.require(desk, actor)
    if quarantine and worker["role"] not in ("curator", "reviewer"):
        raise c.Error("outside_scope", "当前岗位不能隔离内容")
    accessions.revision_record(desk, item, revision)
    known = {}
    results = []
    for entry in accessions.material_records(desk, item, revision):
        digest = entry["digest"]
        if digest not in known:
            try:
                vault.check_blob(digest, entry["length"])
            except c.Error as error:
                if error.code != "blob_integrity":
                    raise
                case = hold(desk, actor, digest, "完整性检查未通过") if quarantine else current(desk, digest)
                known[digest] = {"status": "unhealthy", "case": case["id"] if case else None}
            else:
                case = current(desk, digest)
                known[digest] = {"status": "held" if case else "verified", "case": case["id"] if case else None}
        results.append({"path": entry["path"], "digest": digest, **known[digest]})
    healthy = sum(row["status"] == "verified" for row in results)
    if quarantine:
        audit(desk, "revision_inspected", actor, item, {"revision": revision, "verified": healthy, "files": len(results)})
    return {"item": item, "revision": revision, "files": results, "verified": healthy, "all_valid": healthy == len(results)}


def restoration_file(path: Path, digest, length):
    with safeio.open_root(path.parent) as parent:
        restored = safeio.read_at(parent, path.name)
    c.required(restored.digest == digest and restored.size == length, "replacement_mismatch", "候选原件与封存指纹不同")
    return restored.bytes_


def restore(desk, vault, actor, digest, evidence_ref, source: Path | None = None):
    staff.require(desk, actor, "curator", "reviewer")
    record = object_record(desk, digest)
    case = current(desk, digest)
    if case is None:
        raise c.Error("case_missing", "内容当前没有待解除的隔离")
    c.required(case["opened_by"] != actor, "separate_review", "解除隔离需要另一名有权限人员")
    if source is None:
        vault.check_blob(digest, record["length"])
    else:
        replacement = restoration_file(source, digest, record["length"])
        vault.replace_blob(digest, replacement)
    desk.run("UPDATE condition SET state='closed',closed=?,inventory_reference=?,cleared_by=? WHERE id=?",
             (desk.now, evidence_ref, actor, case["id"]))
    desk.run("UPDATE blob SET held=0 WHERE digest=?", (digest,))
    audit(desk, "blob_restored", actor, digest, {
        "condition": case["id"], "reference": evidence_ref, "replaced": source is not None,
    })
    return dict(desk.row("SELECT * FROM condition WHERE id=?", (case["id"],)))


def impact(desk, actor, digest, *, after, limit):
    staff.require(desk, actor, "curator", "reviewer")
    row = object_record(desk, digest)
    positions = desk.list(
        "SELECT m.item,m.revision,m.path,m.classification,i.head,i.frozen "
        "FROM material m JOIN item i ON m.item=i.code WHERE m.digest=? "
        "ORDER BY m.item,m.revision,m.path LIMIT ? OFFSET ?", (digest, limit + 1, after),
    )
    active = desk.row("SELECT count(*) FROM material WHERE digest=?", (digest,))[0]
    cases = desk.list(
        "SELECT id,opened,reason,state,closed,opened_by,inventory_reference,cleared_by "
        "FROM condition WHERE digest=? ORDER BY id DESC LIMIT 20", (digest,),
    )
    return {
        "blob": dict(row), "references": [dict(position) for position in positions[:limit]],
        "total_references": active, "next": after + limit if len(positions) > limit else None,
        "recent_cases": [dict(case) for case in cases],
    }


def cases(desk, actor, *, after, limit, state):
    staff.require(desk, actor, "curator", "reviewer")
    clause = "id>?"
    args = [after]
    if state is not None:
        clause += " AND state=?"
        args.append(state)
    rows = desk.list("SELECT * FROM condition WHERE " + clause + " ORDER BY id LIMIT ?", (*args, limit+1))
    records = [dict(row) for row in rows[:limit]]
    return {"cases": records, "next": records[-1]["id"] if len(rows) > limit else None}
