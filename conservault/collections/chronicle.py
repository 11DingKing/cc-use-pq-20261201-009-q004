from __future__ import annotations

from .. import codec as c
from ..files import manifest, packaging
from . import accessions, permissions, staff, transfers


def audit_feed(desk, actor, *, after, through, limit, subject, action):
    staff.require(desk, actor, "curator", "reviewer")
    if through is None:
        through = max(after, desk.row("SELECT coalesce(max(id),0) FROM audit")[0])
    c.required(through >= after, "invalid_cursor", "结束序号不能早于开始")
    clauses = ["id>?", "id<=?"]
    parameters = [after, through]
    for field, value in (("subject", subject), ("action", action)):
        if value is not None:
            clauses.append(field + "=?")
            parameters.append(value)
    rows = desk.list("SELECT * FROM audit WHERE " + " AND ".join(clauses) + " ORDER BY id LIMIT ?",
                     (*parameters, limit+1))
    results = [{**dict(row), "detail": c.decode(row["detail"])} for row in rows[:limit]]
    return {"events": results, "through": through, "next": results[-1]["id"] if len(rows) > limit else None}


def sealed_manifest(desk, actor, item, revision):
    staff.require(desk, actor)
    row = accessions.revision_record(desk, item, revision)
    files = accessions.material_records(desk, item, revision)
    expected = {
        "format": 1, "item": item, "parent": row["parent"], "submission": row["identity"], "reason": row["reason"],
        "files": [{key: component[key] for key in ("path", "classification", "digest", "length", "display", "derived_from")}
                  for component in files],
    }
    canonical = manifest.declaration(expected)
    c.required(c.checksum(canonical) == row["fingerprint"], "manifest_integrity", "历史清单不能重现原封存摘要")
    return {"sealed": canonical, "revision": revision, "fingerprint": row["fingerprint"]}


def compare(desk, actor, item, old, new):
    first = sealed_manifest(desk, actor, item, old)
    second = sealed_manifest(desk, actor, item, new)
    former = {row["path"]: row for row in first["sealed"]["files"]}
    latter = {row["path"]: row for row in second["sealed"]["files"]}
    changes = []
    for path in sorted(set(former) | set(latter)):
        left, right = former.get(path), latter.get(path)
        if left == right:
            continue
        if left is None:
            changed = ["added"]
        elif right is None:
            changed = ["removed"]
        else:
            changed = sorted(field for field in right if right[field] != left[field])
        changes.append({"path": path, "before": left, "after": right, "changes": changed})
    return {"item": item, "base": first["fingerprint"], "next": second["fingerprint"], "differences": changes}


def trace_preview(desk, actor, item, revision, path):
    staff.require(desk, actor, "curator", "reviewer")
    data = [dict(row) for row in accessions.material_records(desk, item, revision)]
    records = {row["path"]: row for row in data}
    current = records.get(path)
    c.required(current is not None and current["classification"] == "preview",
               "material_missing", "该版本没有此预览")
    root = current["derived_from"]
    source = records[root]
    related = desk.list(
        "SELECT item,revision,path,classification FROM material WHERE digest=? AND classification<>'preview' "
        "ORDER BY item,revision,path LIMIT 21", (current["digest"],),
    )
    return {
        "item": item, "revision": revision, "preview": current, "source": source,
        "restricted_aliases": [dict(row) for row in related[:20]], "more_aliases": len(related) > 20,
        "eligible_by_classification": not (current["restricted"] or current["held"]),
    }


def worklist(desk, actor, item, after, limit):
    staff.require(desk, actor, "curator", "reviewer")
    rows = desk.list(
        "SELECT e.*,p.item,p.revision,p.state AS approval,p.audience,p.until FROM export e "
        "JOIN packet p ON e.packet=p.id WHERE p.item=? AND e.id>? ORDER BY e.id LIMIT ?",
        (item, after, limit+1),
    )
    result = []
    for row in rows[:limit]:
        recent = desk.row("SELECT count(*) AS n,count(completed) AS complete FROM handoff WHERE export=?", (row["id"],))
        result.append({**dict(row), "past_deadline": row["until"] <= desk.now, "handoffs": dict(recent)})
    return {"item": item, "exports": result, "next": result[-1]["id"] if len(rows) > limit else None}


def verify_copy(desk, actor, export_id, data):
    staff.require(desk, actor, "curator", "reviewer")
    exported = transfers.lookup(desk, export_id)
    row = permissions.record(desk, exported["packet"])
    c.required(exported["digest"] is not None, "not_ready", "该交付没有历史完成指纹")
    chosen = c.decode(row["selection"])
    c.required((data.digest, data.size) == (exported["digest"], exported["length"]),
               "packet_integrity", "副本与历史交付指纹不符")
    packaging.check_archive(data.bytes_, packaging.content_manifest(row, chosen))
    return {
        "export": export_id, "matches_historical_delivery": True,
        "archive_state": exported["state"], "approval": row["state"], "digest": data.digest,
    }
