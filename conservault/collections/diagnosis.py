from __future__ import annotations

from .. import codec as c
from . import accessions, permissions, staff, transfers


def packet_state(desk, actor, code):
    worker = staff.require(desk, actor)
    row = permissions.record(desk, code)
    c.required(worker["role"] in ("curator", "reviewer") or row["requested_by"] == actor,
               "outside_scope", "当前人员不能查看申请")
    reasons = []
    item = accessions.item_record(desk, row["item"])
    if item["frozen"]:
        reasons.append({"code": "item_frozen"})
    if row["until"] <= desk.now:
        reasons.append({"code": "packet_expired"})
    if row["state"] != "approved":
        reasons.append({"code": "approval_" + row["state"]})
    for role, name in (("applicant", row["requested_by"]), ("reviewer", row["reviewed_by"])):
        if name is None:
            continue
        current = staff.profile(desk, name)
        if not current["enabled"] or (role == "reviewer" and current["role"] == "restorer"):
            reasons.append({"code": "role_unavailable", "role": role})
    for selected in c.decode(row["selection"]):
        info = desk.row("SELECT held,restricted FROM blob WHERE digest=?", (selected["digest"],))
        if info["held"]:
            reasons.append({"code": "blob_held", "path": selected["path"]})
        if row["audience"] == "classroom" and info["restricted"]:
            reasons.append({"code": "restricted_material", "path": selected["path"]})
    return {"id": code, "item": row["item"], "state": row["state"], "effective": not reasons, "reasons": reasons}


def export_state(desk, vault, actor, code):
    row = transfers.lookup(desk, code)
    card = packet_state(desk, actor, row["packet"])
    try:
        materialized = vault.packet_status(code)
    except c.Error as error:
        stage = {"cache": "unsafe_cache", "error": error.code}
    else:
        if materialized is None:
            stage = {"cache": "missing"}
        elif row["state"] == "ready" and (materialized.digest, materialized.size) == (row["digest"], row["length"]):
            stage = {"cache": "verified", "fingerprint": materialized.digest}
        else:
            stage = {"cache": "needs_reconciliation", "fingerprint": materialized.digest}
    transitions = desk.list(
        "SELECT id,requested,completed FROM handoff WHERE export=? ORDER BY requested DESC,id DESC LIMIT 30", (code,),
    )
    return {
        **dict(row), "effective_packet": card, **stage, "recent_handoffs": [dict(item) for item in transitions],
        "usable": card["effective"] and stage["cache"] == "verified" and row["state"] == "ready",
    }


def findings(desk, actor, item, limit):
    staff.require(desk, actor, "curator", "reviewer")
    source = accessions.item_record(desk, item)
    recent = desk.list("SELECT number,parent,tick FROM revision WHERE item=? ORDER BY number DESC LIMIT ?", (item, limit))
    rows = desk.list(
        "SELECT m.digest,count(*) AS refs,min(m.revision) AS first_revision FROM material m JOIN blob b USING(digest) "
        "WHERE m.item=? AND b.held=1 GROUP BY m.digest ORDER BY first_revision,m.digest LIMIT ?", (item, limit+1),
    )
    intervals = []
    for row in rows[:limit]:
        condition = desk.row("SELECT id,opened FROM condition WHERE digest=? AND state='open'", (row["digest"],))
        intervals.append({**dict(row), "case": dict(condition) if condition else None})
    pending = desk.row("SELECT count(*) AS n FROM tray WHERE item=? AND state='queued'", (item,))["n"]
    return {
        "item": dict(source), "recent_revisions": [dict(row) for row in recent],
        "held_objects": intervals, "more_held_objects": len(rows) > limit, "unattended_drafts": pending,
    }


def summary(desk, actor, item):
    staff.require(desk, actor, "curator", "reviewer")
    base = accessions.item_record(desk, item)
    assets = desk.list(
        "SELECT m.classification,count(*) AS paths,count(DISTINCT m.digest) AS objects,"
        "count(DISTINCT CASE WHEN b.held THEN m.digest END) AS held "
        "FROM material m JOIN blob b USING(digest) WHERE m.item=? AND m.revision=? GROUP BY m.classification",
        (item, base["head"]),
    )
    packets = desk.list(
        "SELECT audience,state,count(*) AS n FROM packet WHERE item=? GROUP BY audience,state ORDER BY audience,state",
        (item,),
    )
    stalled = desk.row(
        "SELECT count(*) AS n FROM handoff h JOIN export e ON h.export=e.id JOIN packet p ON p.id=e.packet "
        "WHERE p.item=? AND h.completed IS NULL", (item,),
    )["n"]
    return {
        "item": item, "head": base["head"], "frozen": bool(base["frozen"]), "collections": [dict(row) for row in assets],
        "packets": [dict(row) for row in packets], "unconfirmed_handoffs": stalled, "sampled_at": desk.now,
    }
