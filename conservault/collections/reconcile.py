from __future__ import annotations

from .. import codec as c
from ..registry import audit
from . import permissions, staff, transfers

TEMPORARY_BLOCK = {"item_frozen", "blob_held"}
PERMANENT_BLOCK = {"restricted_material", "selection_changed", "packet_expired", "invalid_state",
                   "approval_lost", "staff_disabled"}


def disposition(desk, vault, export):
    state = export["state"]
    try:
        cache = vault.packet_status(export["id"])
    except c.Error as error:
        return {"status": "unsafe_cache", "error": error.code, "cached": True}
    attributes = {"cached": cache is not None, "cache_fingerprint": cache.digest if cache else None}
    if state == "withdrawn":
        return {**attributes, "status": "withdrawn_cache" if cache else "withdrawn"}
    row = permissions.record(desk, export["packet"])
    try:
        if row["state"] != "approved":
            raise c.Error("invalid_state", "已经没有有效复核")
        permissions.check_current(desk, row)
    except c.Error as error:
        status = "suspended" if error.code in TEMPORARY_BLOCK else "ineligible"
        return {**attributes, "status": status, "error": error.code}
    if state == "queued":
        return {**attributes, "status": "resume_prepare" if cache else "queued"}
    if cache is None:
        return {**attributes, "status": "missing_cache"}
    if (cache.digest, cache.size) != (export["digest"], export["length"]):
        return {**attributes, "status": "changed_cache"}
    return {**attributes, "status": "ready"}


def inspect(desk, vault, actor, *, after, limit):
    staff.require(desk, actor, "curator")
    rows = desk.list("SELECT * FROM export WHERE id>? ORDER BY id LIMIT ?", (after, limit+1))
    result = [{**dict(row), **disposition(desk, vault, row)} for row in rows[:limit]]
    return {"exports": result, "next": result[-1]["id"] if len(rows) > limit else None}


def settle(desk, vault, actor, export_id):
    staff.require(desk, actor, "curator")
    entry = transfers.lookup(desk, export_id)
    state = disposition(desk, vault, entry)
    category = state["status"]
    if category == "ineligible" and state["error"] in PERMANENT_BLOCK:
        desk.run("UPDATE export SET state='withdrawn' WHERE id=?", (export_id,))
        audit(desk, "export_withdrawn", actor, export_id, {"cause": state["error"]})
        return {"export": export_id, "action": "withdrawn", "discardable_cache": state["cached"]}
    if category == "withdrawn_cache":
        vault.withdraw_packet(export_id)
        audit(desk, "cache_removed", actor, export_id, {})
        return {"export": export_id, "action": "discarded"}
    if category == "changed_cache":
        vault.isolate_packet(export_id, state["cache_fingerprint"])
        audit(desk, "cache_isolated", actor, export_id, {"observed_digest": state["cache_fingerprint"]})
        return {"export": export_id, "action": "isolated"}
    if category in ("resume_prepare", "missing_cache"):
        result = transfers.prepare(desk, vault, actor, export_id)
        return {"export": export_id, "action": "repaired", "digest": result["digest"]}
    return {"export": export_id, "action": "unchanged", **state}


def unattached(desk, vault, actor, *, kind, after, limit):
    staff.require(desk, actor, "curator")
    source = vault.object_names if kind == "blobs" else vault.packet_names
    result = []
    for name in source():
        if name <= after:
            continue
        query = "SELECT 1 FROM blob WHERE digest=?" if kind == "blobs" else "SELECT 1 FROM export WHERE id=?"
        if desk.row(query, (name,)) is None:
            result.append(name)
            if len(result) > limit:
                break
    ordered = result[:limit]
    return {"kind": kind, "unattached": ordered, "next": ordered[-1] if len(result) > limit else None}
