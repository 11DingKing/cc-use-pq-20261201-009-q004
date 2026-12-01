from __future__ import annotations

from .. import codec as c
from . import accessions, staff, tray


def planned(desk, actor, draft, limit):
    staff.require(desk, actor, "curator", "reviewer")
    row = tray.lookup(desk, draft)
    spec = c.decode(row["spec"])
    item = accessions.item_record(desk, row["item"])
    restricts = {}
    deferred = []
    for entry in spec["files"]:
        digest = entry["digest"]
        current = desk.row("SELECT restricted,held FROM blob WHERE digest=?", (digest,))
        if current and current["held"]:
            deferred.append(entry["path"])
        if entry["classification"] != "preview" and (current is None or not current["restricted"]):
            restricts.setdefault(digest, []).append(entry["path"])
    prospective = sorted(restricts)
    if not prospective:
        result = []
    else:
        parameter = ",".join("?" for _ in prospective)
        result = desk.list(
            "SELECT m.item,m.revision,m.path,m.digest FROM material m "
            f"WHERE m.classification='preview' AND m.digest IN ({parameter}) ORDER BY m.item,m.revision,m.path LIMIT ?",
            (*prospective, limit+1),
        )
    impact = [{"item": ref["item"], "revision": ref["revision"], "path": ref["path"],
               "source": restricts[ref["digest"]]} for ref in result[:limit]]
    active = []
    for pending in desk.list("SELECT id,state,item,revision,selection,until FROM packet "
                             "WHERE audience='classroom' AND state IN ('pending','approved') AND until>? ORDER BY id", (desk.now,)):
        selected = c.decode(pending["selection"])
        hit = [entry["path"] for entry in selected if entry["digest"] in restricts]
        if hit:
            active.append({k: pending[k] for k in ("id", "state", "item", "revision", "until")} | {"affected": hit})
            if len(active) > limit:
                break
    return {
        "draft": draft, "state": row["state"], "parent_current": item["head"] == row["parent"],
        "frozen": bool(item["frozen"]), "held_incoming": deferred,
        "newly_restricted": len(prospective), "existing_previews": impact,
        "potentially_blocked_packets": active[:limit],
        "more_previews": len(result) > limit, "more_packets": len(active) > limit,
    }


def active_aliases(desk, actor, digest, after, limit):
    staff.require(desk, actor, "curator", "reviewer")
    blob = desk.row("SELECT * FROM blob WHERE digest=?", (digest,))
    c.required(blob is not None, "blob_missing", "没有该对象")
    packets = []
    for entry in desk.list(
        "SELECT id,item,revision,selection,state,until FROM packet "
        "WHERE id>? AND until>? AND audience='classroom' AND state IN ('pending','approved') ORDER BY id",
        (after, desk.now),
    ):
        items = [row["path"] for row in c.decode(entry["selection"]) if row["digest"] == digest]
        if items:
            packets.append({key: entry[key] for key in ("id", "item", "revision", "state")} | {"paths": items})
            if len(packets)>limit:
                break
    return {
        "digest": digest, "current_restriction": bool(blob["restricted"]), "held": bool(blob["held"]),
        "packets": packets[:limit], "next": packets[limit-1]["id"] if len(packets)>limit else None,
    }
