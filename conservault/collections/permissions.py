from __future__ import annotations

from .. import codec as c
from ..files import safeio
from ..registry import audit
from . import accessions, staff

MAX_WINDOW = 30 * 86_400


def request_input(raw):
    return c.data_object(raw, {
        "packet": c.identifier, "item": c.identifier, "revision": c.sequence,
        "audience": c.options("classroom", "archive"),
        "paths": c.array(safeio.relative, 1, safeio.MAX_ITEMS, unique=True),
        "label": c.text(160), "until": c.stamp,
    })


def selection(desk, item, revision, paths, audience):
    indexed = {row["path"]: row for row in accessions.material_records(desk, item, revision)}
    result = []
    for path in paths:
        row = indexed.get(path)
        if row is None:
            raise c.Error("material_missing", "所选材料不属于封存版本", path=path)
        if row["held"]:
            raise c.Error("blob_held", "选择范围含需要先处理的隔离材料", path=path, digest=row["digest"])
        if audience == "classroom" and (row["classification"] != "preview" or row["restricted"]):
            raise c.Error("restricted_material", "合成课堂包只能使用未受限的预览", path=path)
        result.append({key: row[key] for key in ("path", "length", "digest", "display", "classification", "derived_from")})
    return result


def record(desk, code):
    row = desk.row("SELECT * FROM packet WHERE id=?", (c.identifier(code),))
    if row is None:
        raise c.Error("packet_missing", "不存在此交付申请")
    return row


def view(row):
    return {**dict(row), "selection": c.decode(row["selection"])}


def initiate(desk, actor, raw):
    worker = staff.require(desk, actor, "restorer", "curator")
    entry = request_input(raw)
    paths = sorted(entry["paths"])
    entry["paths"] = paths
    code, item = entry["packet"], entry["item"]
    fingerprint = c.checksum(entry)
    former = desk.row("SELECT * FROM packet WHERE id=?", (code,))
    if former:
        if former["fingerprint"] != fingerprint or former["requested_by"] != actor:
            raise c.Error("packet_conflict", "申请编号已被其他申请使用")
        return view(former)
    if entry["audience"] == "archive" and worker["role"] != "curator":
        raise c.Error("outside_scope", "只有档案管理员可申请档案交付")
    accessions.require_open(desk, item)
    accessions.revision_record(desk, item, entry["revision"])
    c.required(desk.now < entry["until"] <= desk.now + MAX_WINDOW,
               "invalid_window", "申请须有将来的截止时间，且期限不超过三十日")
    chosen = selection(desk, item, entry["revision"], paths, entry["audience"])
    desk.run(
        "INSERT INTO packet(id,item,revision,audience,requested_by,requested_at,until,label,selection,fingerprint,state) "
        "VALUES (?,?,?,?,?,?,?,?,?,?,'pending')",
        (code, item, entry["revision"], entry["audience"], actor, desk.now, entry["until"], entry["label"],
         c.serialize(chosen), fingerprint),
    )
    audit(desk, "packet_requested", actor, code, {"item": item, "revision": entry["revision"], "audience": entry["audience"]})
    return view(record(desk, code))


def check_current(desk, row):
    accessions.require_open(desk, row["item"])
    c.required(desk.now < row["until"], "packet_expired", "本次交付已经到期")
    submitter = staff.profile(desk, row["requested_by"])
    c.required(submitter["enabled"], "staff_disabled", "原申请人现已停用")
    if row["reviewed_by"] and row["state"] == "approved":
        reviewer = staff.profile(desk, row["reviewed_by"])
        c.required(reviewer["enabled"] and reviewer["role"] in ("reviewer", "curator"),
                   "approval_lost", "原复核人失去复核范围，须另开申请")
    requested = c.decode(row["selection"])
    available = selection(desk, row["item"], row["revision"], [item["path"] for item in requested], row["audience"])
    c.required(available == requested, "selection_changed", "实际可交付内容与申请不一致")
    return available


def approve(desk, actor, code):
    staff.require(desk, actor, "reviewer", "curator")
    row = record(desk, code)
    c.required(row["requested_by"] != actor, "separate_review", "申请人不能复核本人申请")
    if row["state"] == "approved" and row["reviewed_by"] == actor:
        check_current(desk, row)
        return view(row)
    c.required(row["state"] == "pending", "invalid_state", "申请不处于待复核状态")
    check_current(desk, row)
    desk.run("UPDATE packet SET state='approved',reviewed_at=?,reviewed_by=? WHERE id=?", (desk.now, actor, code))
    audit(desk, "packet_approved", actor, code, {"revision": row["revision"], "audience": row["audience"]})
    return view(record(desk, code))


def deny(desk, actor, code, reason):
    staff.require(desk, actor, "reviewer", "curator")
    row = record(desk, code)
    c.required(row["requested_by"] != actor, "separate_review", "申请人不能否决本人申请")
    c.required(row["state"] == "pending", "invalid_state", "只能否决待复核申请")
    desk.run("UPDATE packet SET state='rejected',reviewed_by=?,reviewed_at=? WHERE id=?", (actor, desk.now, code))
    audit(desk, "packet_rejected", actor, code, {"reason": reason})
    return view(record(desk, code))


def withdraw(desk, actor, code, reason):
    staff.require(desk, actor, "curator")
    row = record(desk, code)
    if row["state"] == "revoked":
        return view(row)
    c.required(row["state"] in ("approved", "pending"), "invalid_state", "记录已经关闭")
    desk.run("UPDATE packet SET state='revoked' WHERE id=?", (code,))
    count = desk.run("UPDATE export SET state='withdrawn' WHERE packet=? AND state<>'withdrawn'", (code,)).rowcount
    audit(desk, "packet_revoked", actor, code, {"reason": reason, "withdrawn_exports": count})
    return view(record(desk, code))


def permitted_worker(desk, actor, row):
    worker = staff.require(desk, actor)
    if actor != row["requested_by"] and worker["role"] != "curator":
        raise c.Error("outside_scope", "当前工作人员不能经办该份交付")
    if row["audience"] == "archive" and worker["role"] != "curator":
        raise c.Error("outside_scope", "只有档案管理员可以取得档案包")


def effective(desk, actor, code):
    row = record(desk, code)
    permitted_worker(desk, actor, row)
    c.required(row["state"] == "approved", "invalid_state", "交付申请没有有效复核")
    return row, check_current(desk, row)


def listing(desk, actor, *, after, limit, item, state):
    worker = staff.require(desk, actor)
    points = ["id>?"]
    args = [after]
    if worker["role"] == "restorer":
        points.append("requested_by=?")
        args.append(actor)
    for column, chosen in (("item", item), ("state", state)):
        if chosen is not None:
            points.append(column + "=?")
            args.append(chosen)
    rows = desk.list("SELECT * FROM packet WHERE " + " AND ".join(points) + " ORDER BY id LIMIT ?",
                     (*args, limit+1))
    values = [view(row) for row in rows[:limit]]
    return {"packets": values, "next": values[-1]["id"] if len(rows) > limit else None}
