from __future__ import annotations

from .. import codec as c
from ..files import packaging, safeio
from ..files.vault import PACKET_LIMIT
from ..registry import audit
from . import permissions


def lookup(desk, code):
    record = desk.row("SELECT * FROM export WHERE id=?", (c.identifier(code),))
    if record is None:
        raise c.Error("export_missing", "未找到交付项目")
    return record


def enqueue(desk, actor, packet_id, export_id):
    packet, selected = permissions.effective(desk, actor, packet_id)
    c.required(bool(selected), "no_files", "没有可交付材料")
    old = desk.row("SELECT * FROM export WHERE id=?", (export_id,))
    if old:
        c.required(old["packet"] == packet_id and old["actor"] == actor, "export_conflict", "交付编号已被占用")
        return dict(old)
    desk.run("INSERT INTO export(id,packet,actor,state,created_at) VALUES (?,?,?,'queued',?)",
             (export_id, packet["id"], actor, desk.now))
    audit(desk, "export_queued", actor, export_id, {"packet": packet_id})
    return dict(lookup(desk, export_id))


def check_access(desk, actor, entry):
    packet, chosen = permissions.effective(desk, actor, entry["packet"])
    c.required(entry["state"] != "withdrawn", "withdrawn", "交付已停止")
    return packet, chosen


def prepare(desk, vault, actor, export_id):
    old = lookup(desk, export_id)
    packet, chosen = check_access(desk, actor, old)
    ready = packaging.bundle(packet, chosen, vault)
    sampled = vault.cache_packet(export_id, ready)
    if old["state"] == "ready":
        c.required(sampled.digest == old["digest"] and sampled.size == old["length"], "packet_integrity",
                   "交付包与既有保存结果不一致")
        return {**dict(old), "replayed": True}
    desk.run("UPDATE export SET state='ready',completed_at=?,digest=?,length=? WHERE id=?",
             (desk.now, sampled.digest, sampled.size, export_id))
    audit(desk, "export_prepared", actor, export_id, {"digest": sampled.digest})
    return {**dict(lookup(desk, export_id)), "replayed": False}


def verified_file(vault, record, packet, chosen):
    cached = vault.packet_status(record["id"])
    c.required(cached is not None and cached.digest == record["digest"] and cached.size == record["length"],
               "packet_integrity", "交付包缺失或指纹与确认不一致")
    packaging.check_archive(cached.bytes_, packaging.content_manifest(packet, chosen))
    return cached


def issue(desk, vault, actor, export_id, out):
    entry = lookup(desk, export_id)
    packet, chosen = check_access(desk, actor, entry)
    c.required(entry["state"] == "ready", "not_ready", "交付包还未核验完成")
    for item in chosen:
        vault.check_blob(item["digest"], item["length"])
    cached = verified_file(vault, entry, packet, chosen)
    filename = vault.packet_name(export_id)
    created = True
    if not safeio.exists_at(out, filename):
        try:
            safeio.install_bytes(out, filename, cached.bytes_)
        except FileExistsError:
            created = False
    else:
        created = False
    external = safeio.read_at(out, filename, private=True, max_size=PACKET_LIMIT)
    c.required(external.digest == cached.digest, "output_conflict", "所选交付位置已有不同内容")
    return {"export": export_id, "file": filename, "created": created, "digest": cached.digest}

