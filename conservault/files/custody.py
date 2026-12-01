from __future__ import annotations

import io
import zipfile

from .. import codec as c
from ..collections import permissions, staff, transfers
from . import packaging, safeio
from .vault import PACKET_LIMIT


def describe_record(desk, actor, export_id):
    staff.require(desk, actor, "curator", "reviewer")
    entry = transfers.lookup(desk, export_id)
    c.required(entry["digest"] is not None, "not_ready", "交付尚未建立封存指纹")
    packet = permissions.record(desk, entry["packet"])
    handoffs = desk.list("SELECT id,completed,digest FROM handoff WHERE export=? ORDER BY id LIMIT 51", (export_id,))
    return {
        "format": 1, "export": export_id, "sha256": entry["digest"], "length": entry["length"],
        "manifest": packaging.content_manifest(packet, c.decode(packet["selection"])),
        "export_state_at_issue": entry["state"], "approval_state_at_issue": packet["state"],
        "history_through": desk.row("SELECT coalesce(max(id),0) FROM audit")[0],
        "handoffs": [dict(row) for row in handoffs[:50]], "more_handoffs": len(handoffs)>50,
    }


def parse_file(raw):
    item = c.data_object(raw, {
        "path": safeio.relative, "length": c.integer(1, safeio.MAX_FILE), "digest": c.sha,
        "display": c.text(160), "classification": c.options("scan", "preview", "provenance"),
        "derived_from": c.Optional(lambda v: None if v is None else safeio.relative(v), None),
    })
    return item


def bundle_shape(data):
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        selected = [entry for entry in archive.infolist() if entry.filename == packaging.INDEX]
        c.required(len(selected)==1 and selected[0].file_size<=c.MAX_BYTES and selected[0].compress_type==zipfile.ZIP_STORED,
                   "archive_layout", "交付清单缺失或结构不符")
        return c.read_json(archive.read(selected[0]))


def header(raw):
    expected = c.data_object(raw, {
        "format": c.integer(1,1), "item": c.identifier, "revision": c.sequence,
        "audience": c.options("classroom", "archive"), "packet": c.identifier,
        "files": c.array(parse_file, 1, safeio.MAX_ITEMS),
    })
    seen = set()
    for spec in expected["files"]:
        folded = spec["path"].casefold()
        c.required(folded not in seen, "archive_layout", "清单路径重复")
        seen.add(folded)
        c.required(spec["path"].split("/")[0] == spec["classification"] and "/" in spec["path"],
                   "archive_layout", "分类和归档路径不符")
        if expected["audience"] == "classroom":
            c.required(spec["classification"] == "preview" and spec["derived_from"] is None,
                       "archive_layout", "课堂包索引含不应披露的字段")
            if "derived_from" in spec:
                spec.pop("derived_from")
    c.required(raw == expected, "archive_layout", "原始交付清单不符合规范")
    return expected


def verify(path, fingerprint):
    with safeio.open_root(path.parent) as folder:
        value = safeio.read_at(folder, path.name, max_size=PACKET_LIMIT)
    c.required(value.digest == fingerprint, "packet_integrity", "离线副本与记录的交付指纹不符")
    try:
        proof = header(bundle_shape(value.bytes_))
    except (zipfile.BadZipFile, RuntimeError, NotImplementedError, KeyError):
        raise c.Error("archive_layout", "无法读取离线交付文件") from None
    packaging.check_archive(value.bytes_, proof)
    return {
        "sha256": value.digest, "length": value.size, "audience": proof["audience"],
        "item": proof["item"], "revision": proof["revision"], "packet": proof["packet"],
        "files": len(proof["files"]), "matches_recorded_fingerprint": True,
    }
