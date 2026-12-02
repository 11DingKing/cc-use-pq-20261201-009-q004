"""发送方（修复工作室/档案管理员）侧的跨馆交接台账。

一次交接（relay_handover）把既有本地移交（handoff 行，ZIP 已写入发送
目录并核对指纹）与指定接收方的预先核实凭据、当时用途绑定起来。接收馆
离线核验实际文件后交回签名受理证明；撤回通知及其到达确认也作为文书
入账。先后关系只承认文书中的签名处理顺序证据，缺乏证据时保持待核对。
"""

from __future__ import annotations

import os
import sqlite3
from pathlib import Path

from .. import codec as c
from .. import relay_docs, signing
from ..files import packaging, safeio
from ..registry import audit
from . import handoff, permissions, staff, transfers

# 交接状态：
# offered              邀约已建（本地副本尚未完成）
# local_delivered      ZIP 已在发送目录完成本地移交
# received             已证实收讫（含撤回前已收到且顺序可证）
# withdrawing          已登记撤回，尚未取得撤回到达确认
# pending_check        撤回与受理结果的先后缺少确定证据
# withdrawn            撤回已到达对方且没有可证明的在先收讫


def _receiver_row(desk, receiver_id):
    row = desk.row("SELECT * FROM relay_receiver WHERE id=?", (c.identifier(receiver_id),))
    if row is None:
        raise c.Error("receiver_missing", "接收方尚未通过预先核实登记")
    return row


def ensure_studio_identity(vault):
    """确保发送方交换密钥与公开凭据存在，返回 (种子hex, 凭据文书, 凭据路径)。"""
    root = Path(vault.root)
    with safeio.open_root(root, private=True) as root_fd:
        safeio.mkdir_at(root_fd, "identity")
        with safeio.directory(root_fd, "identity", private=True) as identity_fd:
            key_name = "exchange-ed25519.key"
            if safeio.exists_at(identity_fd, key_name):
                seed_hex = safeio.read_at(identity_fd, key_name, max_size=128,
                                          private=True).bytes_.decode("ascii").strip()
            else:
                seed = signing.generate_seed()
                seed_hex = seed.hex()
                safeio.install_bytes(identity_fd, key_name, seed_hex.encode("ascii"))
            try:
                bytes.fromhex(seed_hex)
            except ValueError:
                raise c.Error("identity_conflict", "发送方交换密钥损坏") from None
            public = signing.public_from_seed(bytes.fromhex(seed_hex)).hex()
            credential = {
                "format": relay_docs.FORMAT,
                "kind": relay_docs.STUDIO_CREDENTIAL_KIND,
                "credential_id": relay_docs.STUDIO_CREDENTIAL_ID,
                "name": "修复材料保管仓（发送方）",
                "algorithm": signing.ALGORITHM,
                "public_key": public,
            }
            data = c.encode(credential)
            cred_name = "studio-credential.json"
            if safeio.exists_at(identity_fd, cred_name):
                existing = safeio.read_at(identity_fd, cred_name, max_size=c.MAX_BYTES,
                                          private=True)
                c.required(existing.bytes_ == data, "identity_conflict",
                           "发送方公开凭据与交换密钥不一致")
            else:
                safeio.install_bytes(identity_fd, cred_name, data)
    return seed_hex, credential, root / "identity" / cred_name


def studio_identity(desk, vault, actor):
    staff.require(desk, actor, "curator")
    _seed, credential, path = ensure_studio_identity(vault)
    return {"credential": credential, "path": str(path)}


def register_receiver(desk, actor, code, credential_path, name=None):
    staff.require(desk, actor, "curator")
    receiver_id = c.identifier(code)
    credential = relay_docs.read_credential_file(credential_path)
    c.required(credential["kind"] == relay_docs.RECEIVER_CREDENTIAL_KIND,
               "credential_kind", "登记的不是接收方身份凭据")
    display = c.text(160)(name) if name is not None else credential["name"]
    prior = desk.row("SELECT * FROM relay_receiver WHERE id=?", (receiver_id,))
    if prior is not None:
        c.required((prior["credential_id"], prior["public_key"])
                   == (credential["credential_id"], credential["public_key"]),
                   "receiver_conflict", "同一接收方编号绑定了不同凭据，须另设接收方")
        return dict(prior)
    occupied = desk.row("SELECT id FROM relay_receiver WHERE credential_id=?",
                        (credential["credential_id"],))
    c.required(occupied is None, "receiver_conflict", "该凭据已登记给其他接收方")
    desk.run(
        "INSERT INTO relay_receiver(id,name,credential_id,public_key,enabled,registered_at,registered_by) "
        "VALUES (?,?,?,?,1,?,?)",
        (receiver_id, display, credential["credential_id"], credential["public_key"],
         desk.now, actor),
    )
    audit(desk, "receiver_registered", actor, receiver_id,
          {"credential_id": credential["credential_id"], "public_key": credential["public_key"]})
    return dict(_receiver_row(desk, receiver_id))


def set_receiver_enabled(desk, actor, code, enabled):
    staff.require(desk, actor, "curator")
    row = _receiver_row(desk, code)
    if bool(row["enabled"]) != bool(enabled):
        desk.run("UPDATE relay_receiver SET enabled=? WHERE id=?", (int(enabled), code))
        audit(desk, "receiver_changed", actor, code, {"enabled": int(enabled)})
    return dict(_receiver_row(desk, code))


def list_receivers(desk, actor, after, limit):
    staff.require(desk, actor, "curator")
    rows = desk.list("SELECT * FROM relay_receiver WHERE id>? ORDER BY id LIMIT ?",
                     (after, limit + 1))
    entries = [dict(row) for row in rows[:limit]]
    return {"receivers": entries, "next": entries[-1]["id"] if len(rows) > limit else None}


def _directory_identity(vault, raw):
    folder = handoff.destination(vault, raw)
    with safeio.open_root(folder, private=True) as fd:
        device, inode = handoff.identity(fd)
    return folder, device, inode


def _write_protocol_file(folder, file_name, data, expected_hash=None):
    with safeio.open_root(folder, private=True) as fd:
        if safeio.exists_at(fd, file_name):
            existing = safeio.read_at(fd, file_name, max_size=c.MAX_BYTES, private=True)
            c.required(expected_hash is None or existing.digest == expected_hash,
                       "handover_conflict", "发送目录中的交接文书与登记内容不符", file=file_name)
            c.required(existing.bytes_ == data or expected_hash is not None,
                       "handover_conflict", "发送目录中的交接文书内容不一致", file=file_name)
        else:
            safeio.install_bytes(fd, file_name, data)


def open_handover(registry, vault, actor, handover_id, export_id, receiver_id,
                  purpose, directory_raw, now):
    handover_id = c.identifier(handover_id)
    export_id = c.identifier(export_id)
    receiver_id = c.identifier(receiver_id)
    purpose = c.text(160)(purpose)
    folder, device, inode = _directory_identity(vault, directory_raw)

    with registry.transaction(now) as desk:
        staff.require(desk, actor, "curator")
        receiver = _receiver_row(desk, receiver_id)
        c.required(receiver["enabled"] == 1, "receiver_disabled", "指定接收方凭据已停用")
        entry = transfers.lookup(desk, export_id)
        transfers.check_access(desk, actor, entry)
        c.required(entry["state"] == "ready" and entry["digest"] is not None,
                   "not_ready", "交付包还未核验完成")
        prior = desk.row("SELECT * FROM relay_handover WHERE id=?", (handover_id,))
        if prior is not None:
            c.required((prior["export"], prior["receiver"], prior["purpose"],
                        prior["directory_device"], prior["directory_inode"])
                       == (export_id, receiver_id, purpose, device, inode),
                       "handover_conflict", "交接编号绑定不同的包、接收方、用途或目录")

    seed_hex, studio_credential, _path = ensure_studio_identity(vault)

    # 实际发送：复用既有本地移交的全部完整性、幂等与崩溃恢复规则。
    delivered = handoff.deliver(registry, vault, actor, handover_id, export_id,
                                directory_raw, now)

    created = False
    with registry.transaction(now) as desk:
        prior = desk.row("SELECT * FROM relay_handover WHERE id=?", (handover_id,))
        if prior is None:
            entry = transfers.lookup(desk, export_id)
            packet = permissions.record(desk, entry["packet"])
            chosen = c.decode(packet["selection"])
            manifest = packaging.content_manifest(packet, chosen)
            receiver = dict(_receiver_row(desk, receiver_id))
            offer = relay_docs.build_offer(
                handover=handover_id, studio_credential=studio_credential,
                studio_seed_hex=seed_hex, receiver=receiver, purpose=purpose,
                export_id=export_id, packet_id=packet["id"], audience=packet["audience"],
                label=packet["label"], file_name=delivered["file"],
                digest=delivered["digest"], length=entry["length"],
                manifest=manifest, now=desk.now)
            offer_bytes = c.encode(offer)
            offer_hash = relay_docs.raw_hash(offer_bytes)
            desk.run(
                "INSERT INTO relay_handover(id,export,handoff_id,receiver,purpose,"
                "directory_device,directory_inode,file_name,file_digest,file_length,"
                "manifest,offer_doc,offer_hash,state,ordering,opened_by,opened_at,updated_at) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?, 'local_delivered','none',?,?,?)",
                (handover_id, export_id, handover_id, receiver_id, purpose, device, inode,
                 delivered["file"], delivered["digest"], entry["length"],
                 c.serialize(manifest), c.serialize(offer), offer_hash,
                 actor, desk.now, desk.now))
            desk.run(
                "INSERT INTO relay_document(handover,direction,kind,doc_id,seq,file_name,"
                "doc_hash,raw,signer_credential,signer_public,signature_valid,binding_ok,"
                "verdict,detail,ingested_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (handover_id, "outbound", "offer", offer["msg_id"], 1,
                 relay_docs.offer_name(handover_id), offer_hash, offer_bytes.decode("utf-8"),
                 studio_credential["credential_id"], studio_credential["public_key"],
                 1, 1, "offer_sent",
                 c.serialize({"file": delivered["file"], "digest": delivered["digest"]}),
                 desk.now))
            audit(desk, "handover_opened", actor, handover_id,
                  {"export": export_id, "receiver": receiver_id, "purpose": purpose,
                   "digest": delivered["digest"], "offer": offer["msg_id"]})
            offer_name = relay_docs.offer_name(handover_id)
            offer_bytes_to_write = offer_bytes
            offer_id = offer["msg_id"]
            created = True
        else:
            offer_name = relay_docs.offer_name(handover_id)
            offer_bytes_to_write = prior["offer_doc"].encode("utf-8")
            offer_id = c.decode(prior["offer_doc"])["msg_id"]
    _write_protocol_file(folder, offer_name, offer_bytes_to_write)

    return {
        "handover": handover_id, "state": "local_delivered", "export": export_id,
        "receiver": receiver_id, "purpose": purpose, "file": delivered["file"],
        "digest": delivered["digest"], "length": delivered.get("length"),
        "handoff_replayed": delivered["replayed"], "offer_file": offer_name,
        "offer_id": offer_id, "created": created,
    }


def _scope_check(desk, actor, handover_row):
    worker = staff.require(desk, actor)
    if worker["role"] == "curator" or actor == handover_row["opened_by"]:
        return worker
    operator = desk.row("SELECT actor FROM handoff WHERE id=?", (handover_row["handoff_id"],))
    if operator is not None and actor == operator["actor"]:
        return worker
    raise c.Error("outside_scope", "当前岗位不能查阅或办理该交接")


def withdraw(registry, vault, actor, handover_id, reason, directory_raw, now):
    handover_id = c.identifier(handover_id)
    reason = c.text(240)(reason)
    folder, device, inode = _directory_identity(vault, directory_raw)
    seed_hex, studio_credential, _path = ensure_studio_identity(vault)

    with registry.transaction(now) as desk:
        row = desk.row("SELECT * FROM relay_handover WHERE id=?", (handover_id,))
        c.required(row is not None, "handover_missing", "找不到已登记的交接")
        _scope_check(desk, actor, row)
        c.required((device, inode) == (row["directory_device"], row["directory_inode"]),
                   "handover_conflict", "交接发送目录已经更换")
        if row["state"] == "received":
            raise c.Error("already_received", "已有证实收讫的受理证明，不能撤回该交接")
        if row["withdraw_at"] is not None:
            w_name = relay_docs.withdraw_name(handover_id, row["withdraw_seq"])
            w_bytes = row["withdraw_doc"].encode("utf-8")
            w_id = c.decode(row["withdraw_doc"])["msg_id"]
            state = row["state"]
            replayed = True
        else:
            offer = c.decode(row["offer_doc"])
            document = relay_docs.build_withdraw(
                handover=handover_id, offer_id=offer["msg_id"], reason=reason,
                studio_credential=studio_credential, studio_seed_hex=seed_hex,
                now=desk.now)
            w_bytes = c.encode(document)
            w_hash = relay_docs.raw_hash(w_bytes)
            w_name = relay_docs.withdraw_name(handover_id, 2)
            w_id = document["msg_id"]
            desk.run(
                "UPDATE relay_handover SET withdraw_at=?,withdraw_reason=?,withdraw_seq=?,"
                "withdraw_doc=?,withdraw_hash=?,state='withdrawing',ordering='none',"
                "updated_at=? WHERE id=?",
                (desk.now, reason, 2, c.serialize(document), w_hash, desk.now, handover_id))
            desk.run(
                "INSERT INTO relay_document(handover,direction,kind,doc_id,seq,file_name,"
                "doc_hash,raw,signer_credential,signer_public,signature_valid,binding_ok,"
                "verdict,detail,ingested_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (handover_id, "outbound", "withdraw", document["msg_id"], 2, w_name, w_hash,
                 w_bytes.decode("utf-8"), studio_credential["credential_id"],
                 studio_credential["public_key"], 1, 1, "withdrawal_sent",
                 c.serialize({"reason": reason}), desk.now))
            audit(desk, "handover_withdraw_requested", actor, handover_id,
                  {"reason": reason, "withdraw": document["msg_id"]})
            state = "withdrawing"
            replayed = False
    _write_protocol_file(folder, w_name, w_bytes)
    return {"handover": handover_id, "state": state, "withdraw_file": w_name,
            "withdraw_id": w_id, "replayed": replayed}


# ---------------------------------------------------------------- 文书入账与核对

def _save_document(desk, *, handover, direction, kind, doc_id, seq, file_name,
                   doc_hash, raw_text, signer_credential, signer_public,
                   signature_valid, binding_ok, verdict, detail, now):
    existing = desk.row(
        "SELECT * FROM relay_document WHERE direction=? AND kind=? AND doc_id=?",
        (direction, kind, doc_id))
    if existing is not None:
        return dict(existing), True
    try:
        desk.run(
            "INSERT INTO relay_document(handover,direction,kind,doc_id,seq,file_name,"
            "doc_hash,raw,signer_credential,signer_public,signature_valid,binding_ok,"
            "verdict,detail,ingested_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (handover, direction, kind, doc_id, seq, file_name, doc_hash, raw_text,
             signer_credential, signer_public, int(signature_valid), int(binding_ok),
             verdict, c.serialize(detail), now))
    except sqlite3.IntegrityError:
        row = desk.row(
            "SELECT * FROM relay_document WHERE direction=? AND kind=? AND doc_id=?",
            (direction, kind, doc_id))
        return dict(row), True
    row = desk.row(
        "SELECT * FROM relay_document WHERE direction=? AND kind=? AND doc_id=?",
        (direction, kind, doc_id))
    return dict(row), False


def _outcome(file_name, *, verdict, handover=None, doc_id=None, state=None,
             ordering=None, problems=None, duplicate=False, **extra):
    result = {"file": file_name, "verdict": verdict, "duplicate": duplicate}
    if handover is not None:
        result["handover"] = handover
    if doc_id is not None:
        result["doc_id"] = doc_id
    if state is not None:
        result["state"] = state
    if ordering is not None:
        result["ordering"] = ordering
    if problems:
        result["problems"] = problems
    result.update(extra)
    return result


def _evaluate(desk, handover_row):
    """根据已入账文书计算交接的有效状态与先后顺序证据。"""
    hid = handover_row["id"]
    if handover_row["withdraw_at"] is None:
        if handover_row["receipt_id"]:
            return "received", "active"
        return handover_row["state"] if handover_row["state"] in ("offered", "local_delivered") \
            else "local_delivered", "none"

    ack = desk.row(
        "SELECT * FROM relay_document WHERE handover=? AND direction='inbound' "
        "AND kind='withdraw-ack' AND binding_ok=1 ORDER BY id DESC LIMIT 1", (hid,))
    if ack is None:
        if handover_row["receipt_id"]:
            return "pending_check", "awaiting_order_evidence"
        return "withdrawing", "none"

    ack_doc = c.decode(ack["raw"])
    prior = ack_doc.get("prior", [])
    for item in prior:
        receipt = desk.row(
            "SELECT * FROM relay_document WHERE handover=? AND direction='inbound' "
            "AND kind='receipt' AND doc_id=? AND doc_hash=? AND binding_ok=1",
            (hid, item["receipt_id"], item["receipt_hash"]))
        if receipt is not None and item["ledger_seq"] < ack_doc["withdraw_ledger_seq"]:
            return "received", "before_withdrawal_proven"
    if prior:
        # 对方声称撤回前已有受理，但对应可核实材料尚未到达或对不上
        return "pending_check", "awaiting_order_evidence"
    return "withdrawn", "withdrawal_acknowledged"


def _persist_evaluation(desk, handover_id, now, actor=None):
    row = desk.row("SELECT * FROM relay_handover WHERE id=?", (handover_id,))
    state, ordering = _evaluate(desk, row)
    if (row["state"], row["ordering"]) != (state, ordering):
        desk.run("UPDATE relay_handover SET state=?,ordering=?,updated_at=? WHERE id=?",
                 (state, ordering, now, handover_id))
        if actor is not None:
            audit(desk, "handover_reconciled", actor, handover_id,
                  {"from_state": row["state"], "to_state": state, "ordering": ordering})
    return state, ordering


def _ingest_receipt(desk, doc, raw, file_name, doc_hash, actor, now):
    raw_text = raw.decode("utf-8")
    try:
        receipt = relay_docs.parse_receipt(doc)
    except c.Error as exc:
        _save_document(desk, handover=None, direction="inbound", kind="receipt",
                       doc_id="raw-" + doc_hash[:32], seq=None, file_name=file_name,
                       doc_hash=doc_hash, raw_text=raw_text, signer_credential=None,
                       signer_public=None, signature_valid=0, binding_ok=0,
                       verdict="rejected_schema", detail={"code": exc.code}, now=now)
        return _outcome(file_name, verdict="rejected_schema", problems=[exc.code])

    hid = receipt["handover"]
    claimed = receipt["receiver"]
    try:
        signing.open_document(doc, claimed["public_key"])
        signature_valid = True
    except c.Error:
        signature_valid = False

    row = desk.row("SELECT * FROM relay_handover WHERE id=?", (hid,))
    if not signature_valid:
        _save_document(desk, handover=hid if row else None, direction="inbound",
                       kind="receipt", doc_id=receipt["receipt_id"], seq=None,
                       file_name=file_name, doc_hash=doc_hash, raw_text=raw_text,
                       signer_credential=claimed["credential_id"],
                       signer_public=claimed["public_key"], signature_valid=0,
                       binding_ok=0, verdict="invalid_signature", detail={}, now=now)
        return _outcome(file_name, verdict="invalid_signature", handover=hid,
                        doc_id=receipt["receipt_id"])

    if row is None:
        _save_document(desk, handover=None, direction="inbound", kind="receipt",
                       doc_id=receipt["receipt_id"], seq=None, file_name=file_name,
                       doc_hash=doc_hash, raw_text=raw_text,
                       signer_credential=claimed["credential_id"],
                       signer_public=claimed["public_key"], signature_valid=1,
                       binding_ok=0, verdict="unknown_handover", detail={}, now=now)
        return _outcome(file_name, verdict="unknown_handover", handover=hid,
                        doc_id=receipt["receipt_id"])

    receiver = _receiver_row(desk, row["receiver"])
    manifest = c.decode(row["manifest"])
    problems = []
    if (claimed["id"], claimed["credential_id"], claimed["public_key"]) != \
       (row["receiver"], receiver["credential_id"], receiver["public_key"]):
        problems.append("receiver_mismatch")
    if receipt["export"] != row["export"]:
        problems.append("export_mismatch")
    if receipt["packet"] != manifest["packet"]:
        problems.append("packet_mismatch")
    if receipt["audience"] != manifest["audience"]:
        problems.append("audience_mismatch")
    if receipt["purpose"] != row["purpose"]:
        problems.append("purpose_mismatch")
    binding_file = receipt["file"]
    if (binding_file["name"], binding_file["sha256"], binding_file["length"]) != \
       (row["file_name"], row["file_digest"], row["file_length"]):
        problems.append("file_binding_mismatch")
    if receipt["manifest_digest"] != c.checksum(manifest):
        problems.append("manifest_binding_mismatch")
    if not all(receipt["checks"].values()):
        problems.append("receiver_checks_failed")

    if problems:
        _save_document(desk, handover=hid, direction="inbound", kind="receipt",
                       doc_id=receipt["receipt_id"], seq=None, file_name=file_name,
                       doc_hash=doc_hash, raw_text=raw_text,
                       signer_credential=claimed["credential_id"],
                       signer_public=claimed["public_key"], signature_valid=1,
                       binding_ok=0, verdict="binding_rejected",
                       detail={"problems": problems}, now=now)
        audit(desk, "handover_document_rejected", actor, hid,
              {"file": file_name, "doc": receipt["receipt_id"], "problems": problems})
        return _outcome(file_name, verdict="binding_rejected", handover=hid,
                        doc_id=receipt["receipt_id"], problems=problems,
                        state=row["state"])

    saved, duplicate = _save_document(
        desk, handover=hid, direction="inbound", kind="receipt",
        doc_id=receipt["receipt_id"], seq=None, file_name=file_name, doc_hash=doc_hash,
        raw_text=raw_text, signer_credential=claimed["credential_id"],
        signer_public=claimed["public_key"], signature_valid=1, binding_ok=1,
        verdict="receipt_recorded",
        detail={"checks": receipt["checks"], "studio_cursor": receipt["studio_cursor"]},
        now=now)
    if duplicate:
        state, ordering = _evaluate(desk, row)
        return _outcome(file_name, verdict="duplicate", handover=hid,
                        doc_id=receipt["receipt_id"], state=state, ordering=ordering,
                        duplicate=True)

    desk.run("UPDATE relay_handover SET receipt_id=?,receipt_hash=?,receipt_seen_at=?,"
             "updated_at=? WHERE id=?",
             (receipt["receipt_id"], doc_hash, now, now, hid))
    audit(desk, "handover_receipt_recorded", actor, hid,
          {"receipt": receipt["receipt_id"], "digest": binding_file["sha256"]})
    state, ordering = _persist_evaluation(desk, hid, now, actor)
    return _outcome(file_name, verdict="receipt_recorded", handover=hid,
                    doc_id=receipt["receipt_id"], state=state, ordering=ordering)


def _ingest_ack(desk, doc, raw, file_name, doc_hash, actor, now):
    raw_text = raw.decode("utf-8")
    try:
        ack = relay_docs.parse_ack(doc)
    except c.Error as exc:
        _save_document(desk, handover=None, direction="inbound", kind="withdraw-ack",
                       doc_id="raw-" + doc_hash[:32], seq=None, file_name=file_name,
                       doc_hash=doc_hash, raw_text=raw_text, signer_credential=None,
                       signer_public=None, signature_valid=0, binding_ok=0,
                       verdict="rejected_schema", detail={"code": exc.code}, now=now)
        return _outcome(file_name, verdict="rejected_schema", problems=[exc.code])

    hid = ack["handover"]
    claimed = ack["receiver"]
    try:
        signing.open_document(doc, claimed["public_key"])
        signature_valid = True
    except c.Error:
        signature_valid = False

    row = desk.row("SELECT * FROM relay_handover WHERE id=?", (hid,))
    if not signature_valid:
        _save_document(desk, handover=hid if row else None, direction="inbound",
                       kind="withdraw-ack", doc_id=ack["ack_id"], seq=ack["withdraw_seq"],
                       file_name=file_name, doc_hash=doc_hash, raw_text=raw_text,
                       signer_credential=claimed["credential_id"],
                       signer_public=claimed["public_key"], signature_valid=0,
                       binding_ok=0, verdict="invalid_signature", detail={}, now=now)
        return _outcome(file_name, verdict="invalid_signature", handover=hid,
                        doc_id=ack["ack_id"])
    if row is None:
        _save_document(desk, handover=None, direction="inbound", kind="withdraw-ack",
                       doc_id=ack["ack_id"], seq=ack["withdraw_seq"], file_name=file_name,
                       doc_hash=doc_hash, raw_text=raw_text,
                       signer_credential=claimed["credential_id"],
                       signer_public=claimed["public_key"], signature_valid=1,
                       binding_ok=0, verdict="unknown_handover", detail={}, now=now)
        return _outcome(file_name, verdict="unknown_handover", handover=hid,
                        doc_id=ack["ack_id"])

    receiver = _receiver_row(desk, row["receiver"])
    problems = []
    if (claimed["id"], claimed["credential_id"], claimed["public_key"]) != \
       (row["receiver"], receiver["credential_id"], receiver["public_key"]):
        problems.append("receiver_mismatch")
    if row["withdraw_at"] is None:
        problems.append("withdrawal_unknown")
    else:
        withdraw_doc = c.decode(row["withdraw_doc"])
        if ack["withdraw_seq"] != row["withdraw_seq"]:
            problems.append("withdraw_seq_mismatch")
        if ack["withdraw_msg_id"] != withdraw_doc["msg_id"]:
            problems.append("withdraw_msg_mismatch")
        if ack["withdraw_hash"] != row["withdraw_hash"]:
            problems.append("withdraw_hash_mismatch")

    if problems:
        _save_document(desk, handover=hid, direction="inbound", kind="withdraw-ack",
                       doc_id=ack["ack_id"], seq=ack["withdraw_seq"], file_name=file_name,
                       doc_hash=doc_hash, raw_text=raw_text,
                       signer_credential=claimed["credential_id"],
                       signer_public=claimed["public_key"], signature_valid=1,
                       binding_ok=0, verdict="binding_rejected",
                       detail={"problems": problems}, now=now)
        audit(desk, "handover_document_rejected", actor, hid,
              {"file": file_name, "doc": ack["ack_id"], "problems": problems})
        return _outcome(file_name, verdict="binding_rejected", handover=hid,
                        doc_id=ack["ack_id"], problems=problems, state=row["state"])

    saved, duplicate = _save_document(
        desk, handover=hid, direction="inbound", kind="withdraw-ack",
        doc_id=ack["ack_id"], seq=ack["withdraw_seq"], file_name=file_name,
        doc_hash=doc_hash, raw_text=raw_text,
        signer_credential=claimed["credential_id"], signer_public=claimed["public_key"],
        signature_valid=1, binding_ok=1, verdict="ack_recorded",
        detail={"prior": ack["prior"], "withdraw_ledger_seq": ack["withdraw_ledger_seq"]},
        now=now)
    if duplicate:
        state, ordering = _evaluate(desk, row)
        return _outcome(file_name, verdict="duplicate", handover=hid,
                        doc_id=ack["ack_id"], state=state, ordering=ordering, duplicate=True)

    desk.run("UPDATE relay_handover SET withdraw_ack_id=?,withdraw_reached_at=COALESCE("
             "withdraw_reached_at,?),updated_at=? WHERE id=?",
             (ack["ack_id"], now, now, hid))
    audit(desk, "handover_withdraw_acknowledged", actor, hid,
          {"ack": ack["ack_id"], "prior": len(ack["prior"])})
    state, ordering = _persist_evaluation(desk, hid, now, actor)
    return _outcome(file_name, verdict="ack_recorded", handover=hid,
                    doc_id=ack["ack_id"], state=state, ordering=ordering,
                    prior=len(ack["prior"]))


def ingest_document(desk, raw, file_name, actor, now):
    doc_hash = relay_docs.raw_hash(raw)
    try:
        parsed = c.read_json(raw)
        c.required(type(parsed) is dict, "invalid_document", "文书必须是 JSON 对象")
    except c.Error as exc:
        _save_document(desk, handover=None, direction="inbound", kind="unknown",
                       doc_id="file-" + doc_hash[:32], seq=None, file_name=file_name,
                       doc_hash=doc_hash, raw_text=raw.decode("utf-8", "replace"),
                       signer_credential=None, signer_public=None, signature_valid=0,
                       binding_ok=0, verdict="invalid_json", detail={"code": exc.code},
                       now=now)
        return _outcome(file_name, verdict="invalid_json", problems=[exc.code])
    kind = parsed.get("kind")
    if kind == "receipt":
        return _ingest_receipt(desk, parsed, raw, file_name, doc_hash, actor, now)
    if kind == "withdraw-ack":
        return _ingest_ack(desk, parsed, raw, file_name, doc_hash, actor, now)
    _save_document(desk, handover=None, direction="inbound", kind="unknown",
                  doc_id="file-" + doc_hash[:32], seq=None, file_name=file_name,
                  doc_hash=doc_hash, raw_text=raw.decode("utf-8", "replace"),
                  signer_credential=None, signer_public=None, signature_valid=0,
                  binding_ok=0, verdict="unknown_kind", detail={"kind": kind}, now=now)
    return _outcome(file_name, verdict="unknown_kind", problems=[str(kind)])


def ingest_path(desk, actor, document_path):
    staff.require(desk, actor, "curator")
    read = relay_docs.read_exchange_file(document_path)
    return ingest_document(desk, read.bytes_, Path(document_path).name, actor, desk.now)


def collect(desk, vault, actor, directory_raw):
    staff.require(desk, actor, "curator")
    folder = handoff.destination(vault, directory_raw)
    with safeio.open_root(folder, private=True) as fd:
        names = sorted(
            name for name in os.listdir(fd)
            if (name.startswith(relay_docs.RECEIPT_PREFIX)
                or name.startswith(relay_docs.ACK_PREFIX))
            and name.endswith(relay_docs.JSON_SUFFIX) and safeio.PART.fullmatch(name))
        outcomes = []
        for name in names:
            read = safeio.read_at(fd, name, max_size=relay_docs.MAX_DOC_BYTES, private=True)
            outcomes.append(ingest_document(desk, read.bytes_, name, actor, desk.now))
    return {"directory": str(folder), "processed": len(names), "outcomes": outcomes}


# ---------------------------------------------------------------- 查询与核对

def _load_checked(desk, actor, handover_id):
    row = desk.row("SELECT * FROM relay_handover WHERE id=?", (c.identifier(handover_id),))
    c.required(row is not None, "handover_missing", "找不到已登记的交接")
    _scope_check(desk, actor, row)
    return row


def status(desk, actor, handover_id):
    row = _load_checked(desk, actor, handover_id)
    receiver = dict(_receiver_row(desk, row["receiver"]))
    local = desk.row("SELECT id,actor,completed,digest FROM handoff WHERE id=?",
                     (row["handoff_id"],))
    export = desk.row("SELECT id,state,digest,length FROM export WHERE id=?", (row["export"],))
    state, ordering = _evaluate(desk, row)
    receipt_doc = None
    if row["receipt_id"]:
        saved = desk.row(
            "SELECT raw FROM relay_document WHERE handover=? AND kind='receipt' "
            "AND doc_id=? AND binding_ok=1 ORDER BY id DESC LIMIT 1",
            (row["id"], row["receipt_id"]))
        if saved:
            receipt_doc = c.decode(saved["raw"])
    counts = {
        r["kind"] + ":" + r["verdict"]: r["n"]
        for r in desk.list(
            "SELECT kind,verdict,count(*) AS n FROM relay_document WHERE handover=? "
            "GROUP BY kind,verdict", (row["id"],))
    }
    return {
        "handover": dict(row),
        "effective_state": state,
        "ordering": ordering,
        "receiver": receiver,
        "local_handoff": {
            "id": local["id"], "actor": local["actor"],
            "completed": local["completed"], "digest": local["digest"],
            "state": "completed" if local["completed"] is not None else "completion_unconfirmed",
        },
        "export": dict(export) if export else None,
        "receipt": receipt_doc,
        "document_counts": counts,
    }


def documents(desk, actor, handover_id):
    row = _load_checked(desk, actor, handover_id)
    rows = desk.list(
        "SELECT id,direction,kind,doc_id,seq,file_name,doc_hash,signer_credential,"
        "signer_public,signature_valid,binding_ok,verdict,detail,ingested_at,raw "
        "FROM relay_document WHERE handover=? ORDER BY id", (row["id"],))
    result = []
    for item in rows:
        entry = {key: item[key] for key in item.keys() if key != "raw"}
        entry["detail"] = c.decode(item["detail"])
        try:
            entry["document"] = c.decode(item["raw"])
        except c.Error:
            entry["document"] = None
        result.append(entry)
    return {"handover": row["id"], "documents": result}


def receipt_view(desk, actor, handover_id):
    row = _load_checked(desk, actor, handover_id)
    c.required(row["receipt_id"] is not None, "receipt_missing", "该交接还没有入账的受理证明")
    saved = desk.row(
        "SELECT * FROM relay_document WHERE handover=? AND kind='receipt' "
        "AND doc_id=? AND binding_ok=1 ORDER BY id DESC LIMIT 1",
        (row["id"], row["receipt_id"]))
    c.required(saved is not None, "receipt_missing", "受理证明未通过绑定核对")
    receipt = c.decode(saved["raw"])
    receiver = _receiver_row(desk, row["receiver"])
    verified = signing.open_document(receipt, receiver["public_key"])
    return {
        "handover": row["id"], "receipt": receipt,
        "verification": {
            "signature_valid": True,
            "signer_credential": receiver["credential_id"],
            "designated_receiver": row["receiver"],
            "bound_file": {"name": row["file_name"], "sha256": row["file_digest"],
                           "length": row["file_length"]},
            "purpose": row["purpose"],
            "ordering": row["ordering"],
            "state": row["state"],
        },
        "unsigned": verified,
    }


def listing(desk, actor, *, export_id, state, after, limit):
    worker = staff.require(desk, actor)
    clauses = ["h.id>?"]
    args = [after]
    if worker["role"] != "curator":
        clauses.append("(h.opened_by=? OR ho.actor=?)")
        args.extend([actor, actor])
    if export_id is not None:
        clauses.append("h.export=?")
        args.append(c.identifier(export_id))
    if state is not None:
        clauses.append("h.state=?")
        args.append(state)
    rows = desk.list(
        "SELECT h.*, r.name AS receiver_name, r.credential_id AS receiver_credential, "
        "ho.actor AS operator, ho.completed AS local_completed "
        "FROM relay_handover h "
        "JOIN relay_receiver r ON h.receiver=r.id "
        "JOIN handoff ho ON h.handoff_id=ho.id "
        "WHERE " + " AND ".join(clauses) + " ORDER BY h.id LIMIT ?",
        (*args, limit + 1))
    entries = [dict(row) for row in rows[:limit]]
    return {"handovers": entries, "next": entries[-1]["id"] if len(rows) > limit else None}
