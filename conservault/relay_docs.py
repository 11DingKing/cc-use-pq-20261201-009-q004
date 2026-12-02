"""跨馆交接文书：邀约、撤回通知、受理证明与撤回到达确认。

文书都是带固定字段的 UTF-8 JSON，签发者对“去掉 signature 的规范编码”
做 Ed25519 签名（见 :mod:`conservault.signing`）。受理证明把本次送出的
文件指纹、指定接收方凭据和当时用途绑定在一起，任何一项不符都不能入账。
"""

from __future__ import annotations

import hashlib
import os
import secrets
from pathlib import Path

from . import codec as c
from . import signing
from .files import custody, safeio

FORMAT = 1
STUDIO_CREDENTIAL_KIND = "studio-credential"
RECEIVER_CREDENTIAL_KIND = "receiver-credential"
STUDIO_CREDENTIAL_ID = "studio-exchange"

OFFER_PREFIX = "offer-"
WITHDRAW_PREFIX = "withdraw-"
RECEIPT_PREFIX = "receipt-"
ACK_PREFIX = "ack-"
JSON_SUFFIX = ".json"

MAX_DOC_BYTES = c.MAX_BYTES


def signature(value):
    if type(value) is not str or not signing.SIGNATURE_HEX.fullmatch(value):
        raise c.invalid("签名须为 128 位小写十六进制")
    return value


def hex_token(value):
    if type(value) is not str or len(value) < 16 or len(value) > 64:
        raise c.invalid("随机凭证须为 16 至 64 位十六进制")
    try:
        int(value, 16)
    except ValueError:
        raise c.invalid("随机凭证须为十六进制") from None
    return value


def packet_file_name(value):
    if type(value) is not str or not value.endswith(".zip"):
        raise c.invalid("交付文件名须以 .zip 结尾")
    c.identifier(value[:-4])
    return value


def boolean(value):
    if value is not True and value is not False:
        raise c.invalid("只接受布尔值")
    return value


def credential_document(raw):
    return c.data_object(raw, {
        "format": c.integer(1, 1),
        "kind": c.options(RECEIVER_CREDENTIAL_KIND, STUDIO_CREDENTIAL_KIND),
        "credential_id": c.identifier,
        "name": c.text(160),
        "algorithm": c.options(signing.ALGORITHM),
        "public_key": c.sha,
    })


def parse_credential_bytes(data: bytes):
    return credential_document(c.read_json(data))


def read_credential_file(path) -> dict:
    target = Path(path)
    with safeio.open_root(target.parent) as folder:
        read = safeio.read_at(folder, target.name, max_size=MAX_DOC_BYTES)
    return parse_credential_bytes(read.bytes_)


def read_exchange_file(path) -> "safeio.Read":
    target = Path(path)
    with safeio.open_root(target.parent, private=True) as folder:
        return safeio.read_at(folder, target.name, max_size=MAX_DOC_BYTES, private=True)


def read_exchange_bytes(path) -> bytes:
    return read_exchange_file(path).bytes_


def offer_name(handover: str) -> str:
    return f"{OFFER_PREFIX}{handover}{JSON_SUFFIX}"


def withdraw_name(handover: str, seq: int) -> str:
    return f"{WITHDRAW_PREFIX}{handover}-{seq}{JSON_SUFFIX}"


def receipt_name(receipt_id: str) -> str:
    return f"{RECEIPT_PREFIX}{receipt_id}{JSON_SUFFIX}"


def ack_name(handover: str, seq: int) -> str:
    return f"{ACK_PREFIX}{handover}-{seq}{JSON_SUFFIX}"


def new_message_id() -> str:
    return "msg-" + secrets.token_hex(12)


def new_receipt_id() -> str:
    return "rcpt-" + secrets.token_hex(12)


def new_ack_id() -> str:
    return "ack-" + secrets.token_hex(12)


def party(receiver) -> dict:
    """从登记行或凭据文书构造接收方绑定块。"""
    return {
        "id": c.identifier(receiver["id"]),
        "credential_id": c.identifier(receiver["credential_id"]),
        "public_key": c.sha(receiver["public_key"]),
        "name": c.text(160)(receiver["name"]),
    }


def _file_binding(file_name, digest, length) -> dict:
    return {
        "name": packet_file_name(file_name),
        "sha256": c.sha(digest),
        "length": c.integer(1, safeio.MAX_FILE * 10)(length),
    }


def build_offer(*, handover, studio_credential, studio_seed_hex, receiver, purpose,
                export_id, packet_id, audience, label, file_name, digest, length,
                manifest, now) -> dict:
    doc = {
        "format": FORMAT,
        "kind": "offer",
        "msg_id": new_message_id(),
        "handover": c.identifier(handover),
        "seq": 1,
        "studio": {
            "credential_id": c.identifier(studio_credential["credential_id"]),
            "public_key": c.sha(studio_credential["public_key"]),
        },
        "receiver": party(receiver),
        "purpose": c.text(160)(purpose),
        "export": c.identifier(export_id),
        "packet": c.identifier(packet_id),
        "audience": c.options("classroom", "archive")(audience),
        "label": c.text(160)(label),
        "file": _file_binding(file_name, digest, length),
        "manifest": custody.header(manifest),
        "issued_at": c.stamp(now),
        "nonce": hex_token(secrets.token_hex(16)),
    }
    return signing.seal(doc, studio_seed_hex)


def build_withdraw(*, handover, offer_id, reason, studio_credential, studio_seed_hex,
                   now, seq=2) -> dict:
    doc = {
        "format": FORMAT,
        "kind": "withdraw",
        "msg_id": new_message_id(),
        "handover": c.identifier(handover),
        "seq": c.integer(1, 99)(seq),
        "studio": {
            "credential_id": c.identifier(studio_credential["credential_id"]),
            "public_key": c.sha(studio_credential["public_key"]),
        },
        "offer_id": c.identifier(offer_id),
        "reason": c.text(240)(reason),
        "issued_at": c.stamp(now),
        "nonce": hex_token(secrets.token_hex(16)),
    }
    return signing.seal(doc, studio_seed_hex)


def build_receipt(*, receipt_id, offer, receiver_credential, seed_hex, checks,
                  studio_cursor, now) -> dict:
    """offer 是已验签的邀约文书（含 signature 也无妨，只取约定字段）。"""
    receiver_block = {
        "id": offer["receiver"]["id"],
        "credential_id": receiver_credential["credential_id"],
        "public_key": receiver_credential["public_key"],
        "name": receiver_credential["name"],
    }
    doc = {
        "format": FORMAT,
        "kind": "receipt",
        "receipt_id": c.identifier(receipt_id),
        "handover": c.identifier(offer["handover"]),
        "offer_id": offer["msg_id"],
        "verdict": "accepted",
        "receiver": party(receiver_block),
        "purpose": offer["purpose"],
        "export": offer["export"],
        "packet": offer["packet"],
        "audience": offer["audience"],
        "label": offer["label"],
        "file": dict(offer["file"]),
        "manifest_digest": c.sha(c.checksum(offer["manifest"])),
        "checks": c.data_object(checks, {
            "file_digest": boolean,
            "length": boolean,
            "archive_layout": boolean,
            "manifest_match": boolean,
            "identity": boolean,
        }),
        "studio_cursor": c.integer(0, 10_000)(studio_cursor),
        "accepted_at": c.stamp(now),
        "nonce": hex_token(secrets.token_hex(16)),
    }
    return signing.seal(doc, seed_hex)


def build_ack(*, ack_id, withdraw, receiver_block, seed_hex, withdraw_hash,
              withdraw_ledger_seq, prior, now) -> dict:
    prior_items = c.array(
        lambda item: c.data_object(item, {
            "receipt_id": c.identifier,
            "receipt_hash": c.sha,
            "ledger_seq": c.sequence,
        }), 0, 50, unique=True)(prior)
    doc = {
        "format": FORMAT,
        "kind": "withdraw-ack",
        "ack_id": c.identifier(ack_id),
        "handover": c.identifier(withdraw["handover"]),
        "withdraw_msg_id": withdraw["msg_id"],
        "withdraw_seq": c.integer(1, 99)(withdraw["seq"]),
        "withdraw_hash": c.sha(withdraw_hash),
        "receiver": party(receiver_block),
        "ack_at": c.stamp(now),
        "withdraw_ledger_seq": c.sequence(withdraw_ledger_seq),
        "prior": prior_items,
        "nonce": hex_token(secrets.token_hex(16)),
    }
    return signing.seal(doc, seed_hex)


def _signed_envelope(raw, schema):
    doc = c.read_json(raw) if isinstance(raw, (bytes, bytearray)) else raw
    c.required(type(doc) is dict, "invalid_document", "文书必须是 JSON 对象")
    return c.data_object(doc, schema)


def nested(schema):
    return lambda value: c.data_object(value, schema)


_RECEIVER_BLOCK = {
    "id": c.identifier,
    "credential_id": c.identifier,
    "public_key": c.sha,
    "name": c.text(160),
}

_STUDIO_BLOCK = {
    "credential_id": c.identifier,
    "public_key": c.sha,
}

_FILE_BLOCK = {
    "name": packet_file_name, "sha256": c.sha,
    "length": c.integer(1, safeio.MAX_FILE * 10),
}

_CHECKS_BLOCK = {
    "file_digest": boolean, "length": boolean, "archive_layout": boolean,
    "manifest_match": boolean, "identity": boolean,
}

_PRIOR_ITEM = {
    "receipt_id": c.identifier, "receipt_hash": c.sha, "ledger_seq": c.sequence,
}

OFFER_SCHEMA = {
    "format": c.integer(1, 1), "kind": c.options("offer"), "msg_id": c.identifier,
    "handover": c.identifier, "seq": c.integer(1, 99),
    "studio": nested(_STUDIO_BLOCK),
    "receiver": nested(_RECEIVER_BLOCK),
    "purpose": c.text(160), "export": c.identifier, "packet": c.identifier,
    "audience": c.options("classroom", "archive"), "label": c.text(160),
    "file": nested(_FILE_BLOCK),
    "manifest": custody.header,
    "issued_at": c.stamp, "nonce": hex_token, "signature": signature,
}

WITHDRAW_SCHEMA = {
    "format": c.integer(1, 1), "kind": c.options("withdraw"), "msg_id": c.identifier,
    "handover": c.identifier, "seq": c.integer(1, 99),
    "studio": nested(_STUDIO_BLOCK),
    "offer_id": c.identifier, "reason": c.text(240),
    "issued_at": c.stamp, "nonce": hex_token, "signature": signature,
}

RECEIPT_SCHEMA = {
    "format": c.integer(1, 1), "kind": c.options("receipt"),
    "receipt_id": c.identifier, "handover": c.identifier, "offer_id": c.identifier,
    "verdict": c.options("accepted"),
    "receiver": nested(_RECEIVER_BLOCK),
    "purpose": c.text(160), "export": c.identifier, "packet": c.identifier,
    "audience": c.options("classroom", "archive"), "label": c.text(160),
    "file": nested(_FILE_BLOCK),
    "manifest_digest": c.sha,
    "checks": nested(_CHECKS_BLOCK),
    "studio_cursor": c.integer(0, 10_000), "accepted_at": c.stamp,
    "nonce": hex_token, "signature": signature,
}

ACK_SCHEMA = {
    "format": c.integer(1, 1), "kind": c.options("withdraw-ack"),
    "ack_id": c.identifier, "handover": c.identifier,
    "withdraw_msg_id": c.identifier, "withdraw_seq": c.integer(1, 99),
    "withdraw_hash": c.sha,
    "receiver": nested(_RECEIVER_BLOCK),
    "ack_at": c.stamp, "withdraw_ledger_seq": c.sequence,
    "prior": c.array(lambda item: c.data_object(item, _PRIOR_ITEM), 0, 50),
    "nonce": hex_token, "signature": signature,
}


def parse_offer(raw):
    return _signed_envelope(raw, OFFER_SCHEMA)


def parse_withdraw(raw):
    return _signed_envelope(raw, WITHDRAW_SCHEMA)


def parse_receipt(raw):
    return _signed_envelope(raw, RECEIPT_SCHEMA)


def parse_ack(raw):
    return _signed_envelope(raw, ACK_SCHEMA)


def raw_hash(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def protocol_names(folder_fd, prefix: str):
    return sorted(name for name in os.listdir(folder_fd)
                  if name.startswith(prefix) and name.endswith(JSON_SUFFIX)
                  and safeio.PART.fullmatch(name))
