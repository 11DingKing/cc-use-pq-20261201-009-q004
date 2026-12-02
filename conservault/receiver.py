"""接收馆工作站：持有预先核实的身份凭据，离线核验实际文件，出具签名受理
证明，并记录邀约/撤回的本地处理顺序。

接收馆是独立于发送方保管仓的工作站（独立根目录与台账）。它只信任通过
受控途径预置的发送方公钥；受理证明由接收凭据私钥签名，内容绑定邀约中的
文件指纹、指定接收方和用途。
"""

from __future__ import annotations

import os
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path

from . import codec as c
from . import relay_docs, signing
from .files import packaging, safeio
from .files.vault import PACKET_LIMIT

LEDGER_SCHEMA = """
CREATE TABLE IF NOT EXISTS event (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  kind TEXT NOT NULL,
  handover TEXT NOT NULL,
  doc_id TEXT,
  doc_hash TEXT,
  ref_id TEXT,
  doc TEXT,
  at INTEGER NOT NULL
) STRICT;
CREATE INDEX IF NOT EXISTS event_handover_order ON event(handover,seq);
"""


class Station:
    def __init__(self, root):
        self.root = Path(root)
        self.identity_dir = self.root / "identity"
        self.key_path = self.identity_dir / "ed25519.key"
        self.credential_path = self.identity_dir / "credential.json"
        self.studio_pin_path = self.identity_dir / "studio-credential.json"
        self.db_path = self.root / "ledger.sqlite"

    # ------------------------------------------------------------ 开设与凭据

    @classmethod
    def create(cls, root, credential_id, name, studio_credential=None):
        root = Path(root)
        parent = root.parent
        with safeio.open_root(parent) as parent_fd:
            safeio.mkdir_at(parent_fd, root.name)
        station = cls(root)
        with safeio.open_root(root, private=True) as root_fd:
            safeio.mkdir_at(root_fd, "identity")
            with safeio.directory(root_fd, "identity", private=True) as identity_fd:
                seed = signing.generate_seed()
                public = signing.public_from_seed(seed)
                credential = {
                    "format": relay_docs.FORMAT,
                    "kind": relay_docs.RECEIVER_CREDENTIAL_KIND,
                    "credential_id": c.identifier(credential_id),
                    "name": c.text(160)(name),
                    "algorithm": signing.ALGORITHM,
                    "public_key": public.hex(),
                }
                safeio.install_bytes(identity_fd, "ed25519.key", seed.hex().encode("ascii"))
                safeio.install_bytes(identity_fd, "credential.json", c.encode(credential))
        station._initialize_db()
        pinned = False
        if studio_credential is not None:
            station.pin_studio(studio_credential)
            pinned = True
        return {
            "root": str(root),
            "credential": credential,
            "credential_file": str(station.credential_path),
            "studio_pinned": pinned,
        }

    def _initialize_db(self):
        with self._db() as db:
            db.executescript(LEDGER_SCHEMA)
        try:
            os.chmod(self.db_path, 0o600)
        except OSError:
            pass

    @contextmanager
    def _db(self):
        db = sqlite3.connect(str(self.db_path), isolation_level=None, timeout=5)
        try:
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA journal_mode=DELETE")
            db.execute("PRAGMA synchronous=FULL")
            yield db
        finally:
            db.close()

    def credential(self, credential_id=None):
        with safeio.open_root(self.identity_dir, private=True) as fd:
            data = safeio.read_at(fd, self.credential_path.name, max_size=c.MAX_BYTES,
                                  private=True).bytes_
        doc = relay_docs.parse_credential_bytes(data)
        c.required(doc["kind"] == relay_docs.RECEIVER_CREDENTIAL_KIND,
                   "credential_kind", "工作站凭据类型不符")
        if credential_id is not None:
            c.required(doc["credential_id"] == c.identifier(credential_id),
                       "unknown_credential", "该工作站没有指定的接收凭据")
        return doc

    def _seed_hex(self):
        with safeio.open_root(self.identity_dir, private=True) as fd:
            raw = safeio.read_at(fd, self.key_path.name, max_size=128,
                                 private=True).bytes_
        return raw.decode("ascii").strip()

    def pin_studio(self, credential_path):
        credential = relay_docs.read_credential_file(credential_path)
        c.required(credential["kind"] == relay_docs.STUDIO_CREDENTIAL_KIND,
                   "credential_kind", "预置的不是发送方公开凭据")
        data = c.encode(credential)
        with safeio.open_root(self.identity_dir, private=True) as fd:
            safeio.install_bytes(fd, self.studio_pin_path.name, data, replace=True)
        return credential

    def _studio_key(self):
        c.required(self.studio_pin_path.exists(), "studio_not_pinned",
                    "接收馆尚未预置发送方公钥，不能核验邀约")
        with safeio.open_root(self.identity_dir, private=True) as fd:
            data = safeio.read_at(fd, self.studio_pin_path.name, max_size=c.MAX_BYTES,
                                  private=True).bytes_
        credential = relay_docs.parse_credential_bytes(data)
        return credential["credential_id"], credential["public_key"]

    # ------------------------------------------------------------ 离线核验

    def _read_signed(self, path, schema_parser, public_key):
        raw = relay_docs.read_exchange_bytes(path)
        doc = c.read_json(raw)
        c.required(type(doc) is dict, "invalid_document", "文书必须是 JSON 对象")
        signing.open_document(doc, public_key)
        parsed = schema_parser(doc)
        return raw, doc, parsed

    def verify_offer(self, offer_path, credential_id=None):
        offer_path = Path(offer_path)
        _studio_id, studio_public = self._studio_key()
        raw_offer, signed_offer, offer = self._read_signed(
            offer_path, relay_docs.parse_offer, studio_public)
        credential = self.credential(credential_id)

        exchange = offer_path.parent
        checks = {
            "file_digest": False, "length": False, "archive_layout": False,
            "manifest_match": False, "identity": False,
        }
        archive_error = None
        file_report = None
        try:
            with safeio.open_root(exchange, private=True) as folder:
                observed = safeio.read_at(folder, offer["file"]["name"],
                                          max_size=PACKET_LIMIT, private=True)
            file_report = {"name": offer["file"]["name"], "sha256": observed.digest,
                           "length": observed.size}
            checks["file_digest"] = observed.digest == offer["file"]["sha256"]
            checks["length"] = observed.size == offer["file"]["length"]
            try:
                packaging.check_archive(observed.bytes_, offer["manifest"])
                checks["archive_layout"] = True
                checks["manifest_match"] = True
            except c.Error as exc:
                archive_error = {"code": exc.code, "message": str(exc)}
        except c.Error as exc:
            archive_error = {"code": exc.code, "message": str(exc)}

        designated = offer["receiver"]
        checks["identity"] = (
            designated["credential_id"] == credential["credential_id"]
            and designated["public_key"] == credential["public_key"]
            and designated["name"] == credential["name"])

        with self._db() as db:
            withdraw_seen = db.execute(
                "SELECT 1 FROM event WHERE handover=? AND kind='withdraw-seen' LIMIT 1",
                (offer["handover"],)).fetchone() is not None
            cursor_row = db.execute(
                "SELECT coalesce(max(seq),0) AS cursor FROM event WHERE handover=? "
                "AND kind IN ('offer-seen','withdraw-seen')",
                (offer["handover"],)).fetchone()
        failures = []
        for key, ok in checks.items():
            if not ok:
                failures.append(key)
        return {
            "offer": {
                "file": offer["file"]["name"], "handover": offer["handover"],
                "export": offer["export"], "packet": offer["packet"],
                "purpose": offer["purpose"], "audience": offer["audience"],
                "designated_receiver": designated, "offer_id": offer["msg_id"],
            },
            "credential": {"credential_id": credential["credential_id"],
                           "public_key": credential["public_key"], "name": credential["name"]},
            "observed_file": file_report,
            "checks": checks,
            "failures": failures,
            "archive_error": archive_error,
            "withdrawal_seen": withdraw_seen,
            "studio_cursor": cursor_row["cursor"],
            "ok": not failures,
            "offer_bytes_hash": relay_docs.raw_hash(raw_offer),
            "offer_raw": raw_offer,
            "offer_doc": signed_offer,
        }

    def inspect(self, offer_path, credential_id=None):
        report = self.verify_offer(offer_path, credential_id)
        report.pop("offer_raw", None)
        report.pop("offer_doc", None)
        report.pop("offer_bytes_hash", None)
        return report

    # ------------------------------------------------------------ 出具受理证明

    def accept(self, offer_path, credential_id=None, now=None):
        now = int(time.time()) if now is None else c.stamp(now)
        report = self.verify_offer(offer_path, credential_id)
        if not report["ok"]:
            code = {
                "identity": "receiver_mismatch",
                "file_digest": "packet_integrity",
                "length": "packet_integrity",
                "archive_layout": "archive_layout",
                "manifest_match": "archive_layout",
            }.get(report["failures"][0], "verification_failed")
            raise c.Error(code, "离线核验未通过，不能出具受理证明",
                          failures=report["failures"], archive_error=report["archive_error"])
        c.required(not report["withdrawal_seen"], "withdrawal_received",
                   "撤回通知已由接收馆处理，不能再就该邀约出具受理")

        offer = report["offer_doc"]
        credential = self.credential(credential_id)
        seed_hex = self._seed_hex()
        hid = offer["handover"]

        with self._db() as db:
            existing_offer = db.execute(
                "SELECT seq FROM event WHERE doc_id=? AND kind='offer-seen'",
                (offer["msg_id"],)).fetchone()
            if existing_offer is None:
                db.execute(
                    "INSERT INTO event(kind,handover,doc_id,doc_hash,doc,at) "
                    "VALUES ('offer-seen',?,?,?,?,?)",
                    (hid, offer["msg_id"], report["offer_bytes_hash"],
                     report["offer_raw"].decode("utf-8"), now))
            cursor = db.execute(
                "SELECT coalesce(max(seq),0) AS cursor FROM event WHERE handover=? "
                "AND kind IN ('offer-seen','withdraw-seen')", (hid,)).fetchone()["cursor"]

        receipt_id = relay_docs.new_receipt_id()
        receipt = relay_docs.build_receipt(
            receipt_id=receipt_id, offer=offer, receiver_credential=credential,
            seed_hex=seed_hex, checks=report["checks"], studio_cursor=cursor, now=now)
        receipt_bytes = c.encode(receipt)
        receipt_hash = relay_docs.raw_hash(receipt_bytes)
        file_name = relay_docs.receipt_name(receipt_id)
        exchange = Path(offer_path).parent
        with safeio.open_root(exchange, private=True) as folder:
            safeio.install_bytes(folder, file_name, receipt_bytes)

        with self._db() as db:
            db.execute(
                "INSERT INTO event(kind,handover,doc_id,doc_hash,doc,at) "
                "VALUES ('receipt-issued',?,?,?,?,?)",
                (hid, receipt_id, receipt_hash, c.serialize(receipt), now))
            seq = db.execute("SELECT last_insert_rowid() AS s").fetchone()["s"]
        return {
            "receipt": receipt, "file": str(exchange / file_name),
            "file_name": file_name, "sha256": receipt_hash, "ledger_seq": seq,
        }

    # ------------------------------------------------------------ 撤回核对

    def acknowledge_withdrawal(self, withdraw_path, now=None):
        now = int(time.time()) if now is None else c.stamp(now)
        withdraw_path = Path(withdraw_path)
        _studio_id, studio_public = self._studio_key()
        raw_w, signed_w, withdraw = self._read_signed(
            withdraw_path, relay_docs.parse_withdraw, studio_public)
        w_hash = relay_docs.raw_hash(raw_w)
        hid = withdraw["handover"]
        exchange = withdraw_path.parent

        with self._db() as db:
            seen = db.execute(
                "SELECT seq FROM event WHERE kind='withdraw-seen' AND doc_id=?",
                (withdraw["msg_id"],)).fetchone()
            if seen is not None:
                ack_event = db.execute(
                    "SELECT doc FROM event WHERE kind='ack-issued' AND ref_id=? "
                    "ORDER BY seq DESC LIMIT 1", (withdraw["msg_id"],)).fetchone()
                ack = c.decode(ack_event["doc"]) if ack_event else None
                if ack is not None:
                    name = relay_docs.ack_name(hid, withdraw["seq"])
                    ack_bytes = c.encode(ack)
                    with safeio.open_root(exchange, private=True) as folder:
                        if safeio.exists_at(folder, name):
                            current = safeio.read_at(folder, name, max_size=c.MAX_BYTES,
                                                    private=True)
                            if current.bytes_ != ack_bytes:
                                safeio.install_bytes(folder, name, ack_bytes, replace=True)
                        else:
                            safeio.install_bytes(folder, name, ack_bytes)
                    return {"ack": ack, "file": str(exchange / name), "replayed": True}
                w_seq = seen["seq"]
            else:
                db.execute(
                    "INSERT INTO event(kind,handover,doc_id,doc_hash,doc,at) "
                    "VALUES ('withdraw-seen',?,?,?,?,?)",
                    (hid, withdraw["msg_id"], w_hash, raw_w.decode("utf-8"), now))
                w_seq = db.execute("SELECT last_insert_rowid() AS s").fetchone()["s"]

            offer_event = db.execute(
                "SELECT doc FROM event WHERE kind='offer-seen' AND handover=? "
                "AND doc_id=? ORDER BY seq LIMIT 1",
                (hid, withdraw["offer_id"])).fetchone()
            if offer_event is not None:
                offer = c.decode(offer_event["doc"])
            else:
                # 撤回可能先于受理处理到达：直接从发送目录核验邀约原件并补记处理顺序
                offer_path = exchange / relay_docs.offer_name(hid)
                c.required(offer_path.exists(), "offer_missing",
                           "撤回对应的邀约文书不在发送目录")
                raw_offer, _signed_offer, offer = self._read_signed(
                    offer_path, relay_docs.parse_offer, studio_public)
                c.required(offer["msg_id"] == withdraw["offer_id"],
                           "withdraw_offer_mismatch", "撤回引用的邀约与目录文书不一致")
                db.execute(
                    "INSERT INTO event(kind,handover,doc_id,doc_hash,doc,at) "
                    "VALUES ('offer-seen',?,?,?,?,?)",
                    (hid, offer["msg_id"], relay_docs.raw_hash(raw_offer),
                     raw_offer.decode("utf-8"), now))
            receiver_block = offer["receiver"]
            credential = self.credential(receiver_block["credential_id"])
            c.required(credential["public_key"] == receiver_block["public_key"],
                       "receiver_mismatch", "撤回通知指向的接收凭据不在本工作站")

            prior_rows = db.execute(
                "SELECT doc_id,doc_hash,seq FROM event WHERE handover=? "
                "AND kind='receipt-issued' AND seq<? ORDER BY seq",
                (hid, w_seq)).fetchall()
            prior = [{"receipt_id": row["doc_id"], "receipt_hash": row["doc_hash"],
                      "ledger_seq": row["seq"]} for row in prior_rows]

            seed_hex = self._seed_hex()
            ack_id = relay_docs.new_ack_id()
            ack = relay_docs.build_ack(
                ack_id=ack_id, withdraw=withdraw, receiver_block=receiver_block,
                seed_hex=seed_hex, withdraw_hash=w_hash,
                withdraw_ledger_seq=w_seq, prior=prior, now=now)
            ack_bytes = c.encode(ack)
            ack_hash = relay_docs.raw_hash(ack_bytes)
            name = relay_docs.ack_name(hid, withdraw["seq"])
            with safeio.open_root(exchange, private=True) as folder:
                safeio.install_bytes(folder, name, ack_bytes, replace=True)

            db.execute(
                "INSERT INTO event(kind,handover,doc_id,doc_hash,ref_id,doc,at) "
                "VALUES ('ack-issued',?,?,?,?,?,?)",
                (hid, ack_id, ack_hash, withdraw["msg_id"], c.serialize(ack), now))
        return {"ack": ack, "file": str(exchange / name), "file_name": name,
                "withdraw_ledger_seq": w_seq, "prior": prior, "replayed": False}

    def ledger_report(self):
        with self._db() as db:
            events = [dict(row) for row in db.execute(
                "SELECT seq,kind,handover,doc_id,ref_id,at FROM event ORDER BY seq LIMIT 200")]
            counts = {row["kind"]: row["n"] for row in db.execute(
                "SELECT kind,count(*) AS n FROM event GROUP BY kind")}
        return {"root": str(self.root), "counts": counts, "events": events}


def dispatch(args, now):
    station = Station(args.root)
    action = args.r_action
    if action == "init":
        return Station.create(args.root, args.credential, args.name, args.studio_credential)
    if action == "credential":
        return {"credential": station.credential(), "path": str(station.credential_path)}
    if action == "pin-studio":
        return {"studio_credential": station.pin_studio(args.credential)}
    if action == "inspect":
        return station.inspect(args.offer, args.credential)
    if action == "accept":
        return station.accept(args.offer, args.credential, now=now)
    if action == "withdraw-ack":
        return station.acknowledge_withdrawal(args.withdraw, now=now)
    if action == "ledger":
        return station.ledger_report()
    raise c.Error("invalid_action", "未知的接收馆操作")
