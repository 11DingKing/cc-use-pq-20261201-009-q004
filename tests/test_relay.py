from __future__ import annotations

import shutil
import unittest
from pathlib import Path

from conservault import codec, relay_docs, signing
from conservault.collections import chronicle, relay as studio_relay
from conservault.files import safeio
from conservault.receiver import Station

from support import CURATOR, ITEM, RESTORER, REVIEWER, SECOND, START, Lab

RFC_SEED = bytes.fromhex(
    "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
RFC_EMPTY_SIG = (
    "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555f"
    "b8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
ALL_CHECKS = {key: True for key in
              ("file_digest", "length", "archive_layout", "manifest_match", "identity")}


class Signing(unittest.TestCase):
    def test_ed25519_matches_known_rfc8032_vector_and_roundtrips(self):
        seed, public = signing.generate_keypair(RFC_SEED)
        self.assertEqual(seed, RFC_SEED)
        self.assertEqual(signing.sign(seed, b"").hex(), RFC_EMPTY_SIG)
        self.assertTrue(signing.verify(bytes.fromhex(RFC_EMPTY_SIG), b"", public))
        message = "交接证明绑定".encode("utf-8")
        signature = signing.sign(seed, message)
        self.assertTrue(signing.verify(signature, message, public))
        self.assertFalse(signing.verify(signature, message + b"x", public))
        self.assertFalse(signing.verify(signature, message, bytes(32)))

    def test_seal_open_and_tamper_detection(self):
        seed = signing.generate_seed()
        credential_public = signing.public_from_seed(seed).hex()
        sealed = signing.seal({"kind": "receipt", "value": "x"}, seed.hex())
        self.assertIn("signature", sealed)
        unsigned = signing.open_document(sealed, credential_public)
        self.assertEqual(unsigned["value"], "x")
        tampered = dict(sealed, value="y")
        with self.assertRaises(codec.Error) as caught:
            signing.open_document(tampered, credential_public)
        self.assertEqual(caught.exception.code, "invalid_signature")
        with self.assertRaises(codec.Error):
            signing.open_document(sealed, "a" * 64)


class RelayLab(Lab):
    def setUp(self):
        super().setUp()
        self.exchange = self.root / "exchange"
        self.exchange.mkdir(mode=0o700)
        self.seed_hex, self.studio_cred, self.studio_cred_path = \
            studio_relay.ensure_studio_identity(self.vault)
        self.recv_root = self.root / "receiver-museum"
        Station.create(self.recv_root, "cred-museum-01", "合成接收馆甲",
                       studio_credential=self.studio_cred_path)
        self.station = Station(self.recv_root)
        self.cmd(studio_relay.register_receiver, CURATOR, "recv-museum",
                self.recv_root / "identity" / "credential.json", "合成接收馆甲")
        self.recv_two_root = self.root / "receiver-two"
        Station.create(self.recv_two_root, "cred-museum-02", "合成接收馆乙",
                       studio_credential=self.studio_cred_path)
        self.station_two = Station(self.recv_two_root)
        self.cmd(studio_relay.register_receiver, CURATOR, "recv-two",
                 self.recv_two_root / "identity" / "credential.json", "合成接收馆乙")

    # ------------------------------------------------------------ helpers

    def filled(self, *, until=START + 1000):
        self.admit()
        requested = self.request(until=until)
        reviewed = self.approve()
        result = self.export()
        self.assertEqual(requested["state"], "pending")
        self.assertEqual(reviewed["state"], "approved")
        self.assertEqual(result["state"], "ready")
        return result

    def open_relay(self, hid="ho-one", export="first-export", receiver="recv-museum",
                   purpose="classroom-rehearsal", directory=None, actor=CURATOR, now=START):
        return studio_relay.open_handover(
            self.registry, self.vault, actor, hid, export, receiver, purpose,
            directory or self.exchange, now)

    def offer_path(self, hid="ho-one"):
        return self.exchange / relay_docs.offer_name(hid)

    def accept(self, hid="ho-one", station=None, now=START + 1):
        return (station or self.station).accept(self.offer_path(hid), now=now)

    def collect(self, now=START + 5, directory=None):
        return self.cmd(studio_relay.collect, self.vault, CURATOR,
                        directory or self.exchange, now=now)

    def withdraw(self, hid="ho-one", reason="等待收讫后撤回", now=START + 2,
                 directory=None, actor=CURATOR):
        return studio_relay.withdraw(self.registry, self.vault, actor, hid, reason,
                                     directory or self.exchange, now)

    def ack(self, hid="ho-one", seq=2, station=None, now=START + 4):
        return (station or self.station).acknowledge_withdrawal(
            self.exchange / relay_docs.withdraw_name(hid, seq), now=now)

    def status(self, hid="ho-one", actor=CURATOR):
        return self.cmd(studio_relay.status, actor, hid, writable=False)

    def documents(self, hid="ho-one", actor=CURATOR):
        return self.cmd(studio_relay.documents, actor, hid, writable=False)

    def receipt_view(self, hid="ho-one", actor=CURATOR):
        return self.cmd(studio_relay.receipt_view, actor, hid, writable=False)

    def write_document(self, name, data):
        with safeio.open_root(self.exchange, private=True) as fd:
            safeio.install_bytes(fd, name, data)
        return self.exchange / name

    def craft_receipt(self, *, hid="ho-one", station=None, receipt_id=None,
                      receiver_credential=None, mutate=None, now=START + 9):
        station = station or self.station
        offer = codec.read_json(relay_docs.read_exchange_bytes(self.offer_path(hid)))
        cred = receiver_credential or station.credential()
        rid = receipt_id or relay_docs.new_receipt_id()
        receipt = relay_docs.build_receipt(
            receipt_id=rid, offer=offer, receiver_credential=cred,
            seed_hex=station._seed_hex(), checks=ALL_CHECKS, studio_cursor=1, now=now)
        if mutate is not None:
            unsigned = {k: v for k, v in receipt.items() if k != "signature"}
            mutate(unsigned)
            receipt = signing.seal(unsigned, station._seed_hex())
        path = self.write_document(relay_docs.receipt_name(rid), codec.encode(receipt))
        return path, receipt


class HappyPath(RelayLab):
    def test_send_offline_verify_receipt_and_idempotent_redelivery(self):
        self.filled()
        opened = self.open_relay()
        self.assertTrue(opened["created"])
        self.assertEqual(opened["state"], "local_delivered")
        self.assertTrue((self.exchange / opened["file"]).exists())
        self.assertTrue(self.offer_path().exists())

        inspected = self.station.inspect(self.offer_path())
        self.assertTrue(inspected["ok"], inspected["failures"])
        self.assertEqual(inspected["failures"], [])
        self.assertTrue(all(inspected["checks"].values()))
        self.assertEqual(inspected["credential"]["credential_id"], "cred-museum-01")

        accepted = self.accept()
        self.assertTrue(Path(accepted["file"]).exists())
        self.assertEqual(accepted["receipt"]["verdict"], "accepted")
        self.assertEqual(accepted["receipt"]["purpose"], "classroom-rehearsal")
        self.assertEqual(accepted["receipt"]["receiver"]["credential_id"], "cred-museum-01")

        collected = self.collect(now=START + 3)
        verdicts = [o["verdict"] for o in collected["outcomes"]]
        self.assertIn("receipt_recorded", verdicts)
        receipt_outcome = next(o for o in collected["outcomes"]
                               if o["verdict"] == "receipt_recorded")
        self.assertEqual(receipt_outcome["state"], "received")
        self.assertEqual(receipt_outcome["ordering"], "active")

        status = self.status()
        self.assertEqual(status["effective_state"], "received")
        self.assertEqual(status["ordering"], "active")
        self.assertEqual(status["local_handoff"]["state"], "completed")
        self.assertEqual(status["receipt"]["receipt_id"], accepted["receipt"]["receipt_id"])
        self.assertEqual(status["receiver"]["id"], "recv-museum")

        view = self.receipt_view()
        self.assertTrue(view["verification"]["signature_valid"])
        self.assertEqual(view["verification"]["purpose"], "classroom-rehearsal")
        self.assertEqual(view["verification"]["bound_file"]["sha256"], opened["digest"])

        # 同一证明再次收集（重复交付）只恢复进度，不产生新状态
        again = self.collect(now=START + 4)
        self.assertEqual([o["verdict"] for o in again["outcomes"]], ["duplicate"])
        self.assertEqual(self.status()["effective_state"], "received")

        # 把同一证明复制到另一个返回目录再入账，仍是同一份证明
        returns = self.root / "returns"
        returns.mkdir(mode=0o700)
        copy = returns / "same-proof.json"
        shutil.copy(accepted["file"], copy)
        copy.chmod(0o600)
        ingested = self.cmd(studio_relay.ingest_path, CURATOR, copy, now=START + 5)
        self.assertEqual(ingested["verdict"], "duplicate")
        self.assertEqual(self.status()["effective_state"], "received")

        docs = self.documents()
        kinds = {(d["direction"], d["kind"], d["verdict"]) for d in docs["documents"]}
        self.assertIn(("outbound", "offer", "offer_sent"), kinds)
        self.assertIn(("inbound", "receipt", "receipt_recorded"), kinds)

    def test_same_handover_number_resumes_send_without_rewriting_proof(self):
        self.filled()
        first = self.open_relay(now=START)
        second = self.open_relay(now=START + 1)
        self.assertFalse(second["created"])
        self.assertTrue(second["handoff_replayed"])
        self.assertEqual(first["offer_id"], second["offer_id"])
        rows = self.cmd(studio_relay.listing, CURATOR, export_id=None, state=None,
                        after="", limit=10, writable=False)
        self.assertEqual([h["id"] for h in rows["handovers"]], ["ho-one"])


class WithdrawalRace(RelayLab):
    def test_late_receipt_waits_for_order_evidence_then_ack_proves_prior_receipt(self):
        self.filled()
        self.open_relay()
        accepted = self.accept(now=START + 1)
        self.withdraw(now=START + 2)
        status = self.status()
        self.assertEqual(status["effective_state"], "withdrawing")
        self.assertIsNotNone(status["handover"]["withdraw_at"])

        # 撤回登记后才收到受理证明；此刻没有先后证据 -> 待核对
        held = self.collect(now=START + 3)
        receipt_outcome = next(o for o in held["outcomes"]
                               if o["doc_id"] == accepted["receipt"]["receipt_id"])
        self.assertEqual(receipt_outcome["verdict"], "receipt_recorded")
        self.assertEqual(receipt_outcome["state"], "pending_check")
        self.assertEqual(receipt_outcome["ordering"], "awaiting_order_evidence")
        self.assertEqual(self.status()["effective_state"], "pending_check")

        # 接收馆处理撤回，其签名确认携带处理顺序：受理事件早于撤回事件
        acked = self.ack(now=START + 4)
        self.assertEqual(len(acked["prior"]), 1)
        self.assertLess(acked["prior"][0]["ledger_seq"], acked["withdraw_ledger_seq"])

        resolved = self.collect(now=START + 5)
        states = {o["doc_id"]: o for o in resolved["outcomes"] if o.get("doc_id")}
        ack_outcome = next(o for o in resolved["outcomes"] if o["verdict"] == "ack_recorded")
        self.assertEqual(ack_outcome["state"], "received")
        self.assertEqual(ack_outcome["ordering"], "before_withdrawal_proven")

        final = self.status()
        self.assertEqual(final["effective_state"], "received")
        self.assertEqual(final["ordering"], "before_withdrawal_proven")
        self.assertIsNotNone(final["handover"]["withdraw_reached_at"])
        self.assertEqual(final["receipt"]["receipt_id"], accepted["receipt"]["receipt_id"])

        # 已证实收讫在先，撤回不能再推翻；再次撤回被拒绝
        self.error("already_received", self.withdraw, now=START + 6)

        feed = self.cmd(chronicle.audit_feed, CURATOR, after=0, through=None, limit=50,
                        subject="ho-one", action=None, writable=False)
        actions = [e["action"] for e in feed["events"]]
        self.assertIn("handover_withdraw_requested", actions)
        self.assertIn("handover_receipt_recorded", actions)
        self.assertIn("handover_withdraw_acknowledged", actions)
        self.assertIn("handover_reconciled", actions)

    def test_withdrawal_reaches_first_late_old_result_is_material_only(self):
        self.filled()
        self.open_relay()
        self.withdraw(now=START + 1)
        acked = self.ack(now=START + 2)
        self.assertEqual(acked["prior"], [])
        collected = self.collect(now=START + 3)
        self.assertEqual(collected["outcomes"][0]["verdict"], "ack_recorded")
        self.assertEqual(self.status()["effective_state"], "withdrawn")
        self.assertEqual(self.status()["ordering"], "withdrawal_acknowledged")

        # 撤回已到达接收馆并处理后，不能再出具受理
        self.error("withdrawal_received", self.accept, now=START + 4)

        # 一份撤回前形成、晚到的旧结果仍可作为可核实材料递交，但不触发发放
        _path, _receipt = self.craft_receipt(
            receipt_id="rcpt-late-old", now=START + 5)
        late = self.collect(now=START + 6)
        late_outcome = next(o for o in late["outcomes"]
                            if o.get("doc_id") == "rcpt-late-old")
        self.assertEqual(late_outcome["verdict"], "receipt_recorded")
        self.assertEqual(late_outcome["state"], "withdrawn")
        self.assertEqual(late_outcome["ordering"], "withdrawal_acknowledged")
        self.assertEqual(self.status()["effective_state"], "withdrawn")

        docs = self.documents()
        late_doc = next(d for d in docs["documents"] if d["doc_id"] == "rcpt-late-old")
        self.assertEqual(late_doc["binding_ok"], 1)
        self.assertEqual(late_doc["signature_valid"], 1)
        self.assertEqual(late_doc["verdict"], "receipt_recorded")

    def test_ack_before_receipt_arrives_keeps_pending_and_redelivery_resumes(self):
        self.filled()
        self.open_relay("ho-four")
        accepted = self.accept("ho-four", now=START + 1)
        # 证明文件先移到接收方待交目录，模拟返回通道断开
        held_dir = self.root / "held-returns"
        held_dir.mkdir(mode=0o700)
        held_copy = held_dir / "rcpt-proof.json"
        shutil.move(accepted["file"], held_copy)
        self.withdraw("ho-four", now=START + 2)
        self.ack("ho-four", now=START + 3)

        # 发送目录里只有撤回确认；确认声称有在先受理，但证明尚未到达
        only_ack = self.collect(now=START + 4)
        self.assertEqual([o["verdict"] for o in only_ack["outcomes"]], ["ack_recorded"])
        self.assertEqual(self.status("ho-four")["effective_state"], "pending_check")

        # 重新交付同一证明后恢复进度并完成核对
        delivered = self.cmd(studio_relay.ingest_path, CURATOR, held_copy, now=START + 5)
        self.assertEqual(delivered["verdict"], "receipt_recorded")
        self.assertEqual(delivered["state"], "received")
        self.assertEqual(delivered["ordering"], "before_withdrawal_proven")
        self.assertEqual(self.status("ho-four")["effective_state"], "received")


class BindingAndSeparateAcceptance(RelayLab):
    def test_other_receiver_cannot_use_proof_and_must_open_separate_handover(self):
        self.filled()
        self.open_relay("ho-one", receiver="recv-museum")

        # 乙凭据不能受理指定给甲的邀约
        self.error("receiver_mismatch", self.station_two.accept,
                   self.offer_path("ho-one"), now=START + 1)

        # 乙签名的材料递交到甲的交接：签名真实但接收方绑定不符，只留存不入账
        rogue_path, rogue = self.craft_receipt(
            hid="ho-one", station=self.station_two,
            receiver_credential=self.station_two.credential(),
            receipt_id="rcpt-r2-attempt", now=START + 2)
        outcome = self.cmd(studio_relay.ingest_path, CURATOR, rogue_path, now=START + 3)
        self.assertEqual(outcome["verdict"], "binding_rejected")
        self.assertIn("receiver_mismatch", outcome["problems"])
        self.assertEqual(self.status("ho-one")["effective_state"], "local_delivered")
        rogue_doc = next(d for d in self.documents("ho-one")["documents"]
                         if d["doc_id"] == "rcpt-r2-attempt")
        self.assertEqual(rogue_doc["signature_valid"], 1)
        self.assertEqual(rogue_doc["binding_ok"], 0)

        # 换人必须另行受理：为乙新开交接，乙核验自己的文件并出证
        self.open_relay("ho-two", export="first-export", receiver="recv-two", now=START + 4)
        accepted_two = self.station_two.accept(self.offer_path("ho-two"), now=START + 5)
        collected = self.cmd(studio_relay.collect, self.vault, CURATOR,
                             self.exchange, now=START + 6)
        two_outcome = next(o for o in collected["outcomes"]
                           if o.get("handover") == "ho-two" and o["verdict"] == "receipt_recorded")
        self.assertEqual(two_outcome["state"], "received")
        self.assertEqual(accepted_two["receipt"]["receiver"]["credential_id"], "cred-museum-02")
        self.assertEqual(self.status("ho-two")["receiver"]["id"], "recv-two")
        # 甲的交接仍未被乙的材料完成
        self.assertEqual(self.status("ho-one")["effective_state"], "local_delivered")

    def test_different_content_package_needs_separate_acceptance(self):
        self.filled()
        self.open_relay("ho-class", purpose="classroom-rehearsal")
        class_receipt = self.accept("ho-class", now=START + 1)
        self.collect(now=START + 2)
        class_digest = class_receipt["receipt"]["file"]["sha256"]

        # 同一交接里换成内容不同的指纹，即使签名有效也被绑定核对拒绝
        mismatch_path, _ = self.craft_receipt(
            hid="ho-class", receipt_id="rcpt-content-shift",
            mutate=lambda unsigned: unsigned["file"].__setitem__(
                "sha256", "a" * 64), now=START + 3)
        outcome = self.cmd(studio_relay.ingest_path, CURATOR, mismatch_path, now=START + 4)
        self.assertEqual(outcome["verdict"], "binding_rejected")
        self.assertIn("file_binding_mismatch", outcome["problems"])
        self.assertEqual(self.status("ho-class")["effective_state"], "received")

        # 档案包是内容不同的另一份批准包：管理员经办、独立复核后准备
        self.request("archive-pack", paths=["scan/handle.dat", "provenance/origin.json"],
                      audience="archive", actor=CURATOR, now=START + 5)
        self.approve("archive-pack", actor=REVIEWER, now=START + 6)
        archive_ready = self.export("archive-pack", "archive-export",
                                    actor=CURATOR, now=START + 7)
        self.assertNotEqual(archive_ready["digest"], class_digest)
        self.open_relay("ho-archive", export="archive-export", receiver="recv-museum",
                        purpose="archive-preservation", now=START + 8)
        archive_accept = self.accept("ho-archive", now=START + 9)
        self.assertEqual(archive_accept["receipt"]["file"]["sha256"], archive_ready["digest"])
        self.collect(now=START + 10)
        view = self.receipt_view("ho-archive")
        self.assertEqual(view["verification"]["state"], "received")
        self.assertEqual(view["verification"]["purpose"], "archive-preservation")
        self.assertNotEqual(view["verification"]["bound_file"]["sha256"], class_digest)

        # 课堂证明不能沿用到档案交接：按文书内绑定的交接编号路由，重复入账为 duplicate
        reused = self.cmd(studio_relay.ingest_path, CURATOR,
                          Path(class_receipt["file"]), now=START + 11)
        self.assertEqual(reused["verdict"], "duplicate")
        self.assertEqual(reused["handover"], "ho-class")


class EvidenceAndAuthorization(RelayLab):
    def test_garbage_and_unknown_handover_never_conclude_receipt(self):
        self.filled()
        self.open_relay("ho-garbage")
        self.write_document("receipt-broken.json", b"{not valid json")
        self.write_document("ack-broken.json", b'{"kind":"something-else"}')
        self.write_document("notes.txt", b"a late filename means nothing")
        collected = self.collect(now=START + 2)
        verdicts = {o["file"]: o["verdict"] for o in collected["outcomes"]}
        self.assertEqual(verdicts["receipt-broken.json"], "invalid_json")
        self.assertEqual(verdicts["ack-broken.json"], "unknown_kind")
        self.assertEqual(collected["processed"], 2)
        status = self.status("ho-garbage")
        self.assertEqual(status["effective_state"], "local_delivered")
        self.assertIsNone(status["handover"]["receipt_id"])

        # 签名真实但指向不存在的交接：留存为 unknown_handover
        ghost_offer = {
            "handover": "ho-ghost", "msg_id": "msg-ghost000000000000000000000000",
            "receiver": {"id": "recv-museum", "credential_id": "cred-museum-01",
                         "public_key": self.station.credential()["public_key"],
                         "name": "合成接收馆甲"},
            "purpose": "x", "export": "first-export", "packet": "lesson-pack",
            "audience": "classroom", "label": "本地教学",
            "file": {"name": "first-export.zip", "sha256": "b" * 64, "length": 10},
            "manifest": {"format": 1, "item": ITEM, "revision": 1,
                         "audience": "classroom", "packet": "lesson-pack", "files": []},
        }
        ghost = relay_docs.build_receipt(
            receipt_id="rcpt-ghost-handover", offer=ghost_offer,
            receiver_credential=self.station.credential(),
            seed_hex=self.station._seed_hex(), checks=ALL_CHECKS,
            studio_cursor=1, now=START + 3)
        ghost_file = self.write_document(
            relay_docs.receipt_name("rcpt-ghost-handover"), codec.encode(ghost))
        outcome = self.cmd(studio_relay.ingest_path, CURATOR, ghost_file, now=START + 4)
        self.assertEqual(outcome["verdict"], "unknown_handover")
        self.assertEqual(outcome["handover"], "ho-ghost")

    def test_tampered_zip_fails_offline_verification(self):
        self.filled()
        opened = self.open_relay("ho-tamper")
        zip_path = self.exchange / opened["file"]
        with safeio.open_root(self.exchange, private=True) as fd:
            safeio.install_bytes(fd, opened["file"], b"this is not the delivered zip",
                                 replace=True)
        report = self.station.inspect(self.offer_path("ho-tamper"))
        self.assertFalse(report["ok"])
        self.assertIn("file_digest", report["failures"])
        self.error("packet_integrity", self.accept, "ho-tamper", now=START + 2)
        self.assertEqual(self.status("ho-tamper")["effective_state"], "local_delivered")

    def test_authorization_is_enforced(self):
        self.filled()
        self.open_relay("ho-auth")
        # 只有档案管理员能登记接收方、发起交接和收账
        self.error("outside_scope", self.cmd, studio_relay.register_receiver,
                   RESTORER, "recv-x", self.recv_root / "identity" / "credential.json")
        with self.assertRaises(codec.Error) as caught:
            studio_relay.open_handover(
                self.registry, self.vault, RESTORER, "ho-restorer", "first-export",
                "recv-museum", "p", self.exchange, START + 1)
        self.assertEqual(caught.exception.code, "outside_scope")
        self.error("outside_scope", self.cmd, studio_relay.list_receivers,
                   REVIEWER, "", 10)
        # 无关岗位不能查阅交接
        self.error("outside_scope", self.cmd, studio_relay.status, SECOND,
                   "ho-auth", writable=False)
        self.error("outside_scope", self.cmd, studio_relay.collect,
                   self.vault, RESTORER, self.exchange)

    def test_receiver_station_ledger_records_processing_order(self):
        self.filled()
        self.open_relay("ho-ledger")
        self.accept("ho-ledger", now=START + 1)
        self.withdraw("ho-ledger", now=START + 2)
        self.ack("ho-ledger", now=START + 3)
        ledger = self.station.ledger_report()
        kinds = [e["kind"] for e in ledger["events"]]
        self.assertEqual(kinds, ["offer-seen", "receipt-issued",
                                 "withdraw-seen", "ack-issued"])
        self.assertEqual(ledger["counts"]["receipt-issued"], 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
