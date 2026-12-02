"""跨馆交接端到端演练：全部角色、凭据与文件均为本地合成材料。

沿真实命令行操作走通：
  工作室封存/审批/准备交付包 -> 档案管理员登记接收方凭据并发起交接发送
  -> 接收馆凭预置公钥核验邀约与实际 ZIP -> 出具签名受理证明
  -> 工作室收账 -> 撤回与撤回确认的先后核对（含迟到旧结果、换人、换包）。

运行（在项目根目录）：
  PYTHONPATH=. python3 -B tests/relay_walkthrough.py
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import time
import zipfile
from pathlib import Path

from support import CURATOR, FIXTURES, ITEM, RESTORER, REVIEWER

from conservault import codec, relay_docs
from conservault.files import safeio


def affirm(condition, message):
    if not condition:
        raise RuntimeError(message)


class Walkthrough:
    def __init__(self, root: Path):
        self.root = root
        self.vault = root / "private"
        self.exchange = root / "exchange"
        self.exchange.mkdir(mode=0o700)
        self.recv_a = root / "receiver-museum-a"
        self.recv_b = root / "receiver-museum-b"
        self.returns = root / "redelivery"
        self.returns.mkdir(mode=0o700)
        self.now = int(time.time())

    def step(self, *command, success=True):
        result = subprocess.run(
            [sys.executable, "-B", "-m", "conservault", *map(str, command)],
            capture_output=True, text=True, timeout=60)
        if success:
            affirm(result.returncode == 0,
                   f"命令失败: {' '.join(map(str, command))}\n"
                   f"stdout: {result.stdout}\nstderr: {result.stderr}")
            return json.loads(result.stdout)
        affirm(result.returncode == 2,
               f"错误操作没有以业务错误拒绝: {command}\n{result.stdout}\n{result.stderr}")
        return json.loads(result.stderr)

    def vault_run(self, action, *arguments, actor=CURATOR, success=True):
        return self.step("vault", "--root", self.vault, action, *arguments,
                         "--actor", actor, success=success)

    def receiver(self, root_dir, action, *arguments, success=True):
        return self.step("receiver", "--root", root_dir, action, *arguments, success=success)

    def form(self, filename, data):
        target = self.root / filename
        target.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
        return target

    # ------------------------------------------------------------ 工作室基线

    def setup_studio(self):
        self.step("vault", "--root", self.vault, "init", CURATOR)
        self.vault_run("staff-set", RESTORER, "restorer")
        self.vault_run("staff-set", REVIEWER, "reviewer")
        self.vault_run("item-register", ITEM, "合成铜柄")
        described = self.step("describe", "--input", FIXTURES / "catalog.json",
                              "--source", FIXTURES / "model")
        incoming = self.form("incoming.json", described)
        self.vault_run("stage", "first-tray", "--input", incoming,
                   "--source", FIXTURES / "model", actor=RESTORER)
        mark = self.vault_run("stage-seal", "first-tray", actor=RESTORER)
        affirm(mark["revision"] == 1, "合成材料没有封存为版本 1")

        until = self.now + 3600
        classroom = {
            "packet": "classroom-dec", "item": ITEM, "revision": 1,
            "audience": "classroom", "paths": ["preview/shape.xyz"],
            "label": "三维实训", "until": until,
        }
        self.vault_run("packet-request", "--input", self.form("classroom.json", classroom),
                   actor=RESTORER)
        self.vault_run("packet-review", "classroom-dec", actor=REVIEWER)
        self.vault_run("export-queue", "classroom-dec", "classroom-export", actor=RESTORER)
        prepared_class = self.vault_run("export-prepare", "classroom-export", actor=RESTORER)

        archive = {
            "packet": "archive-dec", "item": ITEM, "revision": 1,
            "audience": "archive",
            "paths": ["scan/handle.dat", "provenance/origin.json"],
            "label": "铜柄档案移交", "until": until,
        }
        self.vault_run("packet-request", "--input", self.form("archive.json", archive),
                   actor=CURATOR)
        self.vault_run("packet-review", "archive-dec", actor=REVIEWER)
        self.vault_run("export-queue", "archive-dec", "archive-export", actor=CURATOR)
        prepared_archive = self.vault_run("export-prepare", "archive-export", actor=CURATOR)
        return {"classroom_digest": prepared_class["digest"],
                "archive_digest": prepared_archive["digest"]}

    def setup_receivers(self):
        identity = self.vault_run("studio-identity")
        studio_cred = Path(identity["path"])
        self.receiver(self.recv_a, "init", "cred-museum-a", "--name", "合成接收馆甲",
                      "--studio-credential", studio_cred)
        self.receiver(self.recv_b, "init", "cred-museum-b", "--name", "合成接收馆乙",
                      "--studio-credential", studio_cred)
        self.vault_run("receiver-register", "recv-museum-a",
                   "--credential", self.recv_a / "identity" / "credential.json",
                   "--name", "合成接收馆甲")
        self.vault_run("receiver-register", "recv-museum-b",
                   "--credential", self.recv_b / "identity" / "credential.json",
                   "--name", "合成接收馆乙")
        return studio_cred

    # ------------------------------------------------------------ 场景 1：正常闭环

    def happy_path(self, digests):
        opened = self.vault_run("handover-open", "ho-classroom-1",
                            "--export", "classroom-export",
                            "--receiver", "recv-museum-a",
                            "--purpose", "classroom-offline-accept",
                            "--directory", self.exchange)
        affirm(opened["state"] == "local_delivered" and opened["created"],
               "发起交接没有完成本地发送")
        zip_path = self.exchange / opened["file"]
        with zipfile.ZipFile(zip_path) as archive:
            affirm(archive.namelist() == ["catalog.json", "preview/shape.xyz"],
                   "课堂包范围不符合已批准清单")
        checked = self.step("verify-packet", "--source", zip_path, opened["digest"])
        affirm(checked["matches_recorded_fingerprint"] and checked["files"] == 1,
               "独立指纹核验失败")

        offer = self.exchange / relay_docs.offer_name("ho-classroom-1")
        inspected = self.receiver(self.recv_a, "inspect", "--offer", offer)
        affirm(inspected["ok"] and not inspected["failures"],
               f"接收馆离线核验未通过: {inspected.get('archive_error')}")
        accepted = self.receiver(self.recv_a, "accept", "--offer", offer)
        receipt_file = Path(accepted["file"])
        affirm(receipt_file.exists(), "受理证明没有写回交换目录")

        collected = self.vault_run("handover-collect", "--directory", self.exchange)
        first = next(o for o in collected["outcomes"]
                     if o.get("doc_id") == accepted["receipt"]["receipt_id"])
        affirm(first["verdict"] == "receipt_recorded" and first["state"] == "received",
               f"受理证明没有入账为收讫: {first}")

        status = self.vault_run("handover-status", "ho-classroom-1")
        affirm(status["effective_state"] == "received"
               and status["ordering"] == "active", "正常交接状态不正确")
        proof = self.vault_run("handover-receipt", "ho-classroom-1")
        affirm(proof["verification"]["signature_valid"]
               and proof["verification"]["purpose"] == "classroom-offline-accept"
               and proof["verification"]["designated_receiver"] == "recv-museum-a",
               "受理证明绑定要素不完整")

        again = self.vault_run("handover-collect", "--directory", self.exchange)
        affirm(any(o["verdict"] == "duplicate" for o in again["outcomes"]),
               "同一证明重复交付没有幂等恢复")

        redelivered = self.returns / "classroom-receipt-copy.json"
        shutil.copy(receipt_file, redelivered)
        redelivered.chmod(0o600)
        ingested = self.vault_run("handover-ingest", "--document", redelivered)
        affirm(ingested["verdict"] == "duplicate", "复制的同一证明没有被识别为同一份")
        return {"receipt_id": accepted["receipt"]["receipt_id"],
                "digest": opened["digest"], "replayed_collect": again["processed"]}

    # ------------------------------------------- 场景 2：撤回竞态，在先收讫可证

    def withdrawal_race_proven_prior(self):
        opened = self.vault_run("handover-open", "ho-race-archive",
                            "--export", "archive-export",
                            "--receiver", "recv-museum-a",
                            "--purpose", "archive-preservation",
                            "--directory", self.exchange)
        offer = self.exchange / relay_docs.offer_name("ho-race-archive")
        accepted = self.receiver(self.recv_a, "accept", "--offer", offer)
        receipt_id = accepted["receipt"]["receipt_id"]

        withdrawn = self.vault_run("handover-withdraw", "ho-race-archive",
                               "--reason", "经办人等待期间调整移交用途",
                               "--directory", self.exchange)
        affirm(withdrawn["state"] == "withdrawing", "撤回没有进入撤回中状态")

        held = self.vault_run("handover-collect", "--directory", self.exchange)
        receipt_outcome = next(o for o in held["outcomes"]
                               if o.get("doc_id") == receipt_id)
        affirm(receipt_outcome["state"] == "pending_check"
               and receipt_outcome["ordering"] == "awaiting_order_evidence",
               "缺乏先后证据时没有保持待核对")
        status = self.vault_run("handover-status", "ho-race-archive")
        affirm(status["effective_state"] == "pending_check", "待核对状态不正确")

        acked = self.receiver(
            self.recv_a, "withdraw-ack",
            "--withdraw", self.exchange / relay_docs.withdraw_name("ho-race-archive", 2))
        affirm(len(acked["prior"]) == 1
               and acked["prior"][0]["receipt_id"] == receipt_id,
               "撤回确认没有携带在先受理顺序证据")

        resolved = self.vault_run("handover-collect", "--directory", self.exchange)
        ack_outcome = next(o for o in resolved["outcomes"]
                           if o["verdict"] == "ack_recorded")
        affirm(ack_outcome["state"] == "received"
               and ack_outcome["ordering"] == "before_withdrawal_proven",
               "顺序证据不足以认定撤回前已收讫")
        final = self.vault_run("handover-status", "ho-race-archive")
        affirm(final["effective_state"] == "received"
               and final["ordering"] == "before_withdrawal_proven"
               and final["handover"]["withdraw_reached_at"] is not None,
               "最终核对状态或撤回到达事实缺失")

        late_withdraw = self.vault_run("handover-withdraw", "ho-race-archive",
                                   "--reason", "再次撤回",
                                   "--directory", self.exchange, success=False)
        affirm(late_withdraw["error"]["code"] == "already_received",
               "已证实收讫后仍能撤回交接")

        docs = self.vault_run("handover-documents", "ho-race-archive")
        kinds = {(d["direction"], d["kind"], d["verdict"]) for d in docs["documents"]}
        affirm(("outbound", "withdraw", "withdrawal_sent") in kinds
               and ("inbound", "withdraw-ack", "ack_recorded") in kinds
               and ("inbound", "receipt", "receipt_recorded") in kinds,
               "双方可核实文书历史不完整")
        return {"receipt_id": receipt_id, "prior_ledger_seq": acked["prior"][0]["ledger_seq"],
                "withdraw_ledger_seq": acked["withdraw_ledger_seq"]}

    # ----------------------------- 场景 3：撤回先到达，晚到旧结果只作材料留存

    def withdrawal_first_late_material(self):
        self.vault_run("handover-open", "ho-withdraw-first",
                   "--export", "classroom-export",
                   "--receiver", "recv-museum-a",
                   "--purpose", "classroom-offline-accept",
                   "--directory", self.exchange)
        self.vault_run("handover-withdraw", "ho-withdraw-first",
                   "--reason", "接收方尚未取件，撤回",
                   "--directory", self.exchange)
        acked = self.receiver(
            self.recv_a, "withdraw-ack",
            "--withdraw", self.exchange / relay_docs.withdraw_name("ho-withdraw-first", 2))
        affirm(acked["prior"] == [], "撤回先到达时不应存在在先受理")
        collected = self.vault_run("handover-collect", "--directory", self.exchange)
        affirm(any(o["verdict"] == "ack_recorded" for o in collected["outcomes"]),
               "撤回确认未入账")
        status = self.vault_run("handover-status", "ho-withdraw-first")
        affirm(status["effective_state"] == "withdrawn", "撤回未闭环为 withdrawn")

        offer = self.exchange / relay_docs.offer_name("ho-withdraw-first")
        blocked = self.receiver(self.recv_a, "accept", "--offer", offer, success=False)
        affirm(blocked["error"]["code"] == "withdrawal_received",
               "撤回到达后仍能出具新受理")

        # 模拟对方递来一份撤回前形成、晚到的旧结果（用接收馆凭据签名的可核实材料）
        self._craft_late_receipt(self.recv_a, "ho-withdraw-first", "rcpt-late-old-drill")
        late_collect = self.vault_run("handover-collect", "--directory", self.exchange)
        late = next(o for o in late_collect["outcomes"]
                    if o.get("doc_id") == "rcpt-late-old-drill")
        affirm(late["verdict"] == "receipt_recorded" and late["state"] == "withdrawn",
               "晚到旧结果错误触发了有效发放")
        docs = self.vault_run("handover-documents", "ho-withdraw-first")
        material = next(d for d in docs["documents"] if d["doc_id"] == "rcpt-late-old-drill")
        affirm(material["signature_valid"] == 1 and material["binding_ok"] == 1,
               "晚到材料没有作为可核实证据保存")
        return {"late_material_verdict": late["verdict"], "final_state": "withdrawn"}

    def _craft_late_receipt(self, station_root: Path, hid: str, receipt_id: str):
        offer = codec.read_json(relay_docs.read_exchange_bytes(
            self.exchange / relay_docs.offer_name(hid)))
        credential = json.loads((station_root / "identity" / "credential.json").read_text())
        seed_hex = (station_root / "identity" / "ed25519.key").read_text().strip()
        receipt = relay_docs.build_receipt(
            receipt_id=receipt_id, offer=offer, receiver_credential=credential,
            seed_hex=seed_hex,
            checks={key: True for key in
                    ("file_digest", "length", "archive_layout", "manifest_match", "identity")},
            studio_cursor=1, now=self.now - 10)
        data = codec.encode(receipt)
        with safeio.open_root(self.exchange, private=True) as fd:
            safeio.install_bytes(fd, relay_docs.receipt_name(receipt_id), data)

    # ------------------------------------------------- 场景 4：换人须另行受理

    def different_receiver_separate_acceptance(self):
        self.vault_run("handover-open", "ho-to-a-designated",
                   "--export", "classroom-export",
                   "--receiver", "recv-museum-a",
                   "--purpose", "classroom-offline-accept",
                   "--directory", self.exchange)
        wrong_offer = self.exchange / relay_docs.offer_name("ho-to-a-designated")
        wrong = self.receiver(self.recv_b, "accept", "--offer", wrong_offer, success=False)
        affirm(wrong["error"]["code"] == "receiver_mismatch",
               "其他接收方凭据竟能受理指定给甲的交接")

        opened_b = self.vault_run("handover-open", "ho-to-b",
                              "--export", "classroom-export",
                              "--receiver", "recv-museum-b",
                              "--purpose", "classroom-offline-accept",
                              "--directory", self.exchange)
        offer_b = self.exchange / relay_docs.offer_name("ho-to-b")
        accepted_b = self.receiver(self.recv_b, "accept", "--offer", offer_b)
        collected = self.vault_run("handover-collect", "--directory", self.exchange)
        outcome_b = next(o for o in collected["outcomes"]
                         if o.get("handover") == "ho-to-b"
                         and o["verdict"] == "receipt_recorded")
        affirm(outcome_b["state"] == "received", "乙的独立交接没有完成收讫")
        status_a = self.vault_run("handover-status", "ho-to-a-designated")
        affirm(status_a["effective_state"] == "local_delivered",
               "甲的指定交接被乙的材料误用完成")

        # 乙的同一证明复制到独立返回目录重新交付，恢复进度而非新建交接
        copy_b = self.returns / "b-receipt-copy.json"
        shutil.copy(accepted_b["file"], copy_b)
        copy_b.chmod(0o600)
        ingested = self.vault_run("handover-ingest", "--document", copy_b)
        affirm(ingested["verdict"] == "duplicate" and ingested["handover"] == "ho-to-b",
               "重新交付同一证明没有恢复到原交接")
        return {"b_receipt": accepted_b["receipt"]["receipt_id"],
                "a_remains": status_a["effective_state"]}

    def run(self, digests):
        report = {"roles": ["archivist(档案管理员)", "workshop(经办人)",
                            "supervisor(独立复核)", "接收馆甲", "接收馆乙"],
                  "synthetic": True}
        report["happy_path"] = self.happy_path(digests)
        report["withdrawal_race_proven_prior"] = self.withdrawal_race_proven_prior()
        report["withdrawal_first_late_material"] = self.withdrawal_first_late_material()
        report["different_receiver_separate"] = self.different_receiver_separate_acceptance()
        report["final_statuses"] = {
            hid: self.vault_run("handover-status", hid)["effective_state"]
            for hid in ("ho-classroom-1", "ho-race-archive", "ho-withdraw-first",
                        "ho-to-a-designated", "ho-to-b")}
        report["receiver_a_ledger"] = self.receiver(self.recv_a, "ledger")["counts"]
        report["receiver_b_ledger"] = self.receiver(self.recv_b, "ledger")["counts"]
        return report


def main():
    with tempfile.TemporaryDirectory() as folder:
        work = Walkthrough(Path(folder).resolve())
        digests = work.setup_studio()
        work.setup_receivers()
        report = work.run(digests)
        report["digests"] = digests
        print(json.dumps(report, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
