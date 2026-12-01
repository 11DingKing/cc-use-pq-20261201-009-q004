from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import time
import zipfile
from pathlib import Path

from support import CURATOR, FIXTURES, ITEM, RESTORER, REVIEWER


def affirm(condition, message):
    if not condition:
        raise RuntimeError(message)


class Acceptance:
    def __init__(self, root):
        self.root = root
        self.vault = root / "private"
        self.courier = root / "courier"
        self.courier.mkdir(mode=0o700)

    def step(self, *command, success=True):
        result = subprocess.run(
            [sys.executable, "-B", "-m", "conservault", *map(str, command)],
            capture_output=True, text=True, timeout=12, check=success,
        )
        if success:
            return json.loads(result.stdout)
        affirm(result.returncode == 2, "错误操作没有因权限与状态受理而拒绝")
        return json.loads(result.stderr)

    def run(self, action, *arguments, actor=CURATOR, success=True):
        return self.step("vault", "--root", self.vault, action, *arguments,
                         "--actor", actor, success=success)

    def form(self, filename, data):
        target = self.root / filename
        target.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
        return target

    def setup(self):
        self.step("vault", "--root", self.vault, "init", CURATOR)
        self.run("staff-set", RESTORER, "restorer")
        self.run("staff-set", REVIEWER, "reviewer")
        self.run("item-register", ITEM, "合成铜柄")
        item = FIXTURES / "model"
        described = self.step("describe", "--input", FIXTURES / "catalog.json", "--source", item)
        incoming = self.form("incoming.json", described)
        self.run("stage", "first-tray", "--input", incoming, "--source", item, actor=RESTORER)
        mark = self.run("stage-seal", "first-tray", actor=RESTORER)
        affirm(mark["revision"] == 1, "没有封存正式修复版本")
        self.run("manifest", ITEM, 1)
        return described

    def release(self):
        record = {
            "packet": "classroom-december", "item": ITEM, "revision": 1, "audience": "classroom",
            "paths": ["preview/shape.xyz"], "label": "三维实训", "until": int(time.time())+500,
        }
        request = self.form("request.json", record)
        self.run("packet-request", "--input", request, actor=RESTORER)
        stopped = self.run("export-queue", record["packet"], "delivery-one", actor=RESTORER, success=False)
        affirm(stopped["error"]["code"] == "invalid_state", "没有独立复核的课堂文件可出库")
        self.run("packet-review", record["packet"], actor=REVIEWER)
        self.run("export-queue", record["packet"], "delivery-one", actor=RESTORER)
        return self.run("export-prepare", "delivery-one", actor=RESTORER)

    def protect_and_retry(self, document, issue):
        marker = next(row["digest"] for row in document["files"] if row["path"]=="preview/shape.xyz")
        cached = self.vault / "blobs" / marker[:2] / marker
        cached.write_bytes(b"local altered contents")
        checked = self.run("inspect-version", ITEM, 1, "--hold", actor=REVIEWER)
        affirm(not checked["all_valid"], "没有通过恢复操作发现篡改")
        blocked = self.run("handoff", "classroom-one", "delivery-one", "--directory", self.courier,
                           actor=RESTORER, success=False)
        affirm(blocked["error"]["code"] == "blob_held", "已隔离材料仍能从缓存交付")
        self.run("restore-object", marker, "已复核的原预览", "--source", FIXTURES/"model/preview/shape.xyz")
        issued = self.run("handoff", "classroom-one", "delivery-one", "--directory", self.courier, actor=RESTORER)
        repeated = self.run("handoff", "classroom-one", "delivery-one", "--directory", self.courier, actor=RESTORER)
        affirm(issued["created"] and repeated["replayed"], "重复交付未复用原副本")
        detached = self.courier / issued["file"]
        with zipfile.ZipFile(detached) as package:
            affirm(package.namelist()==["catalog.json", "preview/shape.xyz"], "课堂包含未选范围")
        self.step("verify-packet", "--source", detached, issue["digest"])
        stored = self.run("backup-index", "--output", self.courier/"catalog-copy.sqlite")
        checked_archive = self.step("verify-index", "--source", self.courier/"catalog-copy.sqlite",
                                    "--sha256", stored["sha256"])
        return {
            "sealed_revision": 1, "classroom_scope_verified": True, "quarantine_stopped_handoff": True,
            "handoff_replayed": repeated["replayed"], "versions_in_backup": checked_archive["counts"]["revision"],
        }


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as folder:
        work = Acceptance(Path(folder).resolve())
        rows = work.setup()
        package = work.release()
        print(json.dumps(work.protect_and_retry(rows, package), ensure_ascii=False))
