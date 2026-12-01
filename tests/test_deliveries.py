import os
import sqlite3
import zipfile
from pathlib import Path
from unittest.mock import patch

from conservault.collections import accessions, chronicle, condition, diagnosis, handoff, permissions, reclaim
from conservault.collections import reconcile, staff, transfers
from conservault.files import checkpoint, compare_index, custody, packaging, safeio

from support import CURATOR, ITEM, RESTORER, REVIEWER, SECOND, START, Lab


class Delivery(Lab):
    def filled(self, *, until=START+1000):
        self.admit()
        requested = self.request(until=until)
        reviewed = self.approve()
        result = self.export()
        self.assertEqual(requested["state"], "pending")
        self.assertEqual(reviewed["state"], "approved")
        self.assertEqual(result["state"], "ready")
        return result

    def deliver(self, name="first-handoff", now=START, actor=RESTORER, directory=None):
        return handoff.deliver(self.registry, self.vault, actor, name, "first-export", directory or self.output, now)

    def test_classroom_package_has_only_approved_preview_and_no_private_source(self):
        self.filled()
        ready = self.deliver()
        self.assertTrue(ready["created"])
        published = self.output / ready["file"]
        with zipfile.ZipFile(published) as archive:
            self.assertEqual(archive.namelist(), ["catalog.json", "preview/shape.xyz"])
            self.assertNotIn(b"scan/handle.dat", archive.read("catalog.json"))
            self.assertEqual(archive.read("preview/shape.xyz"), self.content("preview/shape.xyz"))
            self.assertEqual(archive.getinfo("preview/shape.xyz").external_attr >> 16 & 0o777, 0o600)
        verified = custody.verify(published, ready["digest"])
        self.assertEqual((verified["audience"], verified["files"]), ("classroom", 1))
        proof = self.cmd(custody.describe_record, REVIEWER, "first-export")
        self.assertEqual(proof["handoffs"][0]["id"], "first-handoff")
        self.assertFalse(self.deliver(now=START+1)["created"])
        self.assertEqual(published.stat().st_mode & 0o777, 0o600)

    def test_archive_requires_independent_people_and_binds_selection(self):
        self.admit()
        raw = ["scan/handle.dat", "provenance/origin.json"]
        self.error("outside_scope", self.request, "archival", paths=raw, audience="archive")
        self.error("restricted_material", self.request, "ordinary", paths=raw)
        result = self.request("archival", paths=raw, audience="archive", actor=CURATOR)
        self.error("separate_review", self.approve, "archival", CURATOR)
        self.approve("archival")
        self.error("outside_scope", self.export, "archival")
        confirmation = self.export("archival", actor=CURATOR)
        ready = self.deliver(actor=CURATOR)
        self.assertEqual(ready["digest"], confirmation["digest"])
        self.assertEqual(result["revision"], 1)
        with zipfile.ZipFile(self.output / ready["file"]) as archive:
            self.assertEqual(archive.namelist(), ["catalog.json", "provenance/origin.json", "scan/handle.dat"])

    def test_staff_and_expiry_checks_remain_effective_for_cached_file(self):
        self.filled(until=START+10)
        self.error("outside_scope", self.deliver, actor=SECOND, now=START+1)
        self.cmd(staff.change, CURATOR, REVIEWER, "reviewer", False, now=START+2)
        self.error("approval_lost", self.deliver, now=START+3)
        self.cmd(staff.change, CURATOR, REVIEWER, "reviewer", True, now=START+4)
        self.error("packet_expired", self.deliver, now=START+10)
        self.error("packet_expired", self.deliver, now=START+7)
        self.assertFalse(list(self.output.iterdir()))
        status = self.cmd(diagnosis.export_state, self.vault, REVIEWER, "first-export", now=START+11)
        self.assertEqual(status["cache"], "verified")
        self.assertFalse(status["usable"])

    def test_existing_output_collision_preserves_file_and_incomplete_receipt(self):
        self.filled()
        file = self.output / "first-export.zip"
        file.write_bytes(b"untouched existing")
        file.chmod(0o600)
        self.error("output_conflict", self.deliver)
        attempt = self.cmd(handoff.status, RESTORER, "first-handoff")
        self.assertEqual(attempt["state"], "completion_unconfirmed")
        self.assertEqual(file.read_bytes(), b"untouched existing")
        other = self.root / "other"
        other.mkdir(mode=0o700)
        self.error("handoff_conflict", self.deliver, directory=other)
        statuses = self.cmd(handoff.listing, CURATOR, export_id="first-export", after="", limit=10, unfinished=True)
        self.assertEqual([row["id"] for row in statuses["handoffs"]], ["first-handoff"])

    def test_copy_interrupted_before_receipt_can_be_recovered_without_rewriting_file(self):
        self.filled()
        actual = transfers.issue
        def crash(*args, **kwargs):
            actual(*args, **kwargs)
            raise RuntimeError("移交后中断")
        with patch("conservault.collections.handoff.transfers.issue", side_effect=crash):
            with self.assertRaisesRegex(RuntimeError, "中断"):
                self.deliver()
        self.assertTrue((self.output / "first-export.zip").exists())
        before = (self.output / "first-export.zip").stat().st_ino
        self.assertEqual(self.cmd(handoff.status, CURATOR, "first-handoff")["state"], "completion_unconfirmed")
        fixed = self.deliver(now=START+1)
        self.assertFalse(fixed["created"])
        self.assertEqual((self.output / "first-export.zip").stat().st_ino, before)
        self.assertEqual(self.cmd(handoff.status, CURATOR, "first-handoff", now=START+1)["state"], "completed")

    def test_file_isolation_can_rebuild_same_ready_digest_with_original_approval(self):
        self.filled()
        record = self.cmd(transfers.lookup, "first-export")
        managed = self.vault.packet_file("first-export")
        managed.write_bytes(b"not a delivery")
        output = self.cmd(reconcile.settle, self.vault, CURATOR, "first-export")
        self.assertEqual(output["action"], "isolated")
        self.assertFalse(managed.exists())
        repaired = self.cmd(reconcile.settle, self.vault, CURATOR, "first-export")
        self.assertEqual(repaired["action"], "repaired")
        self.assertEqual(repaired["digest"], record["digest"])
        self.assertTrue(self.deliver()["created"])

    def test_revoked_cache_is_deleted_but_issued_artifact_remains_historical(self):
        ready = self.filled()
        out = self.deliver()
        self.cmd(permissions.withdraw, CURATOR, "lesson-pack", "暂停外发", now=START+1)
        self.error("invalid_state", self.deliver, now=START+2)
        settled = self.cmd(reconcile.settle, self.vault, CURATOR, "first-export", now=START+3)
        self.assertEqual(settled["action"], "discarded")
        self.assertFalse(self.vault.packet_file("first-export").exists())
        self.assertEqual(custody.verify(self.output / out["file"], ready["digest"])["packet"], "lesson-pack")
        with safeio.open_root(self.output) as parent:
            old = safeio.read_at(parent, out["file"])
        mark = self.cmd(chronicle.verify_copy, REVIEWER, "first-export", old, now=START+4)
        self.assertEqual(mark["approval"], "revoked")
        self.assertEqual(mark["archive_state"], "withdrawn")

    def test_quarantine_blocks_prior_delivery_and_exact_restoration_requires_other_staff(self):
        self.filled()
        identity = self.digest("preview/shape.xyz")
        self.blob_path(identity).write_bytes(b"changes")
        self.error("blob_integrity", self.deliver, now=START+1)
        findings = self.cmd(condition.check_revision, self.vault, REVIEWER, ITEM, 1, True, now=START+2)
        self.assertFalse(findings["all_valid"])
        self.error("blob_held", self.deliver, now=START+3)
        self.error("separate_review", self.cmd, condition.restore, self.vault, REVIEWER, identity, "查实",
                   self.input / "preview/shape.xyz", now=START+4)
        self.error("replacement_mismatch", self.cmd, condition.restore, self.vault, CURATOR, identity, "查实",
                   self.input / "scan/handle.dat", now=START+5)
        resolution = self.cmd(condition.restore, self.vault, CURATOR, identity, "重新核对合成原件",
                              self.input / "preview/shape.xyz", now=START+6)
        self.assertEqual(resolution["state"], "closed")
        self.assertTrue(self.deliver(now=START+7)["created"])
        self.assertEqual(self.rev()["held_count"], 0)

    def test_index_checkpoint_represents_history_and_cannot_be_overwritten(self):
        self.filled()
        path = self.output / "saved.sqlite"
        output = checkpoint.backup(self.registry, path, CURATOR, START)
        self.assertEqual(output["counts"]["revision"], 1)
        self.assertEqual(output["counts"]["export"], 1)
        self.assertEqual(output["sha256"], checkpoint.inspect(path, output["sha256"])["sha256"])
        self.error("checkpoint_exists", checkpoint.backup, self.registry, path, CURATOR, START)
        lost = self.digest("preview/shape.xyz")
        self.blob_path(lost).unlink()
        paired = self.cmd(compare_index.verify_objects, self.vault, CURATOR, path, output["sha256"], after="", limit=10)
        self.assertIn("file_missing_or_changed", [entry["state"] for entry in paired["objects"]])
        self.assertEqual(output["counts"]["blob"], len(paired["objects"]))

    def test_index_check_validates_sealed_manifests_even_without_external_digest(self):
        self.filled()
        path = self.output / "saved.sqlite"
        checkpoint.backup(self.registry, path, CURATOR, START)
        with sqlite3.connect(path) as db:
            db.execute("UPDATE material SET display='另一件材料' WHERE classification='preview'")
        self.error("checkpoint_integrity", checkpoint.inspect, path, None)

    def test_atomic_write_residue_can_be_cleaned_without_deleting_committed_blob(self):
        self.admit()
        target = self.blob_path(self.digest("scan/handle.dat"))
        residue = target.parent / (".writing-" + "a"*24)
        os.link(target, residue)
        self.error("blob_integrity", self.vault.check_blob, target.name, len(self.content("scan/handle.dat")))
        cleared = self.cmd(reclaim.clean, self.vault, CURATOR, 10)
        self.assertEqual(len(cleared["cleared"]), 1)
        self.assertFalse(residue.exists())
        self.assertEqual(self.vault.check_blob(target.name, len(self.content("scan/handle.dat"))), self.content("scan/handle.dat"))

    def test_completed_handoff_does_not_reissue_if_destination_copy_disappears(self):
        self.filled()
        result = self.deliver()
        file = self.output / result["file"]
        file.unlink()
        self.error("delivered_copy_missing", self.deliver, now=START+1)
        self.assertFalse(file.exists())
        self.assertEqual(self.cmd(handoff.status, CURATOR, "first-handoff")["state"], "completed")
        issued = self.deliver("second-handoff", now=START+2)
        self.assertEqual(issued["digest"], result["digest"])
        self.assertTrue(issued["created"])

    def test_frozen_item_suspends_a_cache_without_making_it_discardable(self):
        ready = self.filled()
        self.cmd(accessions.freeze, CURATOR, ITEM, True, "检查工作台", now=START+1)
        self.error("item_frozen", self.deliver, now=START+2)
        state = self.cmd(reconcile.settle, self.vault, CURATOR, "first-export", now=START+3)
        self.assertEqual(state["status"], "suspended")
        self.assertTrue(state["cached"])
        self.cmd(accessions.freeze, CURATOR, ITEM, False, "复核完成", now=START+4)
        issued = self.deliver(now=START+5)
        self.assertEqual(issued["digest"], ready["digest"])

    def test_audit_window_excludes_later_handoff_when_paging(self):
        self.filled()
        page = self.cmd(chronicle.audit_feed, REVIEWER, after=0, through=None, limit=2,
                        subject=None, action=None)
        self.deliver(now=START+1)
        cursor = page["next"]
        events = [row["action"] for row in page["events"]]
        while cursor is not None:
            part = self.cmd(chronicle.audit_feed, REVIEWER, after=cursor, through=page["through"], limit=2,
                            subject=None, action=None, now=START+2)
            events.extend(row["action"] for row in part["events"])
            cursor = part["next"]
        self.assertIn("export_prepared", events)
        self.assertNotIn("handoff_completed", events)
        latest = self.cmd(chronicle.audit_feed, REVIEWER, after=page["through"], through=None, limit=10,
                          subject=None, action=None, now=START+2)
        self.assertEqual([row["action"] for row in latest["events"]], ["handoff_started", "handoff_completed"])
