from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from pathlib import Path
from threading import Barrier

from conservault import codec
from conservault.collections import accessions, chronicle, condition, exposure, permissions, reclaim, scrub, tray
from conservault.files import describe, manifest, safeio

from support import CURATOR, ITEM, RESTORER, REVIEWER, SECOND, START, Lab


class Intake(Lab):
    def test_sealed_replay_and_parent_never_rewrites_history(self):
        spec = self.statement()
        registered = self.admit(spec)
        replay = self.admit(spec, START+1)
        self.assertEqual(registered["fingerprint"], replay["fingerprint"])
        self.assertTrue(replay["replayed"])
        changed = {**spec, "reason": "另一理由"}
        self.error("submission_conflict", self.admit, changed, START+2)
        self.error("stale_parent", self.admit, {**spec, "submission": "later-intake"}, START+3)
        second = self.statement(parent=1, submission="later-intake")
        admitted = self.admit(second, START+4)
        self.assertEqual(admitted["revision"], 2)
        original = self.cmd(chronicle.sealed_manifest, REVIEWER, ITEM, 1)
        self.assertEqual(original["sealed"], spec)
        self.assertEqual(len(self.rev(2)["materials"]), 4)
        history = self.cmd(accessions.list_revisions, RESTORER, ITEM, 0, 10)
        self.assertEqual([r["parent"] for r in history["revisions"]], [0, 1])

    def test_binary_extensions_special_modes_and_linked_source_are_rejected(self):
        spec = self.statement()
        linked = self.input / "preview/shape.xyz"
        external = self.root / "outside"
        external.write_bytes(linked.read_bytes())
        linked.unlink()
        linked.symlink_to(external)
        self.error("unsafe_file", self.admit, spec)
        linked.unlink()
        linked.hardlink_to(external)
        self.error("unsafe_file", self.admit, spec)
        linked.unlink()
        linked.write_bytes(external.read_bytes())
        linked.chmod(0o700)
        self.error("unsafe_permissions", self.admit, spec)
        self.assertEqual(self.cmd(accessions.list_items, CURATOR, "", 8, True)["items"][0]["head"], 0)
        self.assertFalse(list(self.vault.object_names()))

    def test_dot_segments_case_collisions_ancestor_links_and_missing_materials(self):
        spec = self.statement()
        bad = deepcopy(spec)
        bad["files"][0]["path"] = "preview/../orig"
        self.error("invalid_input", manifest.declaration, bad)
        collision = deepcopy(spec)
        extra = next(row for row in collision["files"] if row["path"] == "preview/shape.xyz").copy()
        extra["path"] = "preview/Shape.xyz"
        collision["files"].append(extra)
        self.error("path_collision", manifest.declaration, collision)
        alias = self.root / "alias"
        alias.symlink_to(self.input, target_is_directory=True)
        self.error("unsafe_path", manifest.load, spec, alias)
        (self.input / "preview/intro.txt").unlink()
        self.error("missing_entries", self.admit, spec)
        (self.input / "unknown.txt").write_text("extra")
        self.error("unexpected_entry", self.admit, spec)

    def test_preview_requires_finite_coordinates_and_explicit_origin(self):
        spec = self.statement()
        bad = deepcopy(spec)
        target = next(row for row in bad["files"] if row["path"] == "preview/shape.xyz")
        target["derived_from"] = "provenance/origin.json"
        self.error("invalid_provenance", manifest.declaration, bad)
        (self.input / "preview/shape.xyz").write_text("1 nan 9\n")
        self.error("preview_format", describe.produce, self.raw, self.input)
        (self.input / "preview/shape.xyz").write_text("1 99 9\n")
        self.error("file_mismatch", self.admit, spec)
        final = self.statement()
        self.assertNotEqual(codec.checksum(spec), codec.checksum(final))
        self.assertEqual(self.admit(final)["revision"], 1)

    def test_stage_survives_source_removal_and_cannot_rebase_without_review(self):
        stage = self.stage("first-draft")
        self.assertEqual(stage["state"], "queued")
        current = self.cmd(tray.preview, self.vault, RESTORER, "first-draft")
        self.assertTrue(current["matches_parent"])
        self.admit(self.statement(submission="other-capture"), START+1)
        self.error("outside_scope", self.cmd, tray.finish, self.vault, SECOND, "first-draft", now=START+2)
        self.error("stale_parent", self.cmd, tray.finish, self.vault, RESTORER, "first-draft", now=START+3)
        self.assertEqual(self.cmd(tray.abandon, RESTORER, "first-draft", "父版本更新", now=START+4)["state"], "cancelled")
        draft = self.stage("follow-up", self.statement(parent=1, submission="updated-work"), START+5)
        (self.input / "scan/handle.dat").unlink()
        completed = self.cmd(tray.finish, self.vault, CURATOR, draft["id"], now=START+6)
        self.assertEqual(completed["revision"], 2)
        self.assertTrue(self.cmd(tray.finish, self.vault, RESTORER, draft["id"], now=START+7)["replayed"])

    def test_restricting_an_alias_propagates_to_prior_classroom_entitlement(self):
        self.admit()
        initial = self.request()
        self.approve()
        self.export()
        preview = self.content("preview/shape.xyz")
        (self.input / "scan/handle.dat").write_bytes(preview)
        draft = self.stage("raw-alias", self.statement(parent=1, submission="alias-lab"), START+2)
        exposure_report = self.cmd(exposure.planned, REVIEWER, draft["id"], 10)
        self.assertEqual([row["id"] for row in exposure_report["potentially_blocked_packets"]], [initial["id"]])
        self.cmd(tray.finish, self.vault, RESTORER, draft["id"], now=START+2)
        self.error("restricted_material", self.cmd, permissions.effective, RESTORER, initial["id"], now=START+3)
        report = self.cmd(chronicle.trace_preview, REVIEWER, ITEM, 1, "preview/shape.xyz")
        self.assertFalse(report["eligible_by_classification"])
        self.assertEqual(report["restricted_aliases"][0]["revision"], 2)
        comparison = self.cmd(chronicle.compare, REVIEWER, ITEM, 1, 2)
        delta = next(row for row in comparison["differences"] if row["path"] == "scan/handle.dat")
        self.assertIn("digest", delta["changes"])

    def test_two_independent_intakes_only_one_head_wins(self):
        spec = self.statement()
        barrier = Barrier(2)
        def submit(name):
            barrier.wait(timeout=4)
            try:
                return self.admit({**spec, "submission": name})
            except codec.Error as exc:
                return exc.code
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = [f.result(timeout=8) for f in [
                pool.submit(submit, "lab-team-one"), pool.submit(submit, "lab-team-two"),
            ]]
        self.assertEqual(results.count("stale_parent"), 1)
        self.assertEqual(len(self.cmd(accessions.list_revisions, CURATOR, ITEM, 0, 25)["revisions"]), 1)

    def test_unattached_cleanup_rechecks_when_a_new_draft_has_claimed_object(self):
        first = self.stage("old-draft")
        self.cmd(tray.abandon, RESTORER, first["id"], "按新的清单处理")
        sample = self.cmd(reclaim.inspect, self.vault, CURATOR, "", 10)["unattached"]
        self.assertEqual(len(sample), 4)
        target = sample[0]
        original = {"digest": target["digest"], "token": target["token"]}
        self.stage("new-draft")
        self.error("reclaim_changed", self.cmd, reclaim.discard, self.vault, CURATOR, [original])
        self.assertTrue(self.blob_path(target["digest"]).exists())
        self.cmd(tray.abandon, RESTORER, "new-draft", "取消课堂排期")
        self.assertEqual(self.cmd(reclaim.discard, self.vault, CURATOR, [original])["removed"], [target["digest"]])

    def test_scrub_has_a_frozen_object_set_and_commits_hold_before_progress(self):
        self.admit()
        first = self.cmd(scrub.begin, REVIEWER, "winter-scrub", ITEM)
        self.assertEqual(first["total"], 4)
        digest = self.digest("preview/shape.xyz")
        self.blob_path(digest).write_bytes(b"changed")
        content = self.input / "scan/handle.dat"
        content.write_bytes(b"other original material")
        (self.input / "preview/shape.xyz").write_bytes(b"9 9 9\n")
        self.admit(self.statement(parent=1, submission="fresh-capture"), START+1)
        state = self.cmd(scrub.advance, self.vault, REVIEWER, "winter-scrub", 2, now=START+2)
        self.assertEqual(state["processed"], 2)
        self.assertEqual(state["counts"]["pending"], 2)
        rest = self.cmd(scrub.advance, self.vault, REVIEWER, "winter-scrub", 5, now=START+3)
        self.assertEqual(rest["counts"]["unhealthy"], 1)
        self.assertEqual(rest["total"], 4)
        self.assertEqual(self.cmd(scrub.advance, self.vault, REVIEWER, "winter-scrub", 8, now=START+3)["processed"], 0)
        report = self.cmd(condition.impact, CURATOR, digest, after=0, limit=4)
        self.assertTrue(report["blob"]["held"])
        self.assertEqual(report["recent_cases"][0]["opened_by"], REVIEWER)
