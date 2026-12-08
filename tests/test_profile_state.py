"""Profile counts, stale background results and the IR report. Nothing here touches the host."""

import json
import os
from pathlib import Path
import re
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, Mock, call, patch

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")

from biometric_manager import face_dialog, face_management, face_profiles, fingerprint_dialog, panel
from biometric_manager import reader_status, services, ui

STAMP = 1_700_000_000_000_000_000


class ProfileCountTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.enrolled = self.root / "enrolled"
        self.enrolled.mkdir()
        self.cache = self.root / "face-profiles.json"

    def marker(self, models, age=0):
        path = self.enrolled / "ataie"
        path.write_text(json.dumps({"models": models}))
        now = path.stat().st_mtime
        os.utime(path, (now - age, now - age))

    def count(self, stamp=STAMP):
        return face_profiles.count("ataie", self.enrolled, self.cache, stamp)

    def test_a_missing_marker_is_unknown_never_zero(self):
        self.assertIsNone(self.count())
        with patch.object(face_profiles, "ENROLLED", self.enrolled), \
                patch.object(face_profiles, "store", return_value=self.cache), \
                patch.object(face_profiles, "key_stamp", return_value=STAMP), \
                patch.object(face_profiles.pwd, "getpwuid", return_value=SimpleNamespace(pw_name="ataie")):
            self.assertIsNone(face_management.local_count())

    def test_unreadable_or_invalid_marker_is_unknown(self):
        (self.enrolled / "ataie").write_text("not json")
        self.assertIsNone(self.count())
        (self.enrolled / "ataie").write_text(json.dumps({"models": -1}))
        self.assertIsNone(self.count())
        (self.enrolled / "ataie").write_text(json.dumps({"models": True}))
        self.assertIsNone(self.count())

    def test_marker_alone_is_used(self):
        self.marker(2)
        self.assertEqual(self.count(), 2)

    def test_verified_count_after_enrollment_replaces_a_missing_or_older_marker(self):
        face_profiles.save(2, self.cache, stamp=STAMP)
        self.assertEqual(self.count(), 2)
        self.marker(1, age=3600)
        self.assertEqual(self.count(), 2)

    def test_a_newer_marker_wins_over_an_older_remembered_count(self):
        face_profiles.save(2, self.cache, stamp=STAMP)
        data = json.loads(self.cache.read_text())
        data["time"] -= 3600
        self.cache.write_text(json.dumps(data))
        self.marker(1)
        self.assertEqual(self.count(), 1)

    def test_a_verified_empty_list_is_a_real_zero(self):
        face_profiles.save(0, self.cache, stamp=STAMP)
        self.assertEqual(self.count(), 0)

    def test_remembered_count_is_ignored_for_a_different_key_or_bad_data(self):
        face_profiles.save(3, self.cache, stamp=STAMP)
        self.assertIsNone(self.count(stamp=STAMP + 1))
        self.assertIsNone(self.count(stamp=None))
        self.cache.write_text("{}")
        self.assertIsNone(self.count())
        face_profiles.save(-1, self.cache, stamp=STAMP)
        face_profiles.save(True, self.cache, stamp=STAMP)
        self.assertIsNone(self.count())

    def test_health_and_overview_treat_unknown_as_unknown(self):
        from biometric_manager import dashboard, health
        facts = health.Facts(versions={"facelock": "0.3.0"}, face_active="active", face_bus=True,
                             face_profiles=None, face_pam=("sudo",))
        card = dashboard.face_card(facts, facts.versions)
        self.assertNotEqual(card.status, "No face enrolled")
        self.assertIn("unknown", card.detail.lower())


class FinishedOperationTests(unittest.TestCase):
    def test_face_operations_record_the_verified_count_before_pages_refresh(self):
        for operation, profiles in (("face-enroll", [1, 2]), ("face-delete", [1]), ("face-clear", []),
                                    ("face-list", [1, 2, 3])):
            events = Mock()
            this = MagicMock()
            this.changed = events.changed
            result = {"profiles": profiles}
            if operation == "face-enroll":
                result.update(enrolled=2, samples=10)
            with patch.object(face_dialog.face_profiles, "save", events.save), \
                    patch.object(face_dialog, "pam_request"):
                face_dialog.FaceDialog.finished(this, operation, 0, result, "", None)
            self.assertEqual(events.mock_calls[:2], [call.save(len(profiles)), call.changed()], operation)

    def test_failed_or_unverified_operations_do_not_record_a_count(self):
        this = MagicMock()
        with patch.object(face_dialog.face_profiles, "save") as save, patch.object(face_dialog, "pam_request"):
            face_dialog.FaceDialog.finished(this, "face-enroll", 1, None, "failed", None)
        save.assert_not_called()

    def test_fingerprint_changes_update_the_remembered_reader_before_pages_refresh(self):
        reader = SimpleNamespace(name="Reader", fingers=("right-index-finger",))
        for operation, expected in (("Enroll", True), ("delete", True), ("clear", True), ("Verify", False)):
            events = Mock()
            this = MagicMock()
            this.changed = events.changed
            with patch.object(fingerprint_dialog.reader_status, "update", events.update), \
                    patch.object(fingerprint_dialog, "pam_request"):
                fingerprint_dialog.FingerprintDialog.finished(this, "done", reader, None, operation, None)
            if expected:
                self.assertEqual(events.mock_calls[:2], [call.update(reader), call.changed()], operation)
            else:
                events.update.assert_not_called()

    def test_reader_status_update_keeps_other_readers_and_replaces_the_changed_one(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "reader.json"
            one, two = SimpleNamespace(name="A", fingers=("x",)), SimpleNamespace(name="B", fingers=())
            reader_status.save([one, two], path)
            reader_status.update(SimpleNamespace(name="A", fingers=("x", "y", "z")), path)
            self.assertEqual(reader_status.load(path)["readers"], [("A", 3), ("B", 0)])
            reader_status.update(SimpleNamespace(name="C", fingers=("x",)), path)
            self.assertEqual(reader_status.load(path)["readers"], [("A", 3), ("B", 0), ("C", 1)])
            reader_status.update(SimpleNamespace(name="A", fingers=()), path)
            self.assertEqual(reader_status.load(path)["readers"][0], ("A", 0))


class StaleResultTests(unittest.TestCase):
    def test_a_result_for_a_replaced_screen_is_dropped(self):
        shown = Mock()
        this = SimpleNamespace(view=3)
        panel.Panel.deliver(this, 3, shown, "fresh")
        shown.assert_called_once_with("fresh")
        shown.reset_mock()
        panel.Panel.deliver(this, 2, shown, "stale")
        shown.assert_not_called()

    def test_every_screen_change_invalidates_earlier_background_requests(self):
        this = MagicMock()
        this.view = 0
        this.scroll.get_root.return_value = None
        with patch.object(panel, "column"):
            panel.Panel.screen(this, "Face recognition")
            first = this.view
            panel.Panel.screen(this, "FaceLock operation")
        self.assertGreater(this.view, first)

    def test_a_change_during_collection_discards_the_old_snapshot_and_collects_again(self):
        this = MagicMock()
        this.refresh_again = False
        this.refresh_action.get_enabled.return_value = False
        this.panels = {}
        ui.Window.refresh(this)
        self.assertTrue(this.refresh_again)
        this.start_collect.assert_not_called()
        snapshot = {"facts": object()}
        ui.Window.render_snapshot(this, snapshot)
        this.start_collect.assert_called_once()
        this.render_overview.assert_not_called()
        self.assertFalse(this.refresh_again)

    def test_an_idle_refresh_collects_immediately_and_renders_its_snapshot(self):
        this = MagicMock()
        this.refresh_again = False
        this.refresh_action.get_enabled.return_value = True
        this.panels = MagicMock()
        this.stack.get_visible_child_name.return_value = "face"
        ui.Window.refresh(this)
        this.start_collect.assert_called_once()
        self.assertFalse(this.refresh_again)
        snapshot = {"facts": object(), "face": (), "fingerprint": (), "authentication": ((), ()),
                    "diagnostics": ()}
        with patch.object(ui, "details_group"):
            ui.Window.render_snapshot(this, snapshot)
        this.render_overview.assert_called_once()


class InfraredReportTests(unittest.TestCase):
    STARTUP = ("\x1b[2m2026-12-08T10:35:57Z\x1b[0m \x1b[32m INFO\x1b[0m \x1b[2mfacelock_cli::commands::daemon"
               "\x1b[0m\x1b[2m:\x1b[0m camera device \x1b[3mdevice\x1b[0m\x1b[2m=\x1b[0m/dev/video2 "
               "\x1b[3mir\x1b[0m\x1b[2m=\x1b[0mtrue \x1b[3mname\x1b[0m\x1b[2m=\x1b[0mcam")

    def fake_query(self, journal_lines):
        shown = SimpleNamespace(returncode=0, stdout="ActiveState=active\nInvocationID=" + "a" * 32 + "\nMainPID=42\n")
        calls = []

        def query(*argv):
            calls.append(argv)
            if argv[0].endswith("systemctl"):
                return shown
            rows = journal_lines
            if "-g" in argv:
                rows = [row for row in rows if re.search(argv[argv.index("-g") + 1], row)]
            rows = rows[-int(argv[argv.index("-n") + 1]):]
            return SimpleNamespace(returncode=0, stdout="\n".join(
                json.dumps({"MESSAGE": row}) for row in rows))
        return query, calls

    def test_startup_report_is_found_after_hundreds_of_later_log_lines(self):
        later = ["WARN facelock_daemon::enroll: skipping dark frame during enroll"] * 300
        query, calls = self.fake_query([self.STARTUP, *later])
        with patch.object(services, "query", query):
            self.assertEqual(services.face_ir_report(), {"/dev/video2"})
        journal = next(argv for argv in calls if argv[0].endswith("journalctl"))
        self.assertIn("-g", journal)

    def test_pattern_selects_the_startup_line_and_not_enrollment_noise(self):
        query, calls = self.fake_query([self.STARTUP, "plain"])
        with patch.object(services, "query", query):
            services.face_ir_report()
        grep = next(argv for argv in calls if "-g" in argv)
        regex = grep[grep.index("-g") + 1]
        self.assertTrue(re.search(regex, self.STARTUP))
        self.assertFalse(re.search(regex, "WARN facelock_daemon::enroll: skipping dark frame"))

    def test_no_report_means_unconfirmed_not_a_guess(self):
        query, _ = self.fake_query(["INFO unrelated"])
        with patch.object(services, "query", query):
            self.assertEqual(services.face_ir_report(), set())


if __name__ == "__main__":
    unittest.main()
