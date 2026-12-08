"""Status classification and page behavior. Nothing here touches the host."""

from dataclasses import replace
from datetime import datetime
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")

from biometric_manager import auth_panel, authorization, dashboard, health, reader_status, services, ui
from biometric_manager.model import State

READY = health.Facts(
    versions={"facelock": "0.3.0", "fprintd": "1"}, face_active="active", face_bus=True, face_profiles=1,
    face_pam=("sudo",), fprint_state="inactive", fprint_activatable=True, tpm=True, tpm_configured=True,
    password_pam=True, reader_hardware=("Broadcom",), broadcom_plugin=True)


def by_key(facts, record=None):
    return {card.key: card for card in dashboard.cards(facts, record)}


class StatusTests(unittest.TestCase):
    def test_idle_fprintd_is_on_demand_only_with_activation_evidence(self):
        output = "LoadState=loaded\nActiveState=inactive\nSubState=dead\n"
        self.assertEqual(services.unit_findings(services.FPRINT_UNIT, output, True)[0].state, State.IDLE)
        self.assertEqual(services.unit_findings(services.FPRINT_UNIT, output, False)[0].state, State.INACTIVE)
        failed = output.replace("inactive", "failed")
        self.assertEqual(services.unit_findings(services.FPRINT_UNIT, failed, True)[0].state, State.FAILED)

    def test_idle_driver_is_neither_ready_nor_broken(self):
        card = by_key(READY)["fingerprint"]
        self.assertEqual((card.level, card.status), ("idle", "Idle / On demand"))
        self.assertEqual(health.troubleshoot(READY), ())
        self.assertEqual(by_key(replace(READY, fprint_state="failed"))["fingerprint"].level, "failure")

    def test_last_check_never_becomes_live_readiness(self):
        record = {"time": "2026-12-07 10:00", "readers": [("Reader", 2)]}
        card = by_key(replace(READY, fprint_activatable=False), record)["fingerprint"]
        self.assertEqual(card.level, "unknown")
        self.assertIn("Last check", card.detail)

    def test_cards_report_unknown_and_failure_separately(self):
        self.assertTrue(all(c.level == "unknown" for c in dashboard.cards(health.Facts())))
        self.assertEqual(by_key(READY)["face"].status, "Ready")
        self.assertEqual(by_key(replace(READY, face_pam=()))["face"].status, "Authentication off")
        self.assertEqual(by_key(replace(READY, password_pam=False))["password"].level, "failure")

    def test_reader_record_round_trip_and_bad_file(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "reader.json"
            self.assertIsNone(reader_status.load(path))
            reader_status.save([SimpleNamespace(name="R", fingers=("a", "b"))], path, datetime(2026, 1, 2, 3, 4))
            self.assertEqual(reader_status.load(path), {"time": "2026-01-02 03:04", "readers": [("R", 2)]})
            path.write_text("{")
            self.assertIsNone(reader_status.load(path))


class PageTests(unittest.TestCase):
    def test_close_is_refused_while_a_page_is_busy(self):
        window = Mock(panels={"face": Mock(busy=False), "fingerprint": Mock(busy=True)})
        self.assertTrue(ui.Window.on_close(window))
        window.panels["fingerprint"].busy = False
        self.assertFalse(ui.Window.on_close(window))

    def test_authentication_refresh_never_requests_authorization(self):
        panel = Mock(feedback="")
        with patch.object(auth_panel, "packaged_helper", return_value=True):
            auth_panel.AuthPanel.dashboard(panel, True, False, True, {n: False for n in auth_panel.SERVICES}, set())
        panel.review.assert_not_called()
        panel.start.assert_not_called()

    def test_authentication_controls_prompt_once(self):
        gate = authorization.PamRequest()
        panel = Mock()
        with patch.object(auth_panel, "pam_request", gate), patch.object(auth_panel, "Adw") as adw, \
                patch.object(auth_panel, "Thread") as thread:
            auth_panel.AuthPanel.review(panel, "t", "d", Mock())
            auth_panel.AuthPanel.review(panel, "t", "d", Mock())
            adw.AlertDialog.assert_called_once()
            token = gate.token
            auth_panel.AuthPanel.start(panel, token, Mock())
            auth_panel.AuthPanel.start(panel, token, Mock())
            thread.return_value.start.assert_called_once()


if __name__ == "__main__":
    unittest.main()
