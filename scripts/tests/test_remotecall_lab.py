"""Offline tests for the fail-closed vPhone RemoteCall repair gate."""

from __future__ import annotations

import importlib.util
import struct
import unittest
from pathlib import Path


MODULE_PATH = Path(__file__).resolve().parents[1] / "lab/cnd_remotecall_lab.py"
SPEC = importlib.util.spec_from_file_location("cnd_remotecall_lab", MODULE_PATH)
assert SPEC and SPEC.loader
lab = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(lab)


class MarkerTests(unittest.TestCase):
    def test_parse_marker_rejects_duplicate_key(self) -> None:
        with self.assertRaisesRegex(lab.LabError, "invalid marker line"):
            lab.parse_marker("target=SpringBoard\ntarget=Spotlight\n")

    def test_validate_marker_binds_target_pid_and_socket(self) -> None:
        values = lab.parse_marker(
            "version=1\nmodel=VPHONE\ntarget=SpringBoard\npid=39\n"
            "socket=/var/tmp/cyanide-remotecall-SpringBoard.sock\n"
        )
        self.assertEqual(
            lab.validate_target_marker(values, "SpringBoard", 39),
            "/var/tmp/cyanide-remotecall-SpringBoard.sock",
        )
        with self.assertRaisesRegex(lab.LabError, "PID is stale"):
            lab.validate_target_marker(values, "SpringBoard", 40)
        with self.assertRaisesRegex(lab.LabError, "wrong target"):
            lab.validate_target_marker(values, "Spotlight", 39)


class MailboxTests(unittest.TestCase):
    def test_mailbox_sequences_require_exact_protocol_size(self) -> None:
        data = bytearray(lab.MAILBOX_SIZE)
        struct.pack_into("<QQ", data, 0, 202, 201)
        self.assertEqual(lab.mailbox_sequences(bytes(data)), (202, 201))
        with self.assertRaisesRegex(lab.LabError, "size mismatch"):
            lab.mailbox_sequences(bytes(data[:-1]))

    def test_expected_endpoint_is_target_specific(self) -> None:
        self.assertEqual(
            lab.expected_socket_path("SpringBoard"),
            "/var/tmp/cyanide-remotecall-SpringBoard.sock",
        )
        self.assertEqual(
            lab.expected_socket_path("installd"),
            "/var/installd/Library/Caches/.cnd-rc",
        )


class CyanideIdentityTests(unittest.TestCase):
    def test_running_bundle_path_ignores_stale_bundle_directories(self) -> None:
        processes = [
            (1, "/sbin/launchd"),
            (1219, "/var/containers/Bundle/Application/"
                   "E9B14D54-5E4C-48A2-ADBE-1B5FEC9EC7BE/"
                   "Cyanide.app/Cyanide"),
            (1300, "/System/Library/CoreServices/SpringBoard.app/SpringBoard"),
        ]
        self.assertEqual(
            lab.running_cyanide_bundle_paths(processes),
            ["/var/containers/Bundle/Application/"
             "E9B14D54-5E4C-48A2-ADBE-1B5FEC9EC7BE/Cyanide.app"],
        )

    def test_running_bundle_path_rejects_ambiguous_live_processes(self) -> None:
        processes = [
            (1219, "/var/containers/Bundle/Application/"
                   "AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA/"
                   "Cyanide.app/Cyanide"),
            (1220, "/var/containers/Bundle/Application/"
                   "BBBBBBBB-BBBB-BBBB-BBBB-BBBBBBBBBBBB/"
                   "Cyanide.app/Cyanide --diagnostic"),
        ]
        self.assertEqual(len(lab.running_cyanide_bundle_paths(processes)), 2)


if __name__ == "__main__":
    unittest.main()
