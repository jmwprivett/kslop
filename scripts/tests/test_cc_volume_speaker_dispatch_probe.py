import hashlib
import json
import subprocess
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / "Cyanide/probes/CNDSpecialIconPresentationDispatchProbe.m"
HEADER = ROOT / "Cyanide/probes/CNDSpecialIconPresentationDispatchProbe.h"
SETTINGS = ROOT / "Cyanide/SettingsViewController.m"
SETTINGS_HEADER = ROOT / "Cyanide/SettingsViewController.h"
APP_DELEGATE = ROOT / "Cyanide/AppDelegate.m"
DERIVER = ROOT / "scripts/derive_cc_volume_speaker_dispatch_redirect.py"
MANIFEST = (
    ROOT
    / "docs/research/cc-volume-speaker-dispatch-23A341-iphone17,2.json"
)
CACHE = (
    ROOT
    / ".research/cve-2026-86950/23A341-extracted/23A341__iPhone17,2"
    / "dyld_shared_cache_arm64e"
)


class CCVolumeSpeakerDispatchProbeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = SOURCE.read_text()
        cls.header = HEADER.read_text()
        cls.settings = SETTINGS.read_text()
        cls.settings_header = SETTINGS_HEADER.read_text()
        cls.app_delegate = APP_DELEGATE.read_text()
        cls.manifest = json.loads(MANIFEST.read_text())

    def test_exact_target_and_replacement_match_manifest(self):
        redirect = self.manifest["redirect"]
        target = redirect["target"]
        replacement = redirect["replacement"]
        dispatch = redirect["dispatch"]
        self.assertEqual(target["types"], replacement["types"])
        self.assertEqual(target["types"], "q24@0:8@16")
        self.assertEqual(replacement["implementation"], "mov x0, #0; ret")
        self.assertEqual(replacement["bytesHex"], "000080d2c0035fd6")
        self.assertEqual(self.manifest["analysis"]["tool"], "Ghidra 12.1.4")
        self.assertFalse(self.manifest["analysis"]["hopperUsed"])
        for value in (
            target["impUnslidVMAddress"],
            replacement["impUnslidVMAddress"],
            dispatch["entryUnslidVMAddress"],
            dispatch["frameUnslidVMAddress"],
            dispatch["subcacheFileOffset"],
        ):
            self.assertIn(value.lower(), self.source.lower())
        for key in ("originalPackedWord", "redirectedPackedWord"):
            self.assertIn(dispatch[key].lower(), self.source.lower())
        for key in ("originalGuardHex", "redirectedGuardHex"):
            guard = dispatch[key]
            self.assertIn(guard[:32], self.source)
            self.assertIn(guard[32:], self.source)
        self.assertIn('@"className": @"MRUOutputDeviceAsset"', self.source)
        self.assertIn(
            '@"selector": @"outputDeviceAssetTypeForOutputDeviceRoute:"',
            self.source,
        )
        self.assertIn(
            '@"replacementSelector": @"minimumTrackStyleForSlider:"',
            self.source,
        )

    def test_guard_hashes_and_low_word_only_encoding(self):
        dispatch = self.manifest["redirect"]["dispatch"]
        original = bytes.fromhex(dispatch["originalGuardHex"])
        redirected = bytes.fromhex(dispatch["redirectedGuardHex"])
        self.assertEqual(len(original), 32)
        self.assertEqual(len(redirected), 32)
        self.assertEqual(original[4:], redirected[4:])
        self.assertNotEqual(original[:4], redirected[:4])
        self.assertEqual(
            hashlib.sha256(original).hexdigest(),
            dispatch["originalGuardSHA256"],
        )
        self.assertEqual(
            hashlib.sha256(redirected).hexdigest(),
            dispatch["redirectedGuardSHA256"],
        )
        self.assertEqual(
            int(dispatch["originalPackedWord"], 16) >> 32,
            int(dispatch["redirectedPackedWord"], 16) >> 32,
        )

    def test_separate_permission_ticket_and_one_bounded_target(self):
        self.assertIn(
            '"cc-volume-speaker-presentation-dispatch-permission"',
            self.source,
        )
        self.assertIn(
            '@"CNDCCVolumeSpeakerPresentationDispatchPermission.json"',
            self.source,
        )
        self.assertIn(
            "CNDCCVolumeSpeakerPresentationTargets().count", self.source
        )
        self.assertIn(
            "CNDCCVolumeSpeakerPresentationDispatchPermissionRun",
            self.header,
        )
        self.assertIn(
            "CNDSpecialPresentationPermissionScopeCCVolumeSpeaker, completion",
            self.source,
        )
        self.assertEqual(
            self.source.count(
                '@"name": @"cc-volume-output-device-speaker-policy"'
            ),
            1,
        )
        self.assertIn(
            '@"pid", @"proc", @"task", @"map", @"sharedCacheSlide"',
            self.source,
        )

    def test_probe_uses_shared_lifecycle_and_no_process_contact(self):
        self.assertIn("settings_ensure_krw_for_probe()", self.settings)
        self.assertIn("CNDHailMaryProofModeSpringBoardOnly", self.source)
        self.assertIn("kexploit_early_kwrite32bytes_checked", self.source)
        for forbidden in (
            "kexploit_krw_ready(",
            "kexploit_opa334(",
            "krw_persistence_recover",
            "r_msg",
            "task_for_pid",
        ):
            self.assertNotIn(forbidden, self.source)
        self.assertIn('@"processInjectionCount": @0', self.source)
        self.assertIn('@"remoteCallCount": @0', self.source)

    def test_controls_and_launch_arguments_cover_all_operations(self):
        self.assertIn(
            "CNDSpecialIconPresentationRouteCCVolumeSpeaker = 4",
            self.header,
        )
        functions = (
            "settings_run_cc_volume_speaker_presentation_probe_action",
            "settings_run_cc_volume_speaker_static_presentation_apply_action",
            "settings_run_cc_volume_speaker_static_presentation_restore_action",
            "settings_run_cc_volume_speaker_static_presentation_verify_redirected_action",
            "settings_run_cc_volume_speaker_static_presentation_verify_original_action",
        )
        for function in functions:
            self.assertIn(function, self.settings)
            self.assertIn(function, self.settings_header)
        for label in (
            "Probe CC Volume Speaker Route",
            "Apply CC Volume Speaker Route",
            "Restore CC Volume Route",
            "Verify CC Volume Speaker Route",
            "Verify Original CC Volume Route",
        ):
            self.assertIn(label, self.settings)
        for argument in (
            "--cc-volume-speaker-presentation-probe",
            "--cc-volume-speaker-presentation-apply",
            "--cc-volume-speaker-presentation-restore",
            "--cc-volume-speaker-presentation-verify-redirected",
            "--cc-volume-speaker-presentation-verify-original",
        ):
            self.assertIn(argument, self.app_delegate)
        self.assertIn("case RootSectionProbes:         return 17;", self.settings)

    def test_claim_is_implemented_not_runtime_or_appearance_proved(self):
        self.assertFalse(self.manifest["runtimeVerified"])
        self.assertFalse(self.manifest["appearanceVerified"])
        self.assertEqual(
            self.manifest["claim"]["tradeoff"],
            "route-specific AirPods and CarPlay volume glyphs are suppressed while the redirect is active",
        )
        self.assertIn('@"evidenceClass": @"Implemented"', self.source)
        self.assertIn('@"appearanceEvidenceClass": @"not-run"', self.source)
        self.assertIn('report[@"mutationConfirmed"] = @YES', self.source)

    @unittest.skipUnless(CACHE.is_file(), "exact shared cache is local-only")
    def test_offline_deriver_reproduces_manifest(self):
        result = subprocess.run(
            ["python3", str(DERIVER), str(CACHE)],
            text=True,
            capture_output=True,
            check=True,
        )
        derived = json.loads(result.stdout)
        self.assertEqual(derived["cache"], self.manifest["cache"])
        self.assertEqual(derived["encoding"], self.manifest["encoding"])
        self.assertEqual(derived["redirect"], self.manifest["redirect"])
        self.assertEqual(
            derived["ghidraBehavioralRoute"],
            self.manifest["ghidraBehavioralRoute"],
        )


if __name__ == "__main__":
    unittest.main()
