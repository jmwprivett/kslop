"""Guard the three-consumer CPU grant route and removal of silent audio."""

from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[2]
SETTINGS = (ROOT / "Cyanide/SettingsViewController.m").read_text()
GRANT = (ROOT / "Cyanide/CNDBackgroundCPUGrant.m").read_text()
TABS = (ROOT / "Cyanide/installer/MainTabBarController.m").read_text()


class SharedBackgroundCPUGrantTests(unittest.TestCase):
    def test_three_consumers_share_one_owner_without_audio(self):
        wanted = SETTINGS.split("static BOOL settings_shared_cpu_grant_wanted(void)", 1)[1].split("\n}", 1)[0]
        reconcile = SETTINGS.split("void settings_reconcile_snowboard_automatic_repair_lifetime(void)", 1)[1].split("\n}", 1)[0]
        self.assertIn("settings_snowboard_automatic_repair_is_active()", wanted)
        self.assertIn("settings_snowboard_fixer_upper_is_active()", wanted)
        self.assertIn("kSettingsCylinderRemadeEnabled", wanted)
        self.assertIn("settings_reconcile_shared_cpu_grant()", reconcile)
        self.assertNotIn("ds_keepalive", SETTINGS)
        self.assertFalse((ROOT / "Cyanide/DSKeepAlive.m").exists())
        self.assertNotIn("<string>audio</string>",
                         (ROOT / "Cyanide/Info.plist").read_text())

    def test_grant_is_shared_and_cleanup_requires_readback(self):
        owner = SETTINGS.split("static void settings_reconcile_shared_cpu_grant_attempt(", 1)[1].split("static void settings_reconcile_shared_cpu_grant(void)", 1)[0]
        self.assertIn("settings_ensure_krw_for_probe()", owner)
        self.assertIn("CNDBackgroundCPUGrantAcquire(getpid())", owner)
        self.assertIn("CNDBackgroundCPUGrantRelease(", owner)
        self.assertIn('cleanup[@"assertionInvalidAfterCleanup"]', owner)
        self.assertIn('cleanup[@"associationCleared"]', owner)
        self.assertIn('cleanup[@"remoteCallCleaned"]', owner)
        self.assertIn("g_sbl_shared_cpu_grant", owner)
        self.assertIn('init_remote_call(CND_CPU_SPRINGBOARD, false)', GRANT)
        self.assertIn('destroy_remote_call()', GRANT)
        self.assertIn('"RBSCPUAccessGrant"', GRANT)
        self.assertNotIn('"RBSDurationAttribute"', GRANT)
        self.assertIn('"assertionAttributesExact"', GRANT)

    def test_probe_controls_are_removed_and_banner_shows_grant_state(self):
        self.assertNotIn('sbl-cpu-grant-control', SETTINGS)
        self.assertNotIn('sbl-cpu-grant-armed', SETTINGS)
        self.assertNotIn('CNDPhysicalCPUAssertionProbe', SETTINGS)
        self.assertFalse((ROOT / 'Cyanide/probes/CNDPhysicalCPUAssertionProbe.m').exists())
        self.assertIn('settings_background_cpu_grant_is_active()', TABS)
        self.assertNotIn('ds_keepalive_is_running()', TABS)

    def test_grant_preserves_an_existing_springboard_remote_call(self):
        opener = GRANT.split("static BOOL CNDCPUOpenSpringBoard(", 1)[1].split(
            "NSDictionary<NSString *, id> *CNDBackgroundCPUGrantAcquire", 1
        )[0]
        self.assertIn("BOOL borrowed = remote_call_has_local_state();", opener)
        self.assertIn("borrowed ? 0 : init_remote_call", opener)
        self.assertIn("snapshot.procAddr != expectedProc", opener)
        self.assertEqual(GRANT.count("!borrowed && remote_call_has_local_state()"), 2)

        owner = SETTINGS.split(
            "static void settings_reconcile_shared_cpu_grant_attempt(", 1
        )[1].split("static void settings_reconcile_shared_cpu_grant(void)", 1)[0]
        self.assertEqual(owner.count("@synchronized (settings_rc_lock())"), 3)

    def test_update_handoff_lock_release_does_not_start_grant_work(self):
        release = SETTINGS.split(
            "static void settings_release_actions_lock(void)", 1
        )[1].split("\n}", 1)[0]
        self.assertNotIn("settings_reconcile_shared_cpu_grant", release)


if __name__ == '__main__':
    unittest.main()
