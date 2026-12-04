import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
THEMER = ROOT / "Cyanide" / "tweaks" / "themer.m"
THEMER_HEADER = ROOT / "Cyanide" / "tweaks" / "themer.h"
CONSUMER = ROOT / "Cyanide" / "installer" / "CNDIconServicesConsumerHook.m"
CONSUMER_HEADER = ROOT / "Cyanide" / "installer" / "CNDIconServicesConsumerHook.h"
SETTINGS = ROOT / "Cyanide" / "SettingsViewController.m"
REMIX = ROOT / "Cyanide" / "installer" / "CNDSnowBoardRemix.m"


def function_slice(source: str, start: str, end: str) -> str:
    start_index = source.index(start)
    end_index = source.index(end, start_index + len(start))
    return source[start_index:end_index]


class AppLibraryFlatPolicySyncTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.themer = THEMER.read_text()
        cls.themer_header = THEMER_HEADER.read_text()
        cls.consumer = CONSUMER.read_text()
        cls.consumer_header = CONSUMER_HEADER.read_text()
        cls.settings = SETTINGS.read_text()
        cls.remix = REMIX.read_text()
        cls.sync = function_slice(
            cls.themer,
            "themer_sync_springboard_app_library_flat_policy_in_session(void)",
            "themer_refresh_springboard_app_library_miniatures_in_session(void)",
        )
        cls.wrapper = function_slice(
            cls.consumer,
            "CNDIconServicesConsumerHookSyncAppLibraryFlatPolicyForPID(pid_t pid)",
            "CNDIconServicesConsumerHookRefreshAppLibraryMiniaturesForPID(pid_t pid)",
        )
        cls.action = function_slice(
            cls.settings,
            "settings_run_special_icon_presentation_action_with_hook(",
            "static void settings_run_special_icon_presentation_action(",
        )

    def test_focused_policy_api_is_exported(self):
        self.assertIn(
            "themer_sync_springboard_app_library_flat_policy_in_session",
            self.themer_header,
        )
        self.assertIn(
            "CNDIconServicesConsumerHookSyncAppLibraryFlatPolicyForPID",
            self.consumer_header,
        )

    def test_exact_stock_policy_path_is_preflighted_and_verified(self):
        required = (
            '"SBHIconManager"',
            '"prefersFlatImageLayers", "B16@0:8"',
            '"configureLibraryViewController:"',
            '"v24@0:8@16"',
            '"trailingLibraryViewController"',
            '"overlayLibraryViewController"',
            '"SBLibraryViewController"',
            '"setPrefersFlatImageLayers:"',
            '"v20@0:8B16"',
        )
        for token in required:
            self.assertIn(token, self.sync)
        self.assertIn(
            "controllerAfter[index] == desiredFlatPolicy", self.sync
        )
        self.assertIn("iconManagerCount != 1", self.sync)
        verify = self.sync.index(
            "controllerBefore[index] == desiredFlatPolicy"
        )
        configure = self.sync.index('"configureLibraryViewController:"', verify)
        self.assertLess(verify, configure)
        self.assertIn("alreadyMatchingControllerCount++", self.sync)

    def test_policy_sync_does_not_repeat_failed_cache_refresh(self):
        forbidden = (
            '"purgeAllCachedImages"',
            '"reloadIconImage"',
            '"rebuildAllCachedFolderImages"',
            '"_reloadAppIcons"',
            '"_enqueueAppLibraryUpdate"',
            '"relayout"',
            '"method_setImplementation"',
            "SIGKILL",
            "kwrite",
        )
        for token in forbidden:
            self.assertNotIn(token, self.sync)
        self.assertIn('@"viewTreeWalkIssued": @NO', self.sync)
        self.assertIn('@"cachePurgeIssued": @NO', self.sync)
        self.assertIn('@"processLifecycleMutationCount": @0', self.sync)
        self.assertIn('@"sharedCacheWriteCount": @0', self.sync)

    def test_wrapper_binds_and_rechecks_exact_springboard_identity(self):
        self.assertIn("session.pid == pid", self.wrapper)
        self.assertIn("session.taskAddr == expectedTask", self.wrapper)
        self.assertIn("finalIdentityStable", self.wrapper)
        self.assertIn(
            "themer_sync_springboard_app_library_flat_policy_in_session()",
            self.wrapper,
        )
        self.assertNotIn("method_setImplementation", self.wrapper)
        self.assertNotIn("SIGKILL", self.wrapper)

    def test_manual_apply_and_restore_sync_only_after_dispatch_proof(self):
        self.assertIn("dispatchConfirmed", self.action)
        self.assertIn("shouldSyncLiveLibraryPolicy", self.action)
        self.assertIn(
            "CNDIconServicesConsumerHookSyncAppLibraryFlatPolicyForPID",
            self.action,
        )
        self.assertIn("desiredStateVerified", self.action)
        self.assertIn(
            'completedReport[@"consumerRestartRequired"] = @(!syncOK)',
            self.action,
        )
        self.assertIn(
            'completedReport[@"appearanceEvidenceClass"] =', self.action
        )

    def test_manual_icon_fix_and_fixer_upper_share_the_live_verifier(self):
        helper = function_slice(
            self.remix,
            "CNDRemixRunAppLibraryLivePolicySync(BOOL expectedFlatPolicy,",
            "typedef NSDictionary<NSString *, id> * _Nonnull",
        )
        repair = function_slice(
            self.remix,
            "CNDRemixRepairIconFixComponents(NSArray<NSString *> *requestedComponents)",
            "CNDRemixRunManualIconFixesIndependently(void)",
        )
        audit = function_slice(
            self.remix,
            "CNDRemixAuditIconFixGuards(void)",
            "CNDRemixRunIconFixesRestore(void)",
        )
        self.assertIn(
            "CNDIconServicesConsumerHookSyncAppLibraryFlatPolicyForPID",
            helper,
        )
        self.assertIn('source.UTF8String ?: "unknown"', helper)
        self.assertIn(
            'CNDRemixRunAppLibraryLivePolicySync(\n            YES, @"icon-fix-repair")',
            repair,
        )
        self.assertIn(
            'YES, @"fixer-upper-audit"', audit
        )
        self.assertIn('audit[@"repairComponents"]', audit)
        self.assertIn(
            'audit[@"appLibraryConsumerRestartRequired"]', audit
        )
        self.assertIn('audit[@"repairComponents"]', self.settings)


if __name__ == "__main__":
    unittest.main()
