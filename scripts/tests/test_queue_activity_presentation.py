"""Structural contracts for the user-facing queued-action activity screen."""

from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[2]


class QueueActivityPresentationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.snapshot_h = (
            ROOT / "Cyanide/installer/CNDQueueActivitySnapshot.h"
        ).read_text()
        cls.snapshot_m = (
            ROOT / "Cyanide/installer/CNDQueueActivitySnapshot.m"
        ).read_text()
        cls.activity = (
            ROOT / "Cyanide/installer/CNDQueueActivityView.m"
        ).read_text()
        cls.progress = (
            ROOT / "Cyanide/installer/InstallProgressViewController.m"
        ).read_text()
        cls.review = (
            ROOT / "Cyanide/installer/QueueReviewViewController.m"
        ).read_text()
        cls.queue = (
            ROOT / "Cyanide/installer/PackageQueue.m"
        ).read_text()
        cls.snowboard = (
            ROOT / "Cyanide/tweaks/snowboardlite.m"
        ).read_text()
        cls.main_tabs = (
            ROOT / "Cyanide/installer/MainTabBarController.m"
        ).read_text()
        cls.popup = (
            ROOT / "Cyanide/installer/QueuePopupBar.m"
        ).read_text()

    @staticmethod
    def body(source: str, start: str, end: str) -> str:
        start_index = source.index(start)
        return source[start_index:source.index(end, start_index)]

    def test_activity_snapshot_is_typed_immutable_and_process_local(self) -> None:
        self.assertIn("@interface CNDQueueActivitySnapshot", self.snapshot_h)
        self.assertIn("readonly", self.snapshot_h)
        self.assertIn("CNDQueueActivityStateReadyForRespring", self.snapshot_h)
        self.assertIn("process-local progress", self.snapshot_h)
        self.assertIn("return self;", self.snapshot_m)

    def test_queue_posts_typed_progress_on_the_main_thread(self) -> None:
        publisher = self.body(
            self.queue,
            "- (void)publishActivityState:",
            "- (BOOL)transactionExecutionHasStarted",
        )
        self.assertIn("PackageQueueActivityDidChangeNotification", publisher)
        self.assertIn("PackageQueueActivitySnapshotUserInfoKey", publisher)
        self.assertIn("NSThread.isMainThread", publisher)
        self.assertIn("dispatch_get_main_queue()", publisher)

    def test_confirm_pushes_activity_and_keeps_the_tab_bar_available(self) -> None:
        confirm = self.body(
            self.review,
            "- (void)didTapConfirm",
            "- (void)didTapClear",
        )
        self.assertIn("pushViewController:vc", confirm)
        self.assertIn("vc.hidesBottomBarWhenPushed = NO", confirm)
        self.assertNotIn("presentViewController", confirm)
        self.assertNotIn("sharedQueue] commit", confirm)

        self.assertIn("complete technical output", self.activity)

    def test_activity_omits_the_redundant_run_summary_bar(self) -> None:
        self.assertNotIn("changes in this run", self.activity)
        self.assertNotIn("change%@ in this run", self.activity)
        self.assertNotIn("summaryTitleLabel", self.activity)
        self.assertNotIn("summaryDetailLabel", self.activity)

    def test_activity_controller_owns_commit_after_it_is_visible(self) -> None:
        appeared = self.body(
            self.progress,
            "- (void)viewDidAppear:",
            "- (void)viewWillDisappear:",
        )
        self.assertIn("snapshot.canCommit", appeared)
        self.assertIn("[[PackageQueue sharedQueue] commit]", appeared)
        self.assertIn("queueExecutionStarted", appeared)

    def test_snowboard_progress_preserves_logs_and_forwards_bundle_ids(self) -> None:
        apply = self.body(
            self.snowboard,
            "settings_apply_snowboard_remix_with_progress(",
            "settings_update_repair_snowboard_remix",
        )
        log_index = apply.index("settings_sbl_log_remix_progress")
        observer_index = apply.index("observer(phase", log_index)
        self.assertLess(log_index, observer_index)

        executor = self.body(
            self.queue,
            "- (BOOL)executeSnowBoardAction:",
            "- (BOOL)executeTransparencyFixAction:",
        )
        self.assertIn("settings_apply_snowboard_remix_with_progress", executor)
        self.assertIn("settings_restore_all_snowboard_remix_with_progress", executor)
        self.assertIn("bundleIdentifier:bundleIdentifier", executor)

    def test_snowboard_uses_themed_app_icons_and_friendly_names(self) -> None:
        self.assertIn("settings_sbl_selected_theme_data", self.activity)
        self.assertIn("CNDDockAppCatalog installedApplications", self.activity)
        self.assertIn("snapshot.bundleIdentifier", self.activity)
        self.assertIn("CGImageSourceCreateThumbnailAtIndex", self.activity)
        self.assertIn("CNDQueuedActionKindSnowBoardRemix", self.activity)

    def test_other_supported_packages_use_their_relevant_catalog_symbols(self) -> None:
        presentation = self.body(
            self.activity,
            "static NSDictionary<NSString *, id> *CNDActivityPresentationForAction",
            "static NSString *CNDActivityPhaseDescription",
        )
        self.assertIn("package.symbolName", presentation)
        for kind in (
            "PackageInstallKindControlCenterTheming",
            "PackageInstallKindFontChanger",
            "PackageInstallKindHideHomeBar",
            "PackageInstallKindNanoRegistry",
            "PackageInstallKindCallRecordingSound",
            "PackageInstallKindOTA",
            "PackageInstallKindToggle",
        ):
            self.assertIn(kind, presentation)

    def test_abandoned_standalone_actions_have_no_custom_presentation(self) -> None:
        presentation = self.body(
            self.activity,
            "static NSDictionary<NSString *, id> *CNDActivityPresentationForAction",
            "static NSString *CNDActivityPhaseDescription",
        )
        self.assertNotIn("CNDQueuedActionKindTransparencyFix", presentation)
        self.assertNotIn("CNDQueuedActionKindSpringBoardFixes", presentation)
        self.assertNotIn("CNDQueuedActionKindSpotlightFixes", presentation)
        self.assertIn("Legacy/abandoned standalone actions", presentation)

    def test_popup_stays_suppressed_while_activity_is_open(self) -> None:
        setter = self.body(
            self.main_tabs,
            "- (void)setQueueActivityPresentationVisible:",
            "- (void)showQueueReview",
        )
        self.assertIn("self.popupBar.presentationSuppressed = visible", setter)
        self.assertIn("self.isPresentationSuppressed", self.popup)
        self.assertIn("viewWillAppear", self.progress)


if __name__ == "__main__":
    unittest.main()
