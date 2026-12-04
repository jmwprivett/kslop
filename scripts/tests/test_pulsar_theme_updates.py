"""Static contracts for repo-backed Pulsar SnowBoard theme updates."""

from __future__ import annotations

import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
UPDATER = ROOT / "Cyanide/SBLThemeUpdater.m"
SNOWBOARD = ROOT / "Cyanide/tweaks/snowboardlite.m"
REMIX = ROOT / "Cyanide/installer/CNDSnowBoardRemix.m"
SETTINGS = ROOT / "Cyanide/SettingsViewController.m"


class PulsarThemeUpdateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.updater = UPDATER.read_text(encoding="utf-8")
        cls.snowboard = SNOWBOARD.read_text(encoding="utf-8")
        cls.remix = REMIX.read_text(encoding="utf-8")
        cls.settings = SETTINGS.read_text(encoding="utf-8")

    def test_repo_contract_is_pinned_and_download_is_verified(self) -> None:
        self.assertIn(
            "repos/jmwprivett/kslop/contents/pulsar.theme.zip?ref=main",
            self.updater,
        )
        self.assertIn("raw.githubusercontent.com", self.updater)
        self.assertIn("SBLPulsarMaximumArchiveBytes", self.updater)
        self.assertIn("SBLGitBlobSHA1(data)", self.updater)
        self.assertIn("[actualRevision isEqualToString:revision]", self.updater)
        self.assertIn("SBLExtractArchiveToDirectory(", self.updater)

    def test_download_stages_a_revision_without_applying_icons(self) -> None:
        download_start = self.updater.index("void SBLDownloadPulsarThemeUpdate(")
        download = self.updater[download_start:]
        self.assertIn("settings_sbl_import_remote_theme_named(", download)
        self.assertIn("SBLPulsarPendingRevisionKey", download)
        self.assertNotIn("settings_apply_snowboard_theme_update", download)
        self.assertNotIn("settings_ensure_kexploit", download)

    def test_remote_import_replaces_only_the_same_source(self) -> None:
        start = self.snowboard.index(
            "static BOOL settings_sbl_import_folder_theme_with_metadata("
        )
        end = self.snowboard.index(
            "BOOL settings_sbl_import_folder_theme_named(", start
        )
        importer = self.snowboard[start:end]
        self.assertIn("settings_sbl_stable_remote_theme_identifier", importer)
        self.assertIn(".staging-%@", importer)
        self.assertIn(".backup-%@", importer)
        self.assertIn('existing[@"sourceIdentifier"]', importer)
        self.assertIn("legacyPulsarImport", importer)
        self.assertIn('rangeOfString:@"pulsar"', importer)
        self.assertIn("[manifest addObject:existing]", importer)
        self.assertIn("[manifest insertObject:record atIndex:0]", importer)
        self.assertLess(
            importer.index("settings_sbl_save_manifest(manifest)"),
            importer.index("removeItemAtPath:standardOldPath"),
        )

    def test_theme_update_rebases_changed_adds_new_and_restores_removed(self) -> None:
        selector = "applySelectedThemeUpdateWithProgress:"
        start = self.remix.index(f"+ (NSDictionary<NSString *, id> *){selector}")
        end = self.remix.index(
            "+ (NSDictionary<NSString *, id> *)repairInstalledApplicationUpdatesWithProgress:",
            start,
        )
        update = self.remix[start:end]
        self.assertIn("CNDRemixIconServicesJournals()", update)
        self.assertIn("CNDRemixRestoreIconServicesJournals(", update)
        self.assertIn(
            "nil, YES, NO, NO, YES, NO, progress, cancellation", update
        )
        self.assertIn('@"operationMode"] = @"theme-update"', update)
        self.assertIn('@"respringRecommended"]', update)
        self.assertIn('@"automaticRespringAllowed"] = @NO', update)

        apply_start = self.remix.index(
            "static NSDictionary<NSString *, id> *CNDRemixApplyIconServicesTheme("
        )
        apply_end = self.remix.index(
            "static NSDictionary<NSString *, id> *CNDRemixRestoreIconServicesJournals(",
            apply_start,
        )
        apply = self.remix[apply_start:apply_end]
        self.assertIn("allowThemeSourceRebase", apply)
        self.assertIn("hasCompleteSavedThemeMatrix", apply)
        self.assertIn('@"theme-source-changed"', apply)
        self.assertIn("CNDRemixRebaseActiveJournalToCurrentStock(", apply)

        scheduler_start = self.settings.index(
            "static void settings_schedule_substantial_update_repair_respring("
        )
        scheduler_end = self.settings.index(
            "void settings_present_system_edit_respring_prompt", scheduler_start
        )
        scheduler = self.settings[scheduler_start:scheduler_end]
        self.assertIn('result[@"automaticRespringAllowed"]', scheduler)

    def test_ui_keeps_theme_updates_separate_from_update_repair(self) -> None:
        rows_start = self.settings.index(
            "- (NSArray<NSDictionary *> *)snowboardLiteRows"
        )
        rows_end = self.settings.index("\n- (NSArray<NSDictionary *> *)", rows_start + 1)
        rows = self.settings[rows_start:rows_end]
        self.assertIn('@"title": @"Check for Pulsar Update"', rows)
        self.assertIn('@"title": @"Apply Pulsar Update"', rows)
        self.assertIn('@"action": @"sbl-pulsar-check"', rows)
        self.assertIn('@"action": @"sbl-pulsar-apply"', rows)
        self.assertIn('@"action": @"sbl-update-repair"', rows)

        apply_start = self.settings.index("- (void)applyPendingPulsarThemeUpdate")
        apply_end = self.settings.index(
            "- (void)downloadPulsarThemeUpdateFromCheckResult:", apply_start
        )
        ui_apply = self.settings[apply_start:apply_end]
        self.assertIn("settings_apply_snowboard_theme_update()", ui_apply)
        self.assertIn("SBLMarkPulsarThemeUpdateApplied()", ui_apply)


if __name__ == "__main__":
    unittest.main()
