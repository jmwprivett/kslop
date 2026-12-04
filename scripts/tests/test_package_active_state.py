"""Structural contract checks for modular package active-state verification."""

from pathlib import Path
import re
import unittest


ROOT = Path(__file__).resolve().parents[2]


class PackageActiveStateContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.header = (ROOT / "Cyanide/installer/Package.h").read_text()
        cls.model = (ROOT / "Cyanide/installer/Package.m").read_text()
        cls.catalog = (ROOT / "Cyanide/installer/PackageCatalog.m").read_text()
        cls.settings = (ROOT / "Cyanide/SettingsViewController.m").read_text()
        cls.list_ui = (ROOT / "Cyanide/installer/PackagesViewController.m").read_text()
        cls.detail_ui = (ROOT / "Cyanide/installer/PackageDetailViewController.m").read_text()
        cls.review_ui = (ROOT / "Cyanide/installer/QueueReviewViewController.m").read_text()

    @staticmethod
    def method(source: str, start: str, end: str) -> str:
        begin = source.index(start)
        return source[begin:source.index(end, begin)]

    @staticmethod
    def enum_members(source: str, enum_name: str) -> list[str]:
        match = re.search(
            rf"typedef NS_ENUM\(NSInteger, {enum_name}\) \{{(.*?)\n\}};",
            source,
            re.S,
        )
        if not match:
            raise AssertionError(f"missing enum {enum_name}")
        return re.findall(rf"\b({enum_name}\w+)\b", match.group(1))

    def test_every_install_kind_declares_an_active_state_strategy(self) -> None:
        body = self.method(
            self.model,
            "- (PackageActiveStateStrategy)activeStateStrategy",
            "- (PackageActiveState)activeState",
        )
        self.assertNotIn("default:", body)
        for kind in self.enum_members(self.header, "PackageInstallKind"):
            with self.subTest(kind=kind):
                self.assertIn(f"case {kind}:", body)

    def test_every_strategy_has_a_result_path(self) -> None:
        body = self.method(
            self.model,
            "- (PackageActiveState)activeState",
            "- (BOOL)isAppliedForCurrentSystemEpoch",
        )
        self.assertNotIn("default:", body)
        for strategy in self.enum_members(
            self.header, "PackageActiveStateStrategy"
        ):
            with self.subTest(strategy=strategy):
                self.assertIn(f"case {strategy}:", body)

    def test_every_toggle_catalog_entry_supplies_its_verification_key(self) -> None:
        packages = re.findall(
            r"initWithIdentifier:.*?isNew:(?:YES|NO)\];",
            self.catalog,
            re.S,
        )
        toggles = [
            package for package in packages
            if "kind:PackageInstallKindToggle" in package
        ]
        self.assertGreater(len(toggles), 0)
        for package in toggles:
            identifier = re.search(r'initWithIdentifier:@"([^"]+)"', package)
            enabled_key = re.search(r"enabledKey:(kSettings\w+)", package)
            with self.subTest(identifier=identifier.group(1) if identifier else "?"):
                self.assertRegex(package, r"enabledKey:kSettings\w+")
                self.assertNotIn("enabledKey:nil", package)
                self.assertIsNotNone(enabled_key)
                self.assertIn(
                    f"settings_mark_tweak_applied({enabled_key.group(1)}",
                    self.settings,
                )
        self.assertIn("Toggle packages must declare an enabledKey", self.model)

    def test_strategy_sources_are_centralized_in_the_model(self) -> None:
        self.assertIn("settings_tweak_is_applied(self.enabledKey)", self.model)
        self.assertIn("CNDTransientAppliedStateFontChanger", self.model)
        self.assertIn("CNDTransientAppliedStateSnowBoardRemix", self.model)
        self.assertIn("CNDTransientAppliedStateSBCustomizer", self.model)
        self.assertIn("CNDCCThemingFileBackingLiveStateNow", self.model)
        self.assertIn("PackageActiveStatePartial", self.model)

    def test_sbc_missing_epoch_marker_is_known_disabled(self) -> None:
        strategy = self.method(
            self.model,
            "- (PackageActiveStateStrategy)activeStateStrategy",
            "- (PackageActiveState)activeState",
        )
        self.assertIn('com.darksword.sbcustomizer', strategy)
        self.assertIn("PackageActiveStateStrategyTransientEpochMarker", strategy)
        self.assertIn('@"DISABLED"', self.list_ui)
        self.assertIn('return @"Disabled"', self.detail_ui)

    def test_saved_intent_is_never_presented_as_verified_active(self) -> None:
        self.assertIn("PackageActiveState activeState = pkg.activeState", self.list_ui)
        self.assertIn('@"UNVERIFIED"', self.list_ui)
        self.assertIn('@"Enabled — not verified"', self.detail_ui)
        self.assertNotIn("reApplyPackages", self.review_ui)
        self.assertNotIn("QueueReviewSectionReApply", self.review_ui)
        self.assertNotIn("Already Active", self.review_ui)

    def test_installer_has_no_per_tweak_sbc_status_exception(self) -> None:
        status = self.method(
            self.list_ui,
            "- (UIView *)accessoryViewForPackage:",
            "- (UIView *)pillWithText:",
        )
        self.assertNotIn('com.darksword.sbcustomizer', status)


if __name__ == "__main__":
    unittest.main()
