"""Structural coverage for Cyanide's app-wide Keep Alive status strip."""

from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[2]
TAB = ROOT / "Cyanide/installer/MainTabBarController.m"


class KeepAliveStatusBannerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.source = TAB.read_text(encoding="utf-8")

    def test_banner_uses_actual_audio_state_not_preferences(self) -> None:
        self.assertIn('#import "DSKeepAlive.h"', self.source)
        self.assertIn("ds_keepalive_is_running()", self.source)
        self.assertIn("ds_keepalive_is_recovering()", self.source)
        self.assertIn("ds_keepalive_is_enabled()", self.source)
        self.assertNotIn("kSettingsKeepAlive", self.source)
        self.assertNotIn("kSettingsFixerUpper", self.source)

    def test_banner_distinguishes_running_and_recovering(self) -> None:
        for text in (
            "KEEP ALIVE RUNNING",
            "KEEP ALIVE RECOVERING",
        ):
            self.assertIn(text, self.source)
        self.assertIn("systemGreenColor", self.source)
        self.assertIn("systemOrangeColor", self.source)

    def test_banner_and_reserved_inset_are_hidden_when_disabled(self) -> None:
        self.assertIn("self.hidden = !enabled", self.source)
        self.assertIn("self.accessibilityElementsHidden = !enabled", self.source)
        self.assertIn("if (!enabled) return", self.source)
        self.assertIn("if (!self.keepAliveStatusBanner.hidden)", self.source)
        self.assertNotIn("KEEP ALIVE OFF", self.source)

    def test_banner_is_thin_app_wide_and_event_driven(self) -> None:
        self.assertIn("kKeepAliveBannerHeight = 22.0", self.source)
        self.assertIn("self.view.safeAreaLayoutGuide.topAnchor", self.source)
        self.assertIn("insets.top = kKeepAliveBannerHeight", self.source)
        self.assertIn("DSKeepAliveStateDidChangeNotification", self.source)
        self.assertIn("UIApplicationDidBecomeActiveNotification", self.source)
        self.assertIn("bringSubviewToFront:self.keepAliveStatusBanner", self.source)


if __name__ == "__main__":
    unittest.main()
