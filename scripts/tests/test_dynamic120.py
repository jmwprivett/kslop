import pathlib
import unittest


ROOT = pathlib.Path(__file__).resolve().parents[2]


class Dynamic120SourceTests(unittest.TestCase):
    def read(self, relative):
        return (ROOT / relative).read_text()

    def test_target_route_is_assertion_only_and_exact_abi_guarded(self):
        source = self.read("Cyanide/tweaks/dynamic120.m")
        self.assertIn('r_class("SBFFrameRateAssertion")', source)
        self.assertIn(
            '"@32@0:8{CAFrameRateRange=fff}16I28"', source
        )
        self.assertIn(
            'r_class("BLSRequestGlobalUnrestrictedFramerateAttribute")',
            source,
        )
        self.assertIn('"@40@0:8@16@24@32"', source)
        self.assertIn('r_class("BLSPauseOnSystemSleepAttribute")', source)
        self.assertIn('"pauseOnSystemSleep"', source)
        self.assertIn('"ignoreWhenBacklightInactivates"', source)
        self.assertNotIn("method_setImplementation", source)
        self.assertNotIn("mmap", source)
        self.assertNotIn("vm_protect", source)

    def test_success_requires_local_update_request_readback(self):
        source = self.read("Cyanide/tweaks/dynamic120.m")
        self.assertIn("dynamic120_read_update_request", source)
        self.assertIn("updateRequest.minimum == 80", source)
        self.assertIn("updateRequest.preferred == 120", source)
        self.assertIn("updateRequest.maximum == 120", source)
        self.assertIn('r_ivar_value(assertion, "_assertion")', source)

    def test_global_scope_requires_service_confirmation(self):
        source = self.read("Cyanide/tweaks/dynamic120.m")
        self.assertIn('r_msg2(assertion, "isAcquired"', source)
        self.assertIn('r_msg2(assertion, "isActive"', source)
        self.assertIn("gDynamic120GlobalConfirmed = globalConfirmed", source)
        self.assertIn("Dynamic120ScopeGlobal", source)

    def test_restore_and_dead_host_paths_are_wired(self):
        source = self.read("Cyanide/tweaks/dynamic120.m")
        settings = self.read("Cyanide/SettingsViewController.m")
        self.assertIn('r_responds(assertion, "invalidate")', source)
        self.assertIn('r_msg2(assertion, "release"', source)
        self.assertIn("settings_stop_dynamic120_registered", settings)
        self.assertIn("dynamic120_forget_remote_state", settings)
        self.assertIn('"dynamic120-restore"', settings)

    def test_package_catalog_exposes_new_ungated_toggle(self):
        header = self.read("Cyanide/SettingsViewController.h")
        catalog = self.read("Cyanide/installer/PackageCatalog.m")
        package = self.read("Cyanide/installer/Package.m")
        packages = self.read("Cyanide/installer/PackagesViewController.m")
        self.assertIn("kSettingsDynamic120Enabled", header)
        self.assertIn('name:@"Dynamic 120 Hz"', catalog)
        self.assertIn("enabledKey:kSettingsDynamic120Enabled", catalog)
        self.assertIn("dynamic120.experimental = NO", catalog)
        self.assertIn(
            'kNewDynamic120Identifier = @"com.darksword.dynamic120"', packages
        )
        self.assertIn("kNewDynamic120Identifier, nil", packages)
        self.assertIn("PackageActiveStateStrategyRuntimeAppliedMarker", package)
        self.assertIn("settings_tweak_is_applied(self.enabledKey)", package)
        self.assertIn("PackageActiveState activeState = pkg.activeState", packages)

    def test_respring_never_synthesizes_a_dynamic120_queue_action(self):
        package = self.read("Cyanide/installer/Package.m")
        settings = self.read("Cyanide/SettingsViewController.m")
        app_delegate = self.read("Cyanide/AppDelegate.m")

        queued = package[
            package.index("- (BOOL)isQueuedForApply"):
            package.index("- (BOOL)isInstallDisabled")
        ]
        self.assertIn('com.darksword.dynamic120', queued)
        self.assertIn("return NO;", queued[queued.index('com.darksword.dynamic120'):])

        restart = settings[
            settings.index("static void settings_handle_springboard_restart"):
            settings.index("static void settings_install_screen_awake_observers")
        ]
        self.assertIn(
            "settings_disable_dynamic120_for_springboard_boundary", restart
        )
        prepare = settings[
            settings.index("static BOOL settings_prepare_for_respring_sync"):
            settings.index("static CNDKRWTerminationDisposition")
        ]
        self.assertIn(
            "settings_disable_dynamic120_for_springboard_boundary", prepare
        )
        self.assertIn(
            "settings_reconcile_dynamic120_one_shot_state_on_launch();",
            app_delegate,
        )


if __name__ == "__main__":
    unittest.main()
