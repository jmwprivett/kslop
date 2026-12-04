"""Structural checks for base SnowBoard Icon Fixes integration."""

from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[2]


class SnowBoardIconFixesTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.header = (
            ROOT / "Cyanide/installer/CNDSnowBoardRemix.h"
        ).read_text()
        cls.source = (
            ROOT / "Cyanide/installer/CNDSnowBoardRemix.m"
        ).read_text()
        cls.queue = (
            ROOT / "Cyanide/installer/PackageQueue.m"
        ).read_text()
        cls.settings = (
            ROOT / "Cyanide/SettingsViewController.m"
        ).read_text()
        cls.hail_probe_header = (
            ROOT / "Cyanide/probes/CNDHailMaryProbe.h"
        ).read_text()
        cls.hail_probe = (
            ROOT / "Cyanide/probes/CNDHailMaryProbe.m"
        ).read_text()
        cls.imp_header = (
            ROOT / "Cyanide/probes/CNDHailMaryImpRedirect.h"
        ).read_text()
        cls.imp = (
            ROOT / "Cyanide/probes/CNDHailMaryImpRedirect.m"
        ).read_text()
        cls.special_header = (
            ROOT / "Cyanide/probes/CNDSpecialIconPresentationDispatchProbe.h"
        ).read_text()
        cls.special = (
            ROOT / "Cyanide/probes/CNDSpecialIconPresentationDispatchProbe.m"
        ).read_text()

    @staticmethod
    def body(source: str, start_marker: str, end_marker: str) -> str:
        start = source.index(start_marker)
        end = source.index(end_marker, start)
        return source[start:end]

    def test_public_coordinator_runs_all_five_static_fixes(self) -> None:
        self.assertIn("+ (NSDictionary<NSString *, id> *)applyIconFixes;",
                      self.header)
        self.assertIn("+ (NSDictionary<NSString *, id> *)restoreIconFixes;",
                      self.header)
        body = self.body(
            self.source,
            "static NSDictionary<NSString *, id> *CNDRemixRunIconFixesApply",
            "static NSDictionary<NSString *, id> *CNDRemixRunIconFixesRestore",
        )
        transparency = body.index("CNDHailMaryImpRedirectOperationApply")
        permission = body.index(
            "CNDRemixRunSpecialIconPresentationPermission", transparency
        )
        clock_apply = body.index(
            "CNDSpecialIconPresentationRouteClock", permission
        )
        calendar_apply = body.index(
            "CNDSpecialIconPresentationRouteCalendar", clock_apply
        )
        switcher_permission = body.index(
            "CNDRemixRunSwitcherPresentationPermission", calendar_apply
        )
        switcher_apply = body.index(
            "CNDSpecialIconPresentationRouteSwitcher", switcher_permission
        )
        app_library_permission = body.index(
            "CNDRemixRunAppLibraryMiniaturePresentationPermission",
            switcher_apply,
        )
        app_library_apply = body.index(
            "CNDSpecialIconPresentationRouteAppLibraryMiniatures",
            app_library_permission,
        )
        self.assertLess(transparency, permission)
        self.assertLess(permission, clock_apply)
        self.assertLess(clock_apply, calendar_apply)
        self.assertLess(calendar_apply, switcher_permission)
        self.assertLess(switcher_permission, switcher_apply)
        self.assertLess(switcher_apply, app_library_permission)
        self.assertLess(app_library_permission, app_library_apply)
        self.assertIn(
            '@"switcher", @"app-library-miniatures"',
            body,
        )
        self.assertIn('components[@"switcherPermission"]', body)
        self.assertIn('components[@"switcher"]', body)
        self.assertIn(
            'components[@"appLibraryMiniaturesPermission"]', body
        )
        self.assertIn('components[@"appLibraryMiniatures"]', body)
        permission_helper = self.body(
            self.source,
            "CNDRemixRunSwitcherPresentationPermission(void)",
            "static NSDictionary<NSString *, id> *CNDRemixIconFixesFailure",
        )
        self.assertIn(
            "CNDSwitcherPresentationDispatchPermissionRun(",
            permission_helper,
        )
        self.assertIn(
            "CNDAppLibraryMiniaturePresentationDispatchPermissionRun(",
            permission_helper,
        )

    def test_coordinator_reuses_shared_lifecycle_and_has_no_consumer_contact(self) -> None:
        body = self.body(
            self.source,
            "static NSDictionary<NSString *, id> *CNDRemixRunIconFixesApply",
            "@implementation CNDSnowBoardRemix",
        )
        self.assertIn("kexploit_krw_ready()", body)
        self.assertIn('@"shared-tweak-lifecycle"', body)
        self.assertNotIn("settings_ensure_", body)
        self.assertNotIn("kexploit_opa334", body)
        self.assertIn('@"consumerInjectionCount": @0', body)
        self.assertIn('@"consumerRemoteCallCount": @0', body)
        self.assertIn('@"iconObjectMutationCount": @0', body)
        self.assertIn('@"homeVisibilityPrecondition": @NO', body)

    def test_partial_success_is_preserved_for_explicit_restore(self) -> None:
        helper = self.body(
            self.source,
            "static NSDictionary<NSString *, id> *CNDRemixIconFixesFailure",
            "static NSDictionary<NSString *, id> *CNDRemixRunIconFixesApply",
        )
        body = self.body(
            self.source,
            "static NSDictionary<NSString *, id> *CNDRemixRunIconFixesApply",
            "static NSDictionary<NSString *, id> *CNDRemixRunIconFixesRestore",
        )
        self.assertIn('@"coordinatorRollbackAttempted": @NO', helper)
        self.assertIn(
            '@"successfulComponentsRemainAsCompleted": @YES', helper
        )
        self.assertIn(
            '@"restorePolicy": @"blanket-or-traditional-restore-only"',
            helper + body,
        )
        self.assertIn("BOOL restoring", helper)
        self.assertEqual(body.count("components, NO);"), 8)
        self.assertNotIn("components, YES);", body)
        self.assertNotIn("CNDHailMaryImpRedirectOperationRestore", body)
        self.assertNotIn("CNDSpecialIconPresentationOperationRestore", body)

    def test_blanket_restore_runs_reverse_static_fix_order(self) -> None:
        body = self.body(
            self.source,
            "static NSDictionary<NSString *, id> *CNDRemixRunIconFixesRestore",
            "@implementation CNDSnowBoardRemix",
        )
        app_library_permission = body.index(
            "CNDRemixRunAppLibraryMiniaturePresentationPermission"
        )
        app_library = body.index(
            "CNDSpecialIconPresentationRouteAppLibraryMiniatures",
            app_library_permission,
        )
        switcher_permission = body.index(
            "CNDRemixRunSwitcherPresentationPermission", app_library
        )
        switcher = body.index(
            "CNDSpecialIconPresentationRouteSwitcher", switcher_permission
        )
        calendar_block = body.index("if (!calendarReady) {", switcher)
        calendar = body.index(
            "CNDSpecialIconPresentationRouteCalendar", calendar_block
        )
        clock = body.index(
            "CNDSpecialIconPresentationRouteClock", calendar
        )
        transparency = body.index(
            "CNDHailMaryImpRedirectOperationRestore", clock
        )
        self.assertLess(app_library_permission, app_library)
        self.assertLess(app_library, switcher_permission)
        self.assertLess(switcher_permission, switcher)
        self.assertLess(switcher, calendar)
        self.assertLess(calendar, clock)
        self.assertLess(clock, transparency)
        self.assertIn('components[@"switcherPermission"]', body)
        self.assertIn('components[@"switcher"]', body)
        self.assertIn(
            'components[@"appLibraryMiniaturesPermission"]', body
        )
        self.assertIn('components[@"appLibraryMiniatures"]', body)
        self.assertIn(
            '@"app-library-miniatures", @"switcher", @"calendar"',
            body,
        )
        self.assertIn('@"coordinatorRollbackAttempted": @NO', body)
        self.assertEqual(body.count("components, YES);"), 8)
        self.assertNotIn("components, NO);", body)

    def test_enabled_toggle_runs_icon_fixes_after_persistent_apply(self) -> None:
        method = self.body(
            self.queue,
            "- (BOOL)executeSnowBoardAction:",
            "- (BOOL)executeTransparencyFixAction:",
        )
        persistent_apply = method.index("settings_apply_snowboard_remix()")
        enabled = method.index(
            "kSettingsSnowBoardRemixInstallConsumerMappings", persistent_apply
        )
        icon_fixes = method.index("[CNDSnowBoardRemix applyIconFixes]", enabled)
        self.assertLess(persistent_apply, enabled)
        self.assertLess(enabled, icon_fixes)
        self.assertIn("if (ok && applyingTheme", method)
        persistent_restore = method.index(
            "settings_restore_all_snowboard_remix()"
        )
        blanket_restore = method.index(
            "[CNDSnowBoardRemix restoreIconFixes]", persistent_restore
        )
        self.assertLess(persistent_restore, blanket_restore)
        self.assertIn("if (ok && restoringTheme)", method)

    def test_manual_icon_fix_runs_in_place_without_theme_or_queue(self) -> None:
        rows = self.body(
            self.settings,
            "- (NSArray<NSDictionary *> *)snowboardLiteRows",
            "- (NSArray<NSDictionary *> *)fontChangerRows",
        )
        self.assertIn('@"title": @"Manual Icon Fix"', rows)
        self.assertIn('action": @"sbl-manual-icon-fix"', rows)
        self.assertNotIn('action": @"sbl-queue-transparency-fix"', rows)
        self.assertNotIn('action": @"sbl-queue-springboard-fixes"', rows)

        selection = self.body(
            self.settings,
            "if (indexPath.section == SectionSnowBoardLite)",
            "if (indexPath.section == SectionFontChanger)",
        )
        manual = self.body(
            selection,
            'else if ([action isEqualToString:@"sbl-manual-icon-fix"])',
            'else if ([action isEqualToString:@"sbl-update-repair"])',
        )
        self.assertIn("settings_run_snowboard_remix_operation(", manual)
        self.assertIn('@"Manual Icon Fix", YES', manual)
        self.assertIn(
            "[CNDSnowBoardRemix\n                        applyIconFixesIndependently]",
            manual,
        )
        self.assertNotIn("[CNDSnowBoardRemix applyIconFixes]", manual)
        self.assertNotIn("queueStandaloneActionFromSettings", manual)
        self.assertNotIn("settings_apply_snowboard_remix", manual)

        self.assertIn(
            "+ (NSDictionary<NSString *, id> *)applyIconFixesIndependently;",
            self.header,
        )
        independent = self.body(
            self.source,
            "CNDRemixRunManualIconFixesIndependently(void)",
            "static NSDictionary<NSString *, id> *\nCNDRemixObserveHailMaryIconFix",
        )
        self.assertIn("CNDRemixRepairIconFixComponents(components)", independent)
        self.assertIn('@"app-library-miniatures"', independent)
        self.assertIn("for (NSString *component in components)", independent)
        self.assertIn("[MANUAL_ICON_FIX] component=", independent)
        self.assertIn("app-library-attempted=%s", independent)
        self.assertIn('@"allComponentsAttempted"', independent)
        self.assertIn('@"respringRecommended"] = @NO', independent)
        self.assertIn("A failure does not skip later components", rows)

    def test_fixer_upper_audits_every_guard_transiently_and_repairs_only_stock(self) -> None:
        self.assertIn(
            "+ (NSDictionary<NSString *, id> *)auditIconFixGuards;",
            self.header,
        )
        self.assertIn(
            "+ (NSDictionary<NSString *, id> *)repairIconFixComponents:",
            self.header,
        )
        collector = self.body(
            self.source,
            "CNDRemixCollectIconFixGuardAudit(void)",
            "static NSDictionary<NSString *, id> *\nCNDRemixAuditIconFixGuards",
        )
        audit = self.body(
            self.source,
            "CNDRemixAuditIconFixGuards(void)",
            "static NSDictionary<NSString *, id> *CNDRemixRunIconFixesRestore",
        )
        reducer = self.body(
            self.source,
            "CNDRemixReduceIconFixClassifications(",
            "static NSDictionary<NSString *, id> *\nCNDRemixAuditIconFixGuards",
        )
        self.assertIn("CNDHailMaryImpRedirectObserveWithMode(", self.source)
        self.assertIn(
            "CNDHailMaryImpRedirectOperationVerifyRedirected", self.source
        )
        self.assertIn(
            "CNDHailMaryImpRedirectOperationVerifyOriginal", self.source
        )
        for route, count in (
            ("Clock", 1),
            ("Calendar", 3),
            ("Switcher", 2),
            ("AppLibraryMiniatures", 1),
        ):
            self.assertIn(f"CNDSpecialIconPresentationRoute{route}", collector)
            self.assertRegex(
                collector,
                rf"CNDSpecialIconPresentationRoute{route},[\s\S]*?{count}\)",
            )
        self.assertIn("CNDRemixReduceIconFixClassifications(", collector)
        self.assertIn("CNDRemixCollectIconFixGuardAudit();", audit)
        self.assertIn('@"needsRepair": @(needsRepair)', reducer)
        self.assertIn('@"repairAllowed": @(needsRepair)', reducer)
        self.assertIn('NSUInteger expectedGuardCount = 8;', reducer)
        self.assertIn('@"guardCountExpected": @(expectedGuardCount)', reducer)
        self.assertIn('@"all-icon-fix-exact-guards"', reducer)
        self.assertIn('unknownComponents.count == 0', reducer)
        self.assertIn("CNDRemixRetryIconFixClassification(initial)", collector)
        self.assertIn("BOOL needsRepair = revertedEntries.count > 0;", reducer)
        self.assertNotIn("needsRepair = allClassified", reducer)
        self.assertIn('@"per-component-exact-stock-only"', reducer)
        self.assertIn('@"kernelWritePrimitiveInvocationCount": @0', reducer)
        self.assertIn('@"localReportWriteCount": @0', reducer)
        self.assertNotIn("applyIconFixes", collector + audit + reducer)
        self.assertNotIn("kwrite", collector + audit + reducer)
        self.assertNotIn(
            "probeIconFixVerifierSemanticsWithKRWGeneration", self.header
        )
        self.assertNotIn("FIXER_UPPER_VERIFIER", self.source)
        self.assertNotIn("sbl-probe-fixer-upper-verifier", self.settings)

        repair = self.body(
            self.source,
            "CNDRemixRepairIconFixComponents(",
            "CNDRemixObserveHailMaryIconFix(",
        )
        self.assertIn("CNDRemixRunTransparencyFixOperation(", repair)
        self.assertIn("CNDRemixRunClockPresentationPermission()", repair)
        self.assertIn("CNDRemixRunCalendarPresentationPermission()", repair)
        self.assertIn("CNDRemixRunSwitcherPresentationPermission()", repair)
        self.assertIn(
            "CNDRemixRunAppLibraryMiniaturePresentationPermission()", repair
        )
        self.assertIn("[failed addObject:component]", repair)
        self.assertIn('@"unknownComponentsMutationCount": @0', repair)
        self.assertNotIn("CNDRemixRunIconFixesApply", repair)

        classifier = self.body(
            self.source,
            "CNDRemixClassifySpecialIconPresentationRoute(",
            "static NSDictionary<NSString *, id> *\nCNDRemixRunSpecialIconPresentationPermission",
        )
        self.assertIn('isEqualToString:@"original"', classifier)
        self.assertIn('isEqualToString:@"redirected"', classifier)
        self.assertIn('state = @"mixed"', classifier)
        self.assertIn("targets.count == expectedTargetCount", classifier)
        self.assertIn("names.count != expectedTargetCount", classifier)
        self.assertIn('@"unknownEntries"', classifier)

        self.assertIn("CNDHailMaryProbeRunTransientWithMode", self.hail_probe_header)
        self.assertIn("if (persistFinalReport)", self.hail_probe)
        self.assertIn("CNDHailMaryImpRedirectObserveWithMode", self.imp_header)
        observer = self.body(
            self.imp,
            "void CNDHailMaryImpRedirectObserveWithMode(",
            "void CNDHailMaryImpRedirectRun(",
        )
        self.assertIn("CNDHailMaryImpRedirectOperationVerifyRedirected", observer)
        self.assertIn("CNDHailMaryImpRedirectOperationVerifyOriginal", observer)
        self.assertIn('@"refused-observation-mutation"', observer)

        self.assertIn(
            "void CNDSpecialIconPresentationDispatchObserve(",
            self.special_header,
        )
        self.assertIn(
            "void CNDClockPresentationDispatchPermissionRun(",
            self.special_header,
        )
        self.assertIn(
            "void CNDCalendarPresentationDispatchPermissionRun(",
            self.special_header,
        )
        self.assertIn(
            "CNDSpecialPresentationPermissionScopeClock, completion",
            self.special,
        )
        self.assertIn(
            "CNDSpecialPresentationPermissionScopeCalendar, completion",
            self.special,
        )
        self.assertIn("CNDHailMaryProbeRunTransientWithMode", self.special)
        special_observer = self.special[
            self.special.index(
                "void CNDSpecialIconPresentationDispatchObserve("
            ):
        ]
        self.assertIn(
            "CNDSpecialIconPresentationOperationVerifyRedirected",
            special_observer,
        )
        self.assertIn(
            "CNDSpecialIconPresentationOperationVerifyOriginal",
            special_observer,
        )
        self.assertIn('@"refused-observation-mutation"', special_observer)
        self.assertIn("route, operation, NO, completion", special_observer)
        self.assertIn('@"transient-not-retained"', self.special)

        mutation = self.body(
            self.special,
            "BOOL stateMatches = CNDSpecialPresentationAllInState(",
            "BOOL apply =",
        )
        self.assertIn(
            "CNDSpecialPresentationAllInExactKnownStates(", mutation
        )
        self.assertIn(
            "operation == CNDSpecialIconPresentationOperationApply",
            mutation,
        )
        self.assertIn("!legacyCalendarGreyPair && !exactMixedApply", mutation)
        self.assertIn(
            '@"mixed-exact-original-or-redirected"', mutation
        )
        self.assertIn(
            'if (![state isEqual:@"original"] &&', self.special
        )
        self.assertIn(
            '![state isEqual:@"redirected"])', self.special
        )

    def test_settings_renames_toggle_and_keeps_curated_probe_list(self) -> None:
        self.assertIn('@"title": @"Icon Fixes"', self.settings)
        self.assertNotIn('@"title": @"Transparent Icon Presentation"',
                         self.settings)
        self.assertIn(
            "Hail Mary transparency, Clock, Calendar, Switcher, and App "
            "Library miniature shared-cache fixes",
            self.settings,
        )
        self.assertIn(
            "blanket-restore App Library miniatures, Switcher, Calendar, "
            "Clock, and Hail Mary transparency",
            self.settings,
        )
        self.assertIn("case RootSectionProbes:         return 17;", self.settings)
        for row in (17, 18, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37):
            self.assertRegex(self.settings, rf"\b{row}\b")
        self.assertIn("settings_root_probe_underlying_row", self.settings)


if __name__ == "__main__":
    unittest.main()
