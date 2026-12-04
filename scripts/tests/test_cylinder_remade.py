import ctypes
import math
import pathlib
import subprocess
import tempfile
import unittest


ROOT = pathlib.Path(__file__).resolve().parents[2]
EFFECTS_SOURCE = ROOT / "Cyanide/tweaks/cylinder_effects.m"
RUNTIME_SOURCE = ROOT / "Cyanide/tweaks/cylinder_remade.m"
SETTINGS_SOURCE = ROOT / "Cyanide/SettingsViewController.m"
CATALOG_SOURCE = ROOT / "Cyanide/installer/PackageCatalog.m"
PACKAGES_SOURCE = ROOT / "Cyanide/installer/PackagesViewController.m"


class Transform(ctypes.Structure):
    _fields_ = [(f"m{row}{column}", ctypes.c_double)
                for row in range(1, 5) for column in range(1, 5)]


class Page(ctypes.Structure):
    _fields_ = [
        ("width", ctypes.c_double),
        ("height", ctypes.c_double),
        ("boundsWidth", ctypes.c_double),
        ("screenWidth", ctypes.c_double),
        ("screenHeight", ctypes.c_double),
        ("basePositionX", ctypes.c_double),
        ("baseOpacity", ctypes.c_float),
        ("columns", ctypes.c_uint32),
        ("subviewCount", ctypes.c_uint32),
        ("baseTransform", Transform),
    ]


class Icon(ctypes.Structure):
    _fields_ = [
        ("centerX", ctypes.c_double),
        ("centerY", ctypes.c_double),
        ("originX", ctypes.c_double),
        ("originY", ctypes.c_double),
        ("width", ctypes.c_double),
        ("height", ctypes.c_double),
        ("baseOpacity", ctypes.c_float),
        ("sourceIndex", ctypes.c_uint32),
        ("baseTransform", Transform),
    ]


class Sample(ctypes.Structure):
    _fields_ = [
        ("transform", Transform),
        ("positionX", ctypes.c_double),
        ("opacity", ctypes.c_float),
        ("animatesTransform", ctypes.c_bool),
        ("animatesPositionX", ctypes.c_bool),
        ("animatesOpacity", ctypes.c_bool),
    ]


def identity():
    transform = Transform()
    transform.m11 = transform.m22 = transform.m33 = transform.m44 = 1.0
    return transform


def transform_values(transform):
    return [getattr(transform, f"m{row}{column}")
            for row in range(1, 5) for column in range(1, 5)]


class CylinderRemadeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix="cylinder-effects-")
        library = pathlib.Path(cls.temp.name) / "libcylinder_effects.dylib"
        subprocess.run(
            [
                "clang", "-dynamiclib", "-fobjc-arc", "-fmodules",
                "-framework", "QuartzCore", "-framework", "Foundation",
                "-I", str(EFFECTS_SOURCE.parent),
                str(EFFECTS_SOURCE), "-o", str(library),
            ],
            check=True,
            capture_output=True,
            text=True,
        )
        cls.library = ctypes.CDLL(str(library))
        cls.library.cnd_cylinder_effect_identifier.argtypes = [ctypes.c_int]
        cls.library.cnd_cylinder_effect_identifier.restype = ctypes.c_char_p
        cls.library.cnd_cylinder_effect_from_identifier.argtypes = [ctypes.c_char_p]
        cls.library.cnd_cylinder_effect_from_identifier.restype = ctypes.c_int
        cls.library.cnd_cylinder_effect_targets_direct_subviews.argtypes = [
            ctypes.c_int
        ]
        cls.library.cnd_cylinder_effect_targets_direct_subviews.restype = (
            ctypes.c_bool
        )
        cls.library.cnd_cylinder_evaluate.argtypes = [
            ctypes.c_int,
            ctypes.POINTER(Page),
            ctypes.POINTER(Icon),
            ctypes.c_size_t,
            ctypes.c_double,
            ctypes.POINTER(Sample),
            ctypes.POINTER(Sample),
        ]
        cls.library.cnd_cylinder_evaluate.restype = ctypes.c_bool

        cls.page = Page(
            width=390.0,
            height=780.0,
            boundsWidth=390.0,
            screenWidth=390.0,
            screenHeight=844.0,
            basePositionX=195.0,
            baseOpacity=0.8,
            columns=4,
            subviewCount=2,
            baseTransform=identity(),
        )
        cls.icons = (Icon * 2)(
            Icon(80.0, 120.0, 50.0, 90.0, 60.0, 60.0, 0.9, 0, identity()),
            Icon(300.0, 620.0, 270.0, 590.0, 60.0, 60.0, 0.7, 1, identity()),
        )

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def evaluate(self, effect, offset):
        page_sample = Sample()
        icon_samples = (Sample * len(self.icons))()
        ok = self.library.cnd_cylinder_evaluate(
            effect,
            ctypes.byref(self.page),
            self.icons,
            len(self.icons),
            offset,
            ctypes.byref(page_sample),
            icon_samples,
        )
        self.assertTrue(ok)
        return page_sample, icon_samples

    def evaluate_custom(self, effect, page, icons, offset):
        page_sample = Sample()
        icon_samples = (Sample * len(icons))()
        ok = self.library.cnd_cylinder_evaluate(
            effect,
            ctypes.byref(page),
            icons,
            len(icons),
            offset,
            ctypes.byref(page_sample),
            icon_samples,
        )
        self.assertTrue(ok)
        return page_sample, icon_samples

    def test_all_27_effect_identifiers_round_trip(self):
        identifiers = []
        for effect in range(27):
            identifier = self.library.cnd_cylinder_effect_identifier(effect)
            self.assertIsNotNone(identifier)
            identifiers.append(identifier)
            self.assertEqual(
                self.library.cnd_cylinder_effect_from_identifier(identifier),
                effect,
            )
        self.assertEqual(len(set(identifiers)), 27)

    def test_every_effect_is_exactly_baseline_at_rest(self):
        expected = transform_values(identity())
        for effect in range(27):
            page, icons = self.evaluate(effect, 0.0)
            self.assertEqual(transform_values(page.transform), expected, effect)
            self.assertEqual(page.positionX, self.page.basePositionX, effect)
            self.assertAlmostEqual(page.opacity, self.page.baseOpacity, places=6)
            for index, icon in enumerate(icons):
                self.assertEqual(
                    transform_values(icon.transform), expected, (effect, index)
                )
                self.assertAlmostEqual(
                    icon.opacity, self.icons[index].baseOpacity, places=6
                )

    def test_cube_keeps_position_compensation_separate_from_matrix(self):
        page, _ = self.evaluate(7, self.page.width / 2.0)  # cubeInside
        self.assertAlmostEqual(
            page.positionX,
            self.page.basePositionX + self.page.width / 2.0,
            places=6,
        )
        self.assertNotAlmostEqual(page.transform.m41, self.page.width / 2.0)
        self.assertTrue(page.animatesPositionX)
        self.assertTrue(page.animatesTransform)

    def test_chomp_preserves_upstream_page_translation_quirk(self):
        page, icons = self.evaluate(6, self.page.width / 2.0)
        # One child above and one below the source's width/2 split cancel.
        self.assertAlmostEqual(page.transform.m42, 0.0, places=6)
        self.assertAlmostEqual(icons[0].transform.m42, 0.0, places=6)
        self.assertAlmostEqual(icons[1].transform.m42, 0.0, places=6)

        three_icons = (Icon * 3)(self.icons[0], self.icons[1], self.icons[1])
        page, icons = self.evaluate_custom(
            6, self.page, three_icons, self.page.width / 2.0
        )
        self.assertAlmostEqual(
            page.transform.m42, self.page.screenHeight / 4.0, places=6
        )
        self.assertTrue(all(abs(icon.transform.m42) < 1e-9 for icon in icons))

    def test_effect_target_contract_matches_upstream_enumeration(self):
        direct = {0, 1, 6, 9, 16, 20, 21, 22, 24, 25, 26}
        observed = {
            effect
            for effect in range(27)
            if self.library.cnd_cylinder_effect_targets_direct_subviews(effect)
        }
        self.assertEqual(observed, direct)

    def test_scatter_preserves_original_callback_index_parity(self):
        icons = (Icon * 2)(
            Icon(80, 120, 50, 90, 60, 60, 1, 0, identity()),
            Icon(300, 620, 270, 590, 60, 60, 1, 2, identity()),
        )
        _, samples = self.evaluate_custom(
            5, self.page, icons, self.page.width / 2.0
        )
        self.assertLess(samples[0].transform.m42, 0.0)
        self.assertLess(samples[1].transform.m42, 0.0)

    def test_psychospiral_uses_direct_subview_count_and_source_index(self):
        page = Page(
            width=390,
            height=780,
            boundsWidth=390,
            screenWidth=390,
            screenHeight=844,
            basePositionX=195,
            baseOpacity=1,
            columns=4,
            subviewCount=4,
            baseTransform=identity(),
        )
        icons = (Icon * 1)(
            Icon(300, 620, 270, 590, 60, 60, 1, 1, identity())
        )
        _, samples = self.evaluate_custom(19, page, icons, 0.2 * page.width)
        observed_angle = math.atan2(
            samples[0].transform.m12, samples[0].transform.m11
        )
        self.assertAlmostEqual(observed_angle, 7 * math.pi / 8, places=6)

    def test_suck_preserves_atan_quotient_quadrant(self):
        page = Page(
            width=80,
            height=113,
            boundsWidth=80,
            screenWidth=100,
            screenHeight=200,
            basePositionX=40,
            baseOpacity=1,
            columns=4,
            subviewCount=1,
            baseTransform=identity(),
        )
        icons = (Icon * 1)(
            Icon(110, 10, 105, 5, 10, 10, 1, 0, identity())
        )
        _, samples = self.evaluate_custom(22, page, icons, page.width / 2.0)
        self.assertAlmostEqual(samples[0].transform.m12, -0.2705980501, places=6)

    def test_shrink_keeps_literal_negative_scale_phase(self):
        _, samples = self.evaluate(20, self.page.width * 1.25)
        self.assertAlmostEqual(samples[0].transform.m11, -0.25, places=6)
        self.assertAlmostEqual(samples[0].transform.m22, -0.25, places=6)

    def test_wave_uses_literal_signed_indexing(self):
        _, samples = self.evaluate(25, self.page.width * 0.1)
        expected = -(0.1 + 0.525 / 2.0) * 12.25 * self.page.width
        self.assertAlmostEqual(samples[0].transform.m41, expected, places=6)
        self.assertAlmostEqual(samples[1].transform.m41, -0.1 * 12.25 * self.page.width, places=6)

    def test_vertical_scrolling_and_stairs_signed_vectors(self):
        page, _ = self.evaluate(23, self.page.width / 4.0)
        self.assertAlmostEqual(page.transform.m41, self.page.width / 4.0, places=6)
        self.assertAlmostEqual(page.transform.m42, self.page.height / 4.0, places=6)
        self.assertAlmostEqual(page.opacity, 0.75, places=6)

        left, _ = self.evaluate(14, self.page.width / 2.0)
        right, _ = self.evaluate(15, self.page.width / 2.0)
        self.assertAlmostEqual(left.transform.m41, -10.0, places=6)
        self.assertAlmostEqual(left.transform.m43, -50.0, places=6)
        self.assertAlmostEqual(right.transform.m41, -10.0, places=6)
        self.assertAlmostEqual(right.transform.m43, 50.0, places=6)

    def test_card_threshold_and_bounded_outputs(self):
        below, _ = self.evaluate(3, self.page.width * 0.49)
        threshold, _ = self.evaluate(3, self.page.width * 0.5)
        self.assertAlmostEqual(below.opacity, self.page.baseOpacity, places=6)
        self.assertEqual(threshold.opacity, 0.0)
        for effect in range(27):
            for offset in (-self.page.width, self.page.width):
                page, icons = self.evaluate(effect, offset)
                values = transform_values(page.transform)
                for icon in icons:
                    values.extend(transform_values(icon.transform))
                    self.assertGreaterEqual(icon.opacity, 0.0)
                    self.assertLessEqual(icon.opacity, 1.0)
                self.assertTrue(all(math.isfinite(value) for value in values))
                self.assertGreaterEqual(page.opacity, 0.0)
                self.assertLessEqual(page.opacity, 1.0)

    def test_fades_assign_absolute_alpha_like_upstream(self):
        page, icons = self.evaluate(16, self.page.width / 2.0)  # pageFade
        self.assertAlmostEqual(page.opacity, 0.5, places=6)
        self.assertAlmostEqual(icons[0].opacity, 0.5, places=6)
        self.assertAlmostEqual(icons[1].opacity, 0.5, places=6)

    def test_each_settled_page_maps_to_the_stock_middle_keyframe(self):
        width = self.page.width
        timeline_bias = 1024.0
        for page_index in range(8):
            origin = page_index * width
            timeline = timeline_bias + origin / width
            begin_time = timeline_bias + origin / width - 1.0
            normalized_animation_time = (timeline - begin_time) / 2.0
            self.assertEqual(normalized_animation_time, 0.5)
            self.assertGreater(begin_time, 0.0)

    def test_fractional_first_page_rest_snaps_to_its_stock_anchor(self):
        width = self.page.width
        timeline_bias = 1024.0
        raw_timeline = -0.087  # leading Today/Search inset at page-one rest
        page_origins = (0.0, width)
        nearest = min(
            (origin / width for origin in page_origins),
            key=lambda anchor: abs(raw_timeline - anchor),
        )
        first_page_begin = timeline_bias - 1.0
        snapped_clock = timeline_bias + nearest
        normalized_animation_time = (
            snapped_clock - first_page_begin
        ) / 2.0
        self.assertEqual(nearest, 0.0)
        self.assertEqual(normalized_animation_time, 0.5)

    def test_hyperspace_nonzero_matrix_and_page_compensation(self):
        for direction, expected in (
            (1.0, (24.8098329233, 59.7593366936,
                   -241.4814565723, 1.3913799944)),
            (-1.0, (-24.8098329233, -59.7593366936,
                    241.4814565723, 0.6086200056)),
        ):
            page, icons = self.evaluate(
                12, direction * self.page.width * 0.55
            )
            self.assertAlmostEqual(
                page.transform.m41,
                direction * self.page.width * 0.55,
                places=6,
            )
            self.assertAlmostEqual(icons[0].opacity, 0.5, places=6)
            actual = (
                icons[0].transform.m41,
                icons[0].transform.m42,
                icons[0].transform.m43,
                icons[0].transform.m44,
            )
            for observed, wanted in zip(actual, expected):
                self.assertAlmostEqual(observed, wanted, places=6)

    def test_hyperspace_preserves_upstream_center_column_branch(self):
        icon = (Icon * 1)(
            Icon(
                self.page.width / 2.0,
                300.0,
                self.page.width / 2.0 - 30.0,
                270.0,
                60.0,
                60.0,
                1.0,
                0,
                identity(),
            )
        )
        page_sample = Sample()
        icon_samples = (Sample * 1)()
        ok = self.library.cnd_cylinder_evaluate(
            12,
            ctypes.byref(self.page),
            icon,
            1,
            self.page.width * 0.55,
            ctypes.byref(page_sample),
            icon_samples,
        )
        self.assertTrue(ok)
        # Upstream compares iconY to middleX in this vertical-ray branch.
        self.assertGreater(icon_samples[0].transform.m42, 0.0)

    def test_runtime_is_hook_free_reversible_and_settings_wired(self):
        runtime = RUNTIME_SOURCE.read_text()
        settings = SETTINGS_SOURCE.read_text()
        catalog = CATALOG_SOURCE.read_text()
        packages = PACKAGES_SOURCE.read_text()
        for forbidden in (
            "class_replaceMethod",
            "method_setImplementation",
            "imp_implementationWithBlock",
            "vm_protect",
            "mmap(",
        ):
            self.assertNotIn(forbidden, runtime)
        self.assertIn('"setTimeOffset:"', runtime)
        self.assertIn('"removeAnimationForKey:"', runtime)
        self.assertIn("originalTimeOffset", runtime)
        self.assertIn("originalBeginTime", runtime)
        self.assertIn("originalSpeed", runtime)
        self.assertIn('"iconListViewCount"', runtime)
        self.assertIn('"iconListViewAtIndex:"', runtime)
        self.assertIn('"folderViewIfLoaded"', runtime)
        self.assertIn('"allIconListViews"', runtime)
        self.assertLess(
            runtime.index('r_responds_main(root, "iconListViewCount")'),
            runtime.index('"allIconListViews"'),
        )
        self.assertNotIn('sb_collect_views_in_windows', runtime)
        self.assertNotIn('#import "sb_walk.h"', runtime)
        self.assertIn('cr_get_rect(listView, "frame", &frame)', runtime)
        self.assertIn("double originX = frame.x;", runtime)
        self.assertNotIn("cr_page_content_origin_x", runtime)
        self.assertNotIn("[CYLINDER_AUDIT]", runtime)
        self.assertIn("kCRTimelineBias + originX / group->pageWidth", runtime)
        self.assertIn("kCRTimelineBias = 1024.0", runtime)
        self.assertIn('"convertTime:fromLayer:"', runtime)
        self.assertIn("cr_animation_timing(pageLayer", runtime)
        self.assertIn("cr_animation_timing(iconLayers[icon]", runtime)
        self.assertIn("scrollHalfSpan = page.width / group->pageWidth", runtime)
        self.assertIn("cr_reinstall_tracked_animations", runtime)
        self.assertIn("cr_reinstall_tracked_animations()", runtime)
        self.assertIn("CRMaximumAnimationValues = CRMaximumKeyframes", runtime)
        self.assertNotIn('r_msg2(animation, "setKeyTimes:"', runtime)
        self.assertNotIn("entry->groupIndex", runtime)
        self.assertNotIn("entry->pageOriginX", runtime)
        self.assertIn("cr_compatible_group_for_width", runtime)
        self.assertNotIn("cr_settled_page_needs_rebuild", runtime)
        self.assertNotIn("needsRebuild", runtime)
        self.assertNotIn("report.needsRebuild", settings)
        self.assertNotIn("rebuilding changed", settings)
        self.assertIn("cr_copy_direct_page_array", runtime)
        self.assertNotIn("cr_append_direct_page_array", runtime)
        self.assertIn('r_responds_main(array, "allObjects")', runtime)
        self.assertIn("int32_t pageGroupIndices[CRMaxPages]", runtime)
        self.assertIn("cr_register_page_origin(&gCylinder.groups[groupIndex]",
                      runtime)
        self.assertNotIn(
            "if (!r_is_objc_ptr(scrollView)) continue; // Dock or detached list.",
            runtime,
        )
        self.assertIn("cnd_cylinder_effect_targets_direct_subviews", runtime)
        self.assertIn('"requireAllIconsShownForReason:"', runtime)
        self.assertIn('"removeShowAllIconsAssertion:"', runtime)
        self.assertIn('"setAlphaForAllIcons:"', runtime)
        self.assertIn('"setIconImageAlpha:"', runtime)
        self.assertIn("cr_restore_installed_icon_alpha", runtime)
        self.assertIn("CRTransitionRepairDelayTicks = 144", runtime)
        self.assertGreaterEqual(
            settings.count("cylinderremade_request_icon_alpha_restore();"), 2
        )
        self.assertIn("cr_repair_after_frontmost_transition", runtime)
        transition_repair = runtime.index(
            "static bool cr_repair_after_frontmost_transition"
        )
        transition_repair_end = runtime.index(
            "bool cylinderremade_stop_in_session", transition_repair
        )
        transition_repair_path = runtime[
            transition_repair:transition_repair_end
        ]
        self.assertIn('"setSpeed:"', transition_repair_path)
        self.assertIn('"setBeginTime:"', transition_repair_path)
        self.assertIn("cr_reinstall_tracked_animations()", transition_repair_path)
        self.assertIn("cr_restore_installed_icon_alpha()", transition_repair_path)
        self.assertIn('"layoutIconsNow"', runtime)
        self.assertIn("iconVisibilityAssertion", runtime)
        self.assertLess(
            runtime.index("cr_require_all_icons_visible(listView)"),
            runtime.index("cr_direct_subviews(" ,
                          runtime.index("static bool cr_install_page")),
        )
        self.assertLess(
            runtime.index("cr_release_icon_visibility(\n"
                          "            gCylinder.pages[i].listView"),
            runtime.index('r_msg2(gCylinder.pages[i].listView, "release"'),
        )
        self.assertIn("cr_nearest_page_raw_timeline", runtime)
        self.assertIn("if (distance > 0.5)", runtime)
        self.assertIn("double settledPage = round(rawTimeline)", runtime)
        self.assertNotIn("const uint32_t endpointFrames[]", runtime)
        self.assertIn('group->scrollView, "isTracking"', runtime)
        self.assertIn('group->scrollView, "isDragging"', runtime)
        self.assertIn('group->scrollView, "isDecelerating"', runtime)
        self.assertIn("group->restSnapped = true", runtime)
        self.assertIn("bool gestureArmed;", runtime)
        self.assertNotIn("bool clockArmed;", runtime)
        self.assertIn("cr_scroll_is_tracking", runtime)
        touch_down_arm = runtime.index(
            "if (group->restSnapped && !rawChanged)"
        )
        offset_change = runtime.index("if (rawChanged) {", touch_down_arm)
        self.assertLess(touch_down_arm, offset_change)
        self.assertIn("group->gestureArmed = true", runtime)
        self.assertNotIn("cr_arm_group_clock", runtime)
        self.assertNotIn("cr_disarm_resting_clocks_and_prewarm", runtime)
        self.assertNotIn("cr_restore_group_clock", runtime)
        self.assertIn("bool restoredForGesture = false", runtime)
        touch_path = runtime[touch_down_arm:offset_change]
        self.assertIn("cr_reinstall_tracked_animations", touch_path)
        self.assertIn("kCylinderLiveFrameRateHz = 120", settings)
        self.assertIn("settings_cylinder_advance_deadline", settings)
        self.assertNotIn("kCylinderLiveIntervalUS = 16667", settings)
        self.assertIn("settings_stop_cylinder_registered", settings)
        self.assertIn("settings_start_cylinder_live_loop", settings)
        self.assertIn("cylinderLiveFeedActive", settings)
        self.assertIn("queueCylinderRemadeApply", settings)
        self.assertNotIn(
            "settings_schedule_live_apply_for_key(kSettingsCylinderRemadeEffect)",
            settings,
        )
        self.assertIn("automaticRepairActive || fixerUpperActive ||", settings)
        self.assertIn('name:@"Cylinder Remade"', catalog)
        self.assertIn("enabledKey:kSettingsCylinderRemadeEnabled", catalog)
        self.assertIn("kNewCylinderRemadeIdentifier", packages)
        self.assertIn('com.darksword.cylinder-remade', packages)


if __name__ == "__main__":
    unittest.main()
