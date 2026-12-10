#!/usr/bin/env python3
"""Run Cyanide's host checks in explicit, quiet tiers.

The default ``fast`` tier is the release gate.  It contains only portable
executable contracts and pure host-side behavior tests.  Source-shape checks,
artifact reproduction, and lab/probe checks remain available without silently
joining that gate.
"""

from __future__ import annotations

import argparse
import contextlib
import io
from pathlib import Path
import sys
import time
import traceback
import unittest


ROOT = Path(__file__).resolve().parents[1]
TEST_ROOT = ROOT / "scripts/tests"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

# These modules execute production code or a compiled host contract and do not
# require ignored research artifacts, a device, a VM, or an exact iOS runtime.
FAST_MODULES = {
    "test_cc_material_recipe_compiler",
    "test_cc_owner_analysis",
    "test_cc_resource_provenance",
    "test_cc_theming_delivery",
    "test_derive_flat_icon_patch",
    "test_icon_plist_transform",
    "test_iconservices_publisher_contract",
    "test_iconservices_publisher_payload",
    "test_krw_lifecycle_snapshot",
    "test_queued_transaction_model",
    "test_vphone_icon_source_lab",
}

# These reproduce or validate checked-in binary/artwork artifacts.  They may
# require exact Apple authoring runtimes and large ignored source artifacts.
REPRO_MODULES = {
    "test_build_packaging",
    "test_cc_theming_file_backing",
    "test_coreui_car_graft",
    "test_extract_pulsar_controlcenter_assets",
    "test_pulsar_cc_catalog_payloads",
    "test_pulsar_cc_symbol_contours",
    "test_pulsar_supplemental_artwork",
    "test_pulsar_theme_updates",
    "test_pulsar_timer_artwork",
}

# Lab tests cover probe wiring, VM/physical-device tooling, pinned research
# identities, or retained research artifacts.  Running them never implies that
# a probe was executed on a device or that a capability was runtime-proved.
LAB_MODULES = {
    "test_2abe_registry_census",
    "test_agx_firmware_preflight",
    "test_app_library_miniature_flat_dispatch_probe",
    "test_audio_codecs_86969_playback",
    "test_audio_codecs_86969_raw",
    "test_calendar_order_experiment",
    "test_calendar_order_trigger",
    "test_cc_material_recipe_vm_canary",
    "test_cc_theming_physical_probe",
    "test_cc_volume_speaker_dispatch_probe",
    "test_discord_audio_mode_probe",
    "test_dynamic_icon_trace",
    "test_frida_krw_bridge",
    "test_frida_vm",
    "test_global_block_census",
    "test_hail_mary_data_page",
    "test_hail_mary_imp_redirect",
    "test_hail_mary_page_wire",
    "test_hail_mary_patch",
    "test_hail_mary_probe",
    "test_hail_mary_read_only_data_page",
    "test_hail_mary_special_icon_class_dispatch_redirect",
    "test_hail_mary_special_icon_class_redirect",
    "test_home_return_trace",
    "test_ia_zero_target_census",
    "test_iconservices_gc_lifecycle_logging",
    "test_iokit_notification_action_harvest",
    "test_iokit_notification_action_inventory",
    "test_iosurface_panic_symbolicate",
    "test_iouserethernet_krw_trigger",
    "test_iouserethernet_signer_trigger",
    "test_kobject_server_routine_rank",
    "test_kobject_server_table_census",
    "test_lab_cs_allow_invalid_probe",
    "test_lab_kernel_provider",
    "test_pac_argument_chain_rank",
    "test_pac_argument_store_rank",
    "test_pac_dispatch_graph",
    "test_pac_fixup_census",
    "test_pac_fixup_dispatch_graph",
    "test_pac_fixup_domain_closure",
    "test_pac_signer_census",
    "test_physical_calculator_pac_probe",
    "test_physical_entitlement_audit_probe",
    "test_physical_iouserethernet_signer_probe",
    "test_physical_kcall1_krw",
    "test_physical_kcall1_probe",
    "test_physical_pac_validator_canary",
    "test_physical_panic_signature_probe",
    "test_physical_springboard_pac_probe",
    "test_pulsar_connectivity_persistence_canary",
    "test_pulsar_synthetic_connectivity_probe",
    "test_rea_secure_execution",
    "test_remote_objc_lab_main_dispatch",
    "test_remotecall_lab",
    "test_signed_state_caller_inventory",
    "test_snowboard_icon_fixes",
    "test_special_icon_presentation_dispatch_probe",
    "test_spotlight_pdf_reachability",
    "test_switcher_presentation_dispatch_probe",
    "test_thread_call_pac_inventory",
    "test_thread_state_validator_resume",
    "test_uat_command_transport",
    "test_uat_e1_observe_probe",
    "test_vm_controlcenter_config",
    "test_vm_flashlight_control_probe",
}

TIERS = ("fast", "structural", "repro", "lab")


def discovered_modules() -> set[str]:
    return {path.stem for path in TEST_ROOT.glob("test_*.py")}


def modules_by_tier() -> dict[str, set[str]]:
    discovered = discovered_modules()
    explicitly_classified = FAST_MODULES | REPRO_MODULES | LAB_MODULES
    unknown_explicit = explicitly_classified - discovered
    if unknown_explicit:
        names = ", ".join(sorted(unknown_explicit))
        raise SystemExit(f"test tier manifest names missing modules: {names}")
    return {
        "fast": FAST_MODULES,
        "structural": discovered - explicitly_classified,
        "repro": REPRO_MODULES,
        "lab": LAB_MODULES,
    }


def load_modules(modules: list[str]) -> unittest.TestSuite:
    names = [f"scripts.tests.{module}" for module in modules]
    return unittest.defaultTestLoader.loadTestsFromNames(names)


def concise_exception(error: tuple[type[BaseException], BaseException, object]) -> str:
    error_type, value, tb = error
    frames = traceback.extract_tb(tb)
    location = ""
    if frames:
        frame = frames[-1]
        try:
            path = Path(frame.filename).resolve().relative_to(ROOT)
        except ValueError:
            path = Path(frame.filename)
        location = f"{path}:{frame.lineno}: "
    message = " ".join(str(value).split())
    if len(message) > 600:
        message = message[:597] + "..."
    return f"{location}{error_type.__name__}: {message}"


class QuietResult(unittest.TestResult):
    def __init__(self, *, failfast: bool = False) -> None:
        super().__init__()
        self.failfast = failfast
        self.started: dict[unittest.case.TestCase, float] = {}
        self.durations: list[tuple[float, str, str]] = []
        self.outcomes: dict[unittest.case.TestCase, str] = {}
        self.problems: list[tuple[str, str, str]] = []
        self.skip_reasons: list[tuple[str, str]] = []

    def startTest(self, test: unittest.case.TestCase) -> None:
        super().startTest(test)
        self.started[test] = time.perf_counter()

    def stopTest(self, test: unittest.case.TestCase) -> None:
        elapsed = time.perf_counter() - self.started.pop(test)
        self.durations.append(
            (elapsed, self.outcomes.get(test, "unknown"), str(test))
        )
        super().stopTest(test)

    def addSuccess(self, test: unittest.case.TestCase) -> None:
        self.outcomes[test] = "ok"

    def addFailure(self, test: unittest.case.TestCase, error: tuple) -> None:
        self.outcomes[test] = "FAIL"
        self.problems.append(("FAIL", str(test), concise_exception(error)))
        if self.failfast:
            self.stop()

    def addError(self, test: unittest.case.TestCase, error: tuple) -> None:
        self.outcomes[test] = "ERROR"
        self.problems.append(("ERROR", str(test), concise_exception(error)))
        if self.failfast:
            self.stop()

    def addSkip(self, test: unittest.case.TestCase, reason: str) -> None:
        self.outcomes[test] = "SKIP"
        self.skip_reasons.append((str(test), reason))

    def addExpectedFailure(self, test: unittest.case.TestCase, error: tuple) -> None:
        self.outcomes[test] = "XFAIL"

    def addUnexpectedSuccess(self, test: unittest.case.TestCase) -> None:
        self.outcomes[test] = "XPASS"
        self.problems.append(("XPASS", str(test), "unexpected success"))
        if self.failfast:
            self.stop()


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--tier",
        choices=(*TIERS, "all"),
        default="fast",
        help="suite tier to run (default: fast)",
    )
    parser.add_argument("--list", action="store_true", help="list modules only")
    parser.add_argument("--verbose", action="store_true", help="show test output")
    parser.add_argument("--fail-fast", action="store_true")
    parser.add_argument("--slowest", type=int, default=10)
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    tier_map = modules_by_tier()
    selected_tiers = TIERS if args.tier == "all" else (args.tier,)
    modules = sorted(set().union(*(tier_map[tier] for tier in selected_tiers)))

    if args.list:
        for tier in selected_tiers:
            print(f"[{tier}] {len(tier_map[tier])}")
            for module in sorted(tier_map[tier]):
                print(module)
        return 0

    suite = load_modules(modules)
    result = QuietResult(failfast=args.fail_fast)
    captured_stdout = io.StringIO()
    captured_stderr = io.StringIO()
    started = time.perf_counter()
    if args.verbose:
        suite.run(result)
    else:
        with contextlib.redirect_stdout(captured_stdout), contextlib.redirect_stderr(
            captured_stderr
        ):
            suite.run(result)
    elapsed = time.perf_counter() - started

    counts: dict[str, int] = {}
    for outcome in result.outcomes.values():
        counts[outcome] = counts.get(outcome, 0) + 1
    count_text = " ".join(f"{key}={counts[key]}" for key in sorted(counts))
    print(
        f"tier={args.tier} modules={len(modules)} tests={result.testsRun} "
        f"elapsed={elapsed:.3f}s {count_text}"
    )

    for status, name, detail in result.problems:
        print(f"{status}\t{name}\n  {detail}")
    if args.verbose:
        for name, reason in result.skip_reasons:
            print(f"SKIP\t{name}\n  {reason}")

    if args.slowest > 0:
        print("slowest:")
        for duration, outcome, name in sorted(result.durations, reverse=True)[
            : args.slowest
        ]:
            print(f"  {duration:8.3f}s {outcome:5s} {name}")

    if not args.verbose:
        hidden_bytes = len(captured_stdout.getvalue().encode()) + len(
            captured_stderr.getvalue().encode()
        )
        if hidden_bytes:
            print(f"captured_test_output_bytes={hidden_bytes}")

    return 1 if result.problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
