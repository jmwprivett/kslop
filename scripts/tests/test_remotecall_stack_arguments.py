"""Structural coverage for shared AAPCS64 RemoteCall stack arguments."""

from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[2]
HEADER = ROOT / "Cyanide/TaskRop/RemoteCall.h"
SOURCE = ROOT / "Cyanide/TaskRop/RemoteCall.m"


class RemoteCallStackArgumentTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.header = HEADER.read_text(encoding="utf-8")
        cls.source = SOURCE.read_text(encoding="utf-8")

    def test_public_bound_and_legacy_entry_points_are_preserved(self) -> None:
        self.assertIn("CND_REMOTE_CALL_REGISTER_ARGUMENT_COUNT 8U", self.header)
        self.assertIn("CND_REMOTE_CALL_MAX_STACK_ARGUMENTS 8U", self.header)
        self.assertIn("uint64_t do_remote_call_stable(int timeout", self.header)
        self.assertIn("uint64_t do_remote_call_stable_addr(int timeout", self.header)
        self.assertIn("do_remote_call_stable_with_stack_args(", self.header)
        self.assertIn("do_remote_call_stable_addr_with_stack_args(", self.header)

    def test_stack_frame_is_snapshot_staged_verified_and_restored(self) -> None:
        stage_start = self.source.index(
            "static bool remote_call_stage_stack_arguments(")
        restore_start = self.source.index(
            "static bool remote_call_restore_stack_arguments(")
        stage = self.source[stage_start:restore_start]
        restore = self.source[restore_start:self.source.index(
            "static bool remote_call_verbose_logging", restore_start)]

        self.assertIn("originalSP & UINT64_C(0xf)", stage)
        self.assertIn("remote_read_internal(frame->callSP, frame->originalBytes", stage)
        self.assertIn("remote_write_internal(", stage)
        self.assertIn("memcmp(stagedBytes, verifiedBytes", stage)
        self.assertIn(
            "remote_call_thread_state_strip_stack_pointer(state)", stage
        )
        self.assertIn("frame->callSP = originalSP;", stage)
        self.assertNotIn("arm_thread_state64_get_sp", stage)
        self.assertNotIn("arm_thread_state64_set_sp", stage)
        self.assertNotIn("state->__sp = frame->callSP", stage)

        helpers = self.source[
            self.source.index(
                "static bool remote_call_restore_stack_argument_bytes("
            ):self.source.index(
                "static bool remote_call_validate_stack_argument_request("
            )
        ]
        self.assertIn("frame->originalBytes", helpers)
        self.assertIn("memcmp(frame->originalBytes, verifiedBytes", helpers)
        self.assertIn("remote_call_restore_stack_argument_bytes(frame)", restore)
        self.assertIn(
            "remote_call_thread_state_strip_stack_pointer(state)", restore
        )
        self.assertIn("completionSP == frame->originalSP", restore)
        self.assertNotIn("arm_thread_state64_set_sp", restore)
        self.assertNotIn("state->__sp = frame->originalSP", restore)
        self.assertIn("g_RC_stackArgumentRestoreFailures++", restore)

    def test_cross_task_arm64e_stack_pointer_is_stripped_not_authenticated(self) -> None:
        helpers_start = self.source.index(
            "_Static_assert(sizeof(arm_thread_state64_internal)"
        )
        helpers_end = self.source.index(
            "static bool remote_call_validate_stack_argument_request(",
            helpers_start,
        )
        helpers = self.source[helpers_start:helpers_end]
        self.assertIn("sizeof(arm_thread_state64_t)", helpers)
        self.assertIn("ptrauth_strip(", helpers)
        self.assertIn("ptrauth_key_process_independent_data", helpers)
        self.assertNotIn("arm_thread_state64_get_sp(sdkState)", helpers)
        self.assertNotIn("arm_thread_state64_set_sp(sdkState", helpers)

    def test_invalid_and_nonreturning_requests_fail_closed(self) -> None:
        validation_start = self.source.index(
            "static bool remote_call_validate_stack_argument_request(")
        validation_end = self.source.index(
            "static bool remote_call_stage_stack_arguments(", validation_start)
        validation = self.source[validation_start:validation_end]
        self.assertIn(
            "stackArgumentCount > CND_REMOTE_CALL_MAX_STACK_ARGUMENTS",
            validation,
        )
        self.assertIn("stackArgumentCount > 0 && !stackArguments", validation)
        self.assertIn("stackArgumentCount > 0 && timeout < 0", validation)
        self.assertIn("g_RC_success = false", validation)

    def test_both_physical_thread_lifecycles_use_the_shared_frame(self) -> None:
        temp_start = self.source.index(
            "static uint64_t do_remote_call_temp_with_stack_args_internal(")
        stable_start = self.source.index(
            "uint64_t do_remote_call_stable(int timeout", temp_start)
        temp = self.source[temp_start:stable_start]
        self.assertIn("remote_call_stage_stack_arguments(", temp)
        self.assertGreaterEqual(temp.count("remote_call_restore_stack_arguments("), 3)
        self.assertIn("completionPC == completionTrap", temp)

        addr_start = self.source.index(
            "static uint64_t do_remote_call_stable_addr_with_stack_args_internal(",
            stable_start,
        )
        addr_end = self.source.index("bool restore_trojan_thread(", addr_start)
        addr = self.source[addr_start:addr_end]
        self.assertIn("remote_call_stage_stack_arguments(", addr)
        self.assertGreaterEqual(addr.count("remote_call_restore_stack_arguments("), 3)
        self.assertIn("completionPC == FAKE_LR_TROJAN", addr)

    def test_legacy_calls_route_through_zero_stack_words(self) -> None:
        temp_public = self.source.index("uint64_t do_remote_call_temp(")
        temp_wrapper = self.source[
            self.source.index("static uint64_t do_remote_call_temp_internal(", temp_public):
            self.source.index(
                "static uint64_t do_remote_call_temp_with_stack_args_internal(",
                temp_public,
            )
        ]
        self.assertIn("registerArguments, NULL, 0", temp_wrapper)

        stable_public = self.source.index("uint64_t do_remote_call_stable(")
        stable_wrapper = self.source[
            self.source.index("static uint64_t do_remote_call_stable_internal(", stable_public):
            self.source.index(
                "static uint64_t do_remote_call_stable_with_stack_args_internal(",
                stable_public,
            )
        ]
        self.assertIn("registerArguments, NULL, 0", stable_wrapper)

    def test_lab_protocol_remains_explicitly_eight_register_only(self) -> None:
        self.assertGreaterEqual(
            self.source.count("vPhone lab backend is eight-register-only"), 2
        )
        self.assertIn("lab backend refuses stack arguments", self.source)

    def test_debug_snapshot_exposes_stack_cleanup_evidence(self) -> None:
        for field in (
            "stackArgumentCalls",
            "stackArgumentWordsStaged",
            "stackArgumentFailures",
            "stackArgumentRestoreFailures",
        ):
            self.assertIn(field, self.header)
            self.assertIn(f"outSnapshot->{field}", self.source)
            self.assertIn(f"g_RC_{field} = 0", self.source)


if __name__ == "__main__":
    unittest.main()
