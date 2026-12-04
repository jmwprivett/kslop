from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[2]
REMOTE_OBJC = ROOT / "Cyanide/tweaks/remote_objc.m"
CYLINDER = ROOT / "Cyanide/tweaks/cylinder_remade.m"


class RemoteObjCLabMainDispatchTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.remote_objc = REMOTE_OBJC.read_text(encoding="utf-8")
        cls.cylinder = CYLINDER.read_text(encoding="utf-8")

    def test_springboard_lab_target_uses_remote_process_identity(self):
        self.assertIn(
            'R_TIMEOUT, "getprogname"',
            self.remote_objc,
        )
        self.assertIn(
            'uint64_t expectedName = r_alloc_str("SpringBoard")',
            self.remote_objc,
        )
        self.assertIn(
            'r_is_objc_ptr(r_class("SBIconController"))',
            self.remote_objc,
        )
        self.assertIn(
            "if (gLabMainDispatchPID == pid && gLabMainDispatchRequired)",
            self.remote_objc,
        )
        self.assertNotIn(
            "if (gLabMainDispatchPID == pid) {\n"
            "        bool required = gLabMainDispatchRequired;",
            self.remote_objc,
        )

    def test_pointer_and_struct_main_calls_do_not_use_worker_for_springboard(self):
        self.assertGreaterEqual(
            self.remote_objc.count(
                "remote_call_uses_lab_backend() &&\n"
                "        !r_lab_target_requires_main_dispatch()"
            ),
            3,
        )
        self.assertIn(
            "r_lab_target_requires_main_dispatch(),\n"
            "                                   false);",
            self.remote_objc,
        )

    def test_retained_object_main_call_forces_target_main_thread(self):
        start = self.remote_objc.index(
            "uint64_t r_msg2_main_retained_object"
        )
        end = self.remote_objc.index(
            "uint64_t r_msg2_target_main_retained_object", start
        )
        helper = self.remote_objc[start:end]
        self.assertIn("true, true, false", helper)

    def test_cylinder_prepared_clock_invocations_use_main_dispatch_helper(self):
        start = self.cylinder.index("static bool cr_invoke_prepared")
        end = self.cylinder.index("static bool cr_prepare_invocation", start)
        helper = self.cylinder[start:end]
        self.assertIn(
            "r_perform_main(invocation, invoke, 0, true)", helper
        )
        self.assertNotIn("remote_call_uses_lab_backend()", helper)


if __name__ == "__main__":
    unittest.main()
