"""Evidence gates for the physical Cyanide CPU assertion experiment."""

from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[2]
PROBE = ROOT / "Cyanide/probes/CNDPhysicalCPUAssertionProbe.m"
SETTINGS = ROOT / "Cyanide/SettingsViewController.m"
DOC = ROOT / "docs/research/physical-cyanide-cpu-assertion-probe.md"


class PhysicalCPUAssertionProbeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.probe = PROBE.read_text(encoding="utf-8")
        cls.settings = SETTINGS.read_text(encoding="utf-8")
        cls.doc = DOC.read_text(encoding="utf-8")

    def section(self, start: str, end: str) -> str:
        return self.probe.split(start, 1)[1].split(end, 1)[0]

    def test_physical_scope_refuses_vm_and_wrong_build(self) -> None:
        scope = self.section(
            "BOOL CNDPhysicalCPUAssertionProbeIsSupported(",
            "BOOL CNDPhysicalCPUAssertionProbeIsRunning(",
        )
        self.assertIn("!cnd_lab_vphone_guest()", scope)
        self.assertIn('CND_CPU_PRODUCT "iPhone17,2"', self.probe)
        self.assertIn('CND_CPU_BUILD "23A341"', self.probe)
        self.assertIn("[product isEqualToString:@CND_CPU_PRODUCT]", scope)
        self.assertIn("[build isEqualToString:@CND_CPU_BUILD]", scope)

    def test_unavailable_optional_kernel_sysctls_do_not_refuse_phone(self) -> None:
        run = self.section("void CNDPhysicalCPUAssertionProbeRun(", "\n}")
        classify = self.section(
            "static void CNDCPUFinishObservation(",
            "static void CNDCPUStartObserving(",
        )
        self.assertIn('CNDCPUSysctlString("kern.uuid")', run)
        self.assertIn('CNDCPUSysctlString(\n                "kern.bootsessionuuid")', run)
        self.assertNotIn('CNDCPUSysctlString("kern.uuid").length', run)
        self.assertNotIn('CNDCPUSysctlString("kern.bootsessionuuid").length', run)
        self.assertNotIn('[observation.report[@"kernelUUID"] length] > 0', classify)
        self.assertNotIn('[observation.report[@"bootSessionUUID"] length] > 0', classify)

    def test_control_and_grant_are_distinct_same_process_experiments(self) -> None:
        run = self.section(
            "void CNDPhysicalCPUAssertionProbeRun(", "\n}",
        )
        classify = self.section(
            "static void CNDCPUFinishObservation(",
            "static void CNDCPUStartObserving(",
        )
        self.assertIn("CNDCPULoadControl()", run)
        self.assertIn('[control[@"cyanidePID"] intValue] != getpid()', run)
        self.assertIn('CNDCPUBootSeconds()', run)
        self.assertIn('CNDCPUProcessNonce()', run)
        self.assertIn("CNDCPUAcquireGrant(getpid())", run)
        self.assertIn("CNDCPULoadControl()", classify)
        self.assertIn('pairs == 0', classify)
        self.assertIn('pairs < 1', classify)
        self.assertIn('elapsed >= CNDCPUBackgroundMinimum', classify)
        self.assertIn('CNDCPUPostGrace', self.probe)
        self.assertIn('CNDCPUObservationEnd', self.probe)

    def test_shared_lifecycle_and_existing_remotecall_are_used(self) -> None:
        action = self.settings.split(
            "static void settings_run_physical_cpu_assertion_probe_action(", 1
        )[1].split("static void settings_run_physical_bluetooth_selector_probe_action(", 1)[0]
        self.assertLess(
            action.index("settings_ensure_krw_for_probe()"),
            action.index("CNDPhysicalCPUAssertionProbeRun("),
        )
        self.assertNotIn("kexploit_opa334(", self.probe + action)
        self.assertNotIn("krw_persistence_recover", self.probe + action)
        acquire = self.section(
            "static NSDictionary<NSString *, id> *CNDCPUAcquireGrant(",
            "static NSDictionary<NSString *, id> *CNDCPUReleaseGrant(",
        )
        self.assertIn('init_remote_call(CND_CPU_SPRINGBOARD, false)', self.probe)
        self.assertIn('do_remote_call_stable(', self.probe)
        self.assertIn('destroy_remote_call()', acquire)
        self.assertIn('snapshot.pid == expectedPID', self.probe)
        self.assertIn('snapshot.procAddr == expectedProc', self.probe)

    def test_grant_is_bounded_and_success_requires_effect_and_cleanup(self) -> None:
        acquire = self.section(
            "static NSDictionary<NSString *, id> *CNDCPUAcquireGrant(",
            "static NSDictionary<NSString *, id> *CNDCPUReleaseGrant(",
        )
        cleanup = self.section(
            "static NSDictionary<NSString *, id> *CNDCPUReleaseGrant(",
            "static void CNDCPUFinishObservation(CNDCPUObservation *observation);",
        )
        classify = self.section(
            "static void CNDCPUFinishObservation(",
            "static void CNDCPUStartObserving(",
        )
        self.assertIn('CNDCPUGrantDuration = 150.0', self.probe)
        self.assertIn('"invalidateAfterInterval:"', acquire)
        self.assertIn('"RBSCPUAccessGrant"', acquire)
        self.assertIn('"acquireWithError:"', acquire)
        self.assertIn('"isValid"', acquire)
        self.assertIn('"assertionAttributesExact"', acquire)
        self.assertIn('"assertionStateAfterAcquire"', acquire)
        self.assertIn('"priorProbeAssertionCleared"', acquire)
        self.assertIn('"invalidateSyncWithError:"', cleanup)
        self.assertIn('"objc_setAssociatedObject"', cleanup)
        self.assertIn('"objc_getAssociatedObject"', cleanup)
        self.assertIn('"assertionInvalidAfterCleanup"', classify)
        self.assertIn('"associationCleared"', classify)
        self.assertIn('"remoteCallCleaned"', classify)
        self.assertIn('"audioObservedDuringWindow"', classify)
        self.assertIn('physical-cyanide-cpu-grant-background-runtime-proved', classify)

    def test_document_states_implemented_boundary(self) -> None:
        self.assertIn("Implemented", self.doc)
        self.assertIn("physical iPhone17,2", self.doc)
        self.assertIn("23A341", self.doc)
        self.assertIn("control", self.doc.lower())
        self.assertIn("cleanup", self.doc.lower())
        self.assertIn("does not", self.doc.lower())


if __name__ == "__main__":
    unittest.main()
