from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[2]
SOURCE = (
    ROOT
    / "Cyanide/probes/CNDPhysicalBluetoothIOUserEthernetBrokerProbe.m"
)
HEADER = (
    ROOT
    / "Cyanide/probes/CNDPhysicalBluetoothIOUserEthernetBrokerProbe.h"
)
SETTINGS = ROOT / "Cyanide/SettingsViewController.m"
INFO_PLIST = ROOT / "Cyanide/Info.plist"
REMOTE_CALL_H = ROOT / "Cyanide/TaskRop/RemoteCall.h"
REMOTE_CALL_M = ROOT / "Cyanide/TaskRop/RemoteCall.m"


class PhysicalBluetoothIOUserEthernetBrokerProbeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.full_source = SOURCE.read_text()
        cls.source = cls.full_source.split(
            "#pragma mark - Target-resident selector-0 lifecycle probe", 1
        )[0]
        cls.header = HEADER.read_text()
        cls.settings = SETTINGS.read_text()
        cls.info_plist = INFO_PLIST.read_text()
        cls.remote_h = REMOTE_CALL_H.read_text()
        cls.remote_m = REMOTE_CALL_M.read_text()

    def test_probe_is_exact_physical_build_only(self):
        self.assertIn('#define CND_BT_BROKER_PRODUCT "iPhone17,2"', self.source)
        self.assertIn('#define CND_BT_BROKER_BUILD "23A341"', self.source)
        self.assertIn("!cnd_lab_vphone_guest()", self.source)
        self.assertIn("refused-unsupported-environment", self.source)

    def test_shared_action_owner_prepares_krw(self):
        action_start = self.settings.index(
            "static void settings_run_physical_bluetooth_broker_probe_action")
        action_end = self.settings.index(
            "- (void)runProbeRow:", action_start)
        action = self.settings[action_start:action_end]
        self.assertIn("settings_ensure_krw_for_probe()", action)
        self.assertIn("shared-tweak-lifecycle", action)
        self.assertIn(
            "CNDPhysicalBluetoothIOUserEthernetBrokerProbeRun(", action
        )

    def test_probe_does_not_fork_krw_lifecycle(self):
        forbidden = (
            "kexploit_krw_ready(",
            "kexploit_opa334(",
            "krw_persistence_recover",
            "krw_persistence_has_saved_recovery",
            "settings_ensure_krw_for_probe",
        )
        for token in forbidden:
            self.assertNotIn(token, self.source)

    def test_probe_uses_shared_identity_remotecall_without_task_control_transfer(self):
        self.assertIn(
            "init_remote_call_identity_bootstrap_original_thread_only_with_provoker(",
            self.source,
        )
        self.assertNotIn("remote_call_transfer_send_right_to_target(", self.source)
        self.assertNotIn("remote_call_deallocate_target_send_right(", self.source)
        self.assertIn("remote_call_copy_debug_snapshot", self.source)
        self.assertIn("destroy_remote_call()", self.source)

        # The idle-daemon extension is generic shared infrastructure. The old
        # identity entry point remains a no-provoker wrapper and the probe does
        # not introduce a bluetoothd-specific transport.
        self.assertIn(
            "typedef void (*RemoteCallBootstrapProvokerFunction)(void *context)",
            self.remote_h,
        )
        self.assertIn(
            "init_remote_call_identity_bootstrap_original_thread_only_with_provoker",
            self.remote_h,
        )
        self.assertIn(
            "process, firstExceptionTimeoutMS, NULL, NULL", self.remote_m
        )
        self.assertIn(
            "bootstrapProvokerFunction(bootstrapProvokerContext)",
            self.remote_m,
        )
        self.assertIn(
            "process, false, 1, bootstrapProvoker", self.remote_m
        )
        # The generic transfer API remains shared infrastructure; this probe
        # deliberately avoids it because the retained identity task port was
        # rejected for task-control IPC-space mutation.
        self.assertIn("remote_call_transfer_send_right_to_target", self.remote_h)
        self.assertIn("bool remote_call_transfer_send_right_to_target(", self.remote_m)

    def test_idle_daemon_wake_is_post_arm_async_corebluetooth_state_only(self):
        for token in (
            "#import <CoreBluetooth/CoreBluetooth.h>",
            "CNDPhysicalBluetoothBrokerQueueBootstrapProvoker",
            "dispatch_async(_queue",
            "CBCentralManager *manager = [[CBCentralManager alloc]",
            "initWithDelegate:self",
            "centralManagerDidUpdateState:",
            "CBCentralManagerOptionShowPowerAlertKey: @NO",
            '"coreBluetoothStateHandshakeRequested": @YES',
            '"scanRequested": @NO',
            '"peripheralConnectionRequested": @NO',
            '"pairingRequested": @NO',
            '"radioToggleRequested": @NO',
            '"persistentMutationRequested": @NO',
        ):
            self.assertIn(token, self.source)
        for forbidden in (
            "scanForPeripherals",
            "connectPeripheral",
            "cancelPeripheralConnection",
            "setPowered",
            "xpc_connection_create_mach_service",
            "xpc_connection_send_message_with_reply",
            "CyanideBootstrapProbe",
        ):
            self.assertNotIn(forbidden, self.source)

        queue_method = self.source.index("- (void)queueStateHandshake")
        queued_work = self.source.index("dispatch_async(_queue", queue_method)
        manager_create = self.source.index(
            "CBCentralManager *manager = [[CBCentralManager alloc]", queued_work
        )
        self.assertLess(queued_work, manager_create)

    def test_bluetooth_authorization_is_a_separate_fail_closed_run(self):
        preflight = self.source.index(
            "authorizationBefore == CBManagerAuthorizationNotDetermined"
        )
        remote_call = self.source.index(
            "init_remote_call_identity_bootstrap_original_thread_only_with_provoker("
        )
        self.assertLess(preflight, remote_call)
        for token in (
            'initWithPhase:@"authorization-preflight"',
            'failureStage"] = @"bluetooth-authorization"',
            "refused-bluetooth-authorization-established-rerun",
            "refused-bluetooth-authorization-denied",
            "refused-bluetooth-authorization-timeout",
            'initWithPhase:@"post-arm-bootstrap"',
            "bootstrapCoreBluetoothStateCallbackObserved",
            "bootstrapServicePathReachedWithoutSelectedThreadTrap",
        ):
            self.assertIn(token, self.source)
        self.assertIn("NSBluetoothAlwaysUsageDescription", self.info_plist)
        self.assertIn("without scanning for or connecting", self.info_plist)

    def test_bootstrap_liveness_failure_is_preserved_exactly(self):
        for token in (
            "identityReceiveAttempted",
            "identityReceiveResult",
            "firstExceptionTimeoutArmedThreadCount",
            "firstExceptionTimeoutLiveThreadCount",
            "firstExceptionTimeoutGuardSetThreadCount",
        ):
            self.assertIn(token, self.remote_h)
            self.assertIn(token, self.source)
        self.assertIn("MACH_RCV_TIMED_OUT", self.source)
        self.assertIn(
            'failureStage = @"identity-bootstrap-liveness"', self.source
        )
        self.assertIn(
            '@"failed-remotecall-bootstrap-liveness"', self.source
        )
        self.assertIn('report[@"bootstrapProvoker"]', self.source)

    def test_open_occurs_inside_bluetoothd(self):
        self.assertIn('#define CND_BT_BROKER_PROCESS "bluetoothd"', self.source)
        self.assertIn(
            '#define CND_BT_BROKER_SERVICE "IOUserEthernetResource"',
            self.source,
        )
        for symbol in (
            '"IOServiceMatching"',
            '"IOServiceGetMatchingService"',
            '"IOServiceOpen"',
            '"mach_task_self_"',
        ):
            self.assertIn(symbol, self.source)
        self.assertIn("remoteTaskSelf", self.source)
        self.assertIn("connectionOutAddress", self.source)

    def test_remote_scratch_is_prefaulted_before_host_write(self):
        allocation = self.source.index("remoteScratch = do_remote_call_stable(")
        prefault = self.source.index('"memset"', allocation)
        host_write = self.source.index(
            "BOOL scratchPrepared = remote_write(", prefault
        )
        self.assertLess(allocation, prefault)
        self.assertLess(prefault, host_write)
        for token in (
            'report[@"remoteScratchPrefaultLength"]',
            'report[@"remoteScratchPrefaultResult"]',
            'report[@"remoteScratchPrefaulted"]',
            'failureStage = @"remote-scratch-prefault"',
            "remoteScratchPrefaultResult == remoteScratch",
        ):
            self.assertIn(token, self.source)

    def test_connection_remains_in_target_without_mach_export(self):
        for token in (
            '"connectionExportAttempted": @NO',
            '"targetTaskControlRequired": @NO',
            '"targetResidentValidationOnly": @YES',
            "connectionServiceOutAddress",
            "registryIDOutAddress",
            "targetConnectionService",
        ):
            self.assertIn(token, self.source)
        for forbidden in (
            "MACH_MSGH_BITS_COMPLEX",
            "MACH_MSG_PORT_DESCRIPTOR",
            "MACH_MSG_TYPE_COPY_SEND",
            '"mach_msg"',
            "MACH_RCV_MSG | MACH_RCV_TIMEOUT",
            "localMailbox",
            "targetMailbox",
            "receivedDescriptorValidated",
        ):
            self.assertNotIn(forbidden, self.source)

    def test_target_resident_validation_is_bounded_and_selector_free(self):
        for symbol in (
            '"IOConnectGetService"',
            '"IOObjectConformsTo"',
            '"IORegistryEntryGetRegistryEntryID"',
        ):
            self.assertIn(symbol, self.source)
        for direct_call in (
            "IOConnectGetService(",
            "IOObjectConformsTo(",
            "IORegistryEntryGetRegistryEntryID(",
        ):
            self.assertNotIn(direct_call, self.source)
        self.assertIn("remote_read64(registryIDOutAddress)", self.source)
        self.assertIn('report[@"afterTargetValidation"]', self.source)
        self.assertIn('report[@"targetConnectionValidated"]', self.source)
        self.assertIn('"externalMethodSelectorInvoked": @NO', self.source)
        self.assertNotIn("IOConnectCallMethod(", self.source)
        self.assertNotIn("CNDPhysicalKCall1Probe", self.source)

    def test_report_preserves_capability_boundary(self):
        required = (
            '"schemaVersion": @5',
            '"evidenceClass": @"implemented"',
            '"kernelCallUsed": @NO',
            '"kcall1Used": @NO',
            '"providerUsed": @NO',
            '"newExecutableMappingUsed": @NO',
            '"targetResidentBrokerEffectProved"',
            '"cleanupComplete"',
            '"bluetoothIOUserEthernetTargetResidentBrokerProved"',
            '"physical-bluetooth-iouserethernet-target-resident-broker-proved"',
        )
        for token in required:
            self.assertIn(token, self.source)

    def test_cleanup_covers_every_owned_right_and_session(self):
        for token in (
            '"IOServiceClose"',
            '"IOObjectRelease"',
            'report[@"targetConnectionServiceReleaseResult"]',
            'report[@"remoteConnectionCloseResult"]',
            'report[@"remoteServiceReleaseResult"]',
            '"munmap"',
            "destroy_remote_call()",
            '"remoteSessionClosed"',
        ):
            self.assertIn(token, self.source)
        cleanup = self.source.index("cleanup: {")
        target_service_release = self.source.index(
            "targetConnectionServiceRelease", cleanup
        )
        connection_close = self.source.index("remoteConnectionClose", cleanup)
        matching_service_release = self.source.index("remoteServiceRelease", cleanup)
        scratch_unmap = self.source.index("remoteScratchUnmap", cleanup)
        session_destroy = self.source.index("destroy_remote_call()", cleanup)
        self.assertLess(target_service_release, connection_close)
        self.assertLess(connection_close, matching_service_release)
        self.assertLess(matching_service_release, scratch_unmap)
        self.assertLess(scratch_unmap, session_destroy)

    def test_settings_exposes_bounded_probe_row(self):
        self.assertIn(
            '#import "probes/CNDPhysicalBluetoothIOUserEthernetBrokerProbe.h"',
            self.settings,
        )
        self.assertIn("case 43:", self.settings)
        self.assertIn("Probe bluetoothd IOUserEthernet Broker", self.settings)
        self.assertIn("settings_root_probe_underlying_row", self.settings)
        self.assertIn("failure-stage=%s", self.settings)
        self.assertIn('@"not-reached"', self.settings)
        self.assertIn("target-resident open + validation", self.settings)

    def test_public_header_states_narrow_claim(self):
        self.assertIn(
            "CNDPhysicalBluetoothIOUserEthernetBrokerProbeRun", self.header
        )
        self.assertIn("post-arm", self.header)
        self.assertIn("requests no scan", self.header)
        self.assertIn("first run that establishes", self.header)
        self.assertIn("does not require a", self.header)
        self.assertIn("export the connection", self.header)
        self.assertIn("No external-method", self.header)
        self.assertIn("selector or kernel call runs", self.header)


if __name__ == "__main__":
    unittest.main()
