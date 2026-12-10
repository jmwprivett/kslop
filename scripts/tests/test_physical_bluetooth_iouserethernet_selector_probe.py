"""Contract checks for the physical bluetoothd selector-0 lifecycle probe."""

from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[2]
SOURCE_PATH = (
    ROOT / "Cyanide/probes/CNDPhysicalBluetoothIOUserEthernetBrokerProbe.m"
)
HEADER_PATH = (
    ROOT / "Cyanide/probes/CNDPhysicalBluetoothIOUserEthernetSelectorProbe.h"
)
SETTINGS_PATH = ROOT / "Cyanide/SettingsViewController.m"
REMOTE_HEADER_PATH = ROOT / "Cyanide/TaskRop/RemoteCall.h"
DOC_PATH = (
    ROOT / "docs/research/physical-bluetooth-iouserethernet-selector-probe.md"
)


class PhysicalBluetoothIOUserEthernetSelectorProbeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.source = SOURCE_PATH.read_text(encoding="utf-8")
        cls.selector = cls.source[cls.source.index(
            "#pragma mark - Target-resident selector-0 lifecycle probe"
        ):]
        cls.header = HEADER_PATH.read_text(encoding="utf-8")
        cls.settings = SETTINGS_PATH.read_text(encoding="utf-8")
        cls.remote_header = REMOTE_HEADER_PATH.read_text(encoding="utf-8")
        cls.doc = DOC_PATH.read_text(encoding="utf-8")

    def test_probe_has_a_separate_public_entry_point_and_report(self) -> None:
        self.assertIn(
            "CNDPhysicalBluetoothIOUserEthernetSelectorProbeRun(", self.header
        )
        self.assertIn(
            "CNDPhysicalBluetoothIOUserEthernetSelectorProbeIsSupported(",
            self.header,
        )
        self.assertIn(
            "CNDPhysicalBluetoothIOUserEthernetSelectorProbe.json", self.selector
        )
        self.assertIn('@"schemaVersion": @9', self.selector)

    def test_settings_uses_the_shared_krw_owner_before_probe_entry(self) -> None:
        action_start = self.settings.index(
            "static void settings_run_physical_bluetooth_selector_probe_action("
        )
        action_end = self.settings.index(
            "static void settings_run_physical_bluetooth_broker_probe_action(",
            action_start,
        )
        action = self.settings[action_start:action_end]
        lifecycle = action.index("settings_ensure_krw_for_probe()")
        probe = action.index(
            "CNDPhysicalBluetoothIOUserEthernetSelectorProbeRun("
        )
        self.assertLess(lifecycle, probe)
        self.assertNotIn("kexploit_opa334", action)
        self.assertNotIn("krw_persistence_recover", action)

    def test_exact_physical_scope_and_existing_idle_daemon_initializer(self) -> None:
        self.assertIn(
            "CNDPhysicalBluetoothIOUserEthernetBrokerProbeIsSupported(&reason)",
            self.selector,
        )
        self.assertIn(
            "init_remote_call_identity_bootstrap_original_thread_only_with_provoker(",
            self.selector,
        )
        self.assertIn(
            "CNDPhysicalBluetoothBrokerQueueBootstrapProvoker", self.selector
        )
        self.assertIn("selector-post-arm-bootstrap", self.selector)
        self.assertIn("bootstrapLivenessFailure", self.selector)

    def test_target_identity_open_and_validation_precede_selector(self) -> None:
        marker = self.selector.index('"getpid"')
        preflight = self.selector.index(
            "do_remote_call_stable_with_stack_args(", marker
        )
        open_call = self.selector.index('"IOServiceOpen"', preflight)
        connection_service = self.selector.index(
            '"IOConnectGetService"', open_call
        )
        class_check = self.selector.index('"IOObjectConformsTo"', connection_service)
        selector = self.selector.index(
            "do_remote_call_stable_with_stack_args(", class_check
        )
        self.assertLess(marker, open_call)
        self.assertLess(marker, preflight)
        self.assertLess(preflight, open_call)
        self.assertLess(open_call, connection_service)
        self.assertLess(connection_service, class_check)
        self.assertLess(class_check, selector)

    def test_selector_zero_uses_full_ten_argument_contract(self) -> None:
        self.assertIn("CND_REMOTE_CALL_REGISTER_ARGUMENT_COUNT", self.selector)
        self.assertIn("uint64_t stackArguments[2] = {0, 0};", self.selector)
        self.assertIn('"IOConnectCallMethod"', self.selector)
        self.assertIn("registerArguments, stackArguments, 2", self.selector)
        self.assertIn("controllerCookieAddress", self.selector)
        self.assertIn("scalarOutputCountAddress", self.selector)
        self.assertIn("selectorStackArgumentABIVerified", self.selector)
        self.assertIn("stackArgumentPreflightVerified", self.selector)
        self.assertIn("beforeStackArgumentPreflight", self.selector)
        self.assertIn("afterStackArgumentPreflight", self.selector)
        self.assertIn("selectorCallAttempted", self.selector)
        self.assertIn("selectorDispatched", self.selector)
        self.assertIn(
            "afterStackPreflight.stackArgumentCalls + 1", self.selector
        )
        self.assertIn(
            "afterStackPreflight.stackArgumentWordsStaged + 2", self.selector
        )
        self.assertIn("do_remote_call_stable_with_stack_args(", self.remote_header)

    def test_interface_effect_has_unique_identity_and_bounded_poll(self) -> None:
        self.assertIn('#define CND_BT_SELECTOR_PREFIX "c26"', self.selector)
        self.assertIn('@"HardwareAddress": macData', self.selector)
        self.assertIn('@"NamePrefix": @CND_BT_SELECTOR_PREFIX', self.selector)
        self.assertIn("createdInterfaceCandidateCount", self.selector)
        self.assertIn("createdCandidates.count == 1", self.selector)
        self.assertIn("createdInterfaceRegistryID", self.selector)
        self.assertIn("createdInterfaceBSDName", self.selector)
        self.assertIn("createdInterfaceHardwareAddressMatched", self.selector)
        self.assertIn("createdInterfaceHardwareAddressObserved", self.selector)
        self.assertIn(
            "createdInterfaceRegistryIDMatchedControllerCookie", self.selector
        )
        self.assertIn("createdInterfaceIdentityVerified", self.selector)
        self.assertIn("registryIDMatchedControllerCookie", self.selector)
        self.assertIn("interfaceMACCompatible", self.selector)
        self.assertIn(
            "beforeIDs, interfacesAfter, nil", self.selector
        )
        self.assertIn("CND_BT_SELECTOR_CREATE_POLLS", self.selector)

    def test_exact_created_interface_gets_stock_callback_observation_before_consumption(self) -> None:
        identity = self.selector.index("if (!interfaceCreated) goto cleanup;")
        observation = self.selector.index(
            "CNDPhysicalBluetoothSelectorObserveCreatedInterfaceCallback(",
            identity,
        )
        consumption = self.selector.index(
            "CNDPhysicalBluetoothSelectorConsumeStockCallback(", observation
        )
        cleanup = self.selector.index('failureStage = @"cleanup";', consumption)
        self.assertLess(identity, observation)
        self.assertLess(observation, consumption)
        self.assertLess(consumption, cleanup)
        self.assertIn("kexploit_krw_read_checked", self.selector)
        self.assertIn("CNDPhysicalBluetoothSelectorIfnetCheckMultiOffset = 0x2a8", self.selector)
        self.assertIn("CNDPhysicalBluetoothSelectorLegacyIfOutputOffset = 0x238", self.selector)
        self.assertIn("CNDPhysicalBluetoothSelectorStaticEtherCheckMulti", self.selector)
        self.assertIn("CNDPhysicalBluetoothSelectorExpectedBTIC", self.selector)
        self.assertIn("createdInterfaceObservationProcessIdentityExact", self.selector)
        self.assertIn("createdInterfaceObservationCheckMultiLooksPACEncoded", self.selector)
        self.assertIn("createdInterfaceObservationCheckMultiTargetExact", self.selector)
        self.assertIn("createdInterfaceStockCheckMultiObserved", self.selector)
        self.assertIn("createdInterfaceObservationServiceReleased", self.selector)
        self.assertIn(
            "bluetoothIOUserEthernetSelectorZeroStockCallbackLifecycleProved",
            self.selector,
        )
        self.assertNotIn("task_get_ipc_port_kobject(", self.selector)
        self.assertNotIn("kexploit_krw_ready()", self.selector)

    def test_schema_nine_keeps_paired_target_side_stock_callback_discriminator(self) -> None:
        self.assertIn("CNDPhysicalBluetoothSelectorConsumeStockCallback(", self.selector)
        self.assertIn('CND_BT_BROKER_CALL_TIMEOUT_MS, "__error"', self.selector)
        self.assertIn('CND_BT_BROKER_CALL_TIMEOUT_MS, "socket"', self.selector)
        self.assertIn('CND_BT_BROKER_CALL_TIMEOUT_MS, "ioctl"', self.selector)
        self.assertIn('CND_BT_BROKER_CALL_TIMEOUT_MS, "close"', self.selector)
        self.assertIn("SIOCGIFFLAGS", self.selector)
        self.assertIn("IFF_MULTICAST", self.selector)
        self.assertIn("SIOCADDMULTI", self.selector)
        self.assertIn("SIOCDELMULTI", self.selector)
        self.assertIn("EADDRNOTAVAIL", self.selector)
        self.assertIn("ENOENT", self.selector)
        self.assertIn("callbackConsumptionOneBitDifferentialExact", self.selector)
        self.assertIn("callbackConsumptionUnicastBranchExact", self.selector)
        self.assertIn("callbackConsumptionMulticastBranchExact", self.selector)
        self.assertIn("callbackConsumptionMembershipCleanupComplete", self.selector)
        self.assertIn("callbackConsumptionPostObservation", self.selector)
        self.assertIn("callbackConsumptionCheckMultiRawStable", self.selector)
        self.assertIn(
            "bluetoothIOUserEthernetSelectorZeroStockCallbackConsumptionLifecycleProved",
            self.selector,
        )
        self.assertIn(
            "bluetoothIOUserEthernetSelectorZeroStockCallbackConsumptionLifecycleProved",
            self.settings,
        )
        self.assertNotIn("kexploit_krw_write_checked", self.selector)

    def test_schema_nine_waits_only_for_bsd_attachment_enxio(self) -> None:
        helper_start = self.selector.index(
            "static BOOL CNDPhysicalBluetoothSelectorWaitForBSDInterface("
        )
        helper_end = self.selector.index(
            "static BOOL CNDPhysicalBluetoothSelectorConsumeStockCallback(",
            helper_start,
        )
        helper = self.selector[helper_start:helper_end]
        self.assertIn("CND_BT_SELECTOR_BSD_READY_POLLS 40U", self.selector)
        self.assertIn("CND_BT_SELECTOR_BSD_READY_POLL_US 50000U", self.selector)
        ioctl = helper.index("CNDPhysicalBluetoothSelectorRemoteIoctl(")
        retry_gate = helper.index(
            "finalResult == -1 &&\n            finalErrno == ENXIO", ioctl
        )
        delay = helper.index("usleep(CND_BT_SELECTOR_BSD_READY_POLL_US)")
        self.assertLess(ioctl, retry_gate)
        self.assertLess(retry_gate, delay)
        self.assertIn("if (!retryScheduled) break;", helper)
        self.assertIn("callbackConsumptionBSDReadinessAttempts", helper)
        self.assertIn("callbackConsumptionBSDReadinessObservations", helper)
        self.assertIn("callbackConsumptionBSDReadinessReached", helper)
        self.assertIn("callbackConsumptionBSDReadinessBounded", helper)
        self.assertIn(
            "callbackConsumptionBSDReadinessRequestRewrittenEveryAttempt",
            helper,
        )
        self.assertIn(
            "callbackConsumptionBSDReadinessRequestReadbackExactEveryAttempt",
            helper,
        )
        self.assertIn(
            "callbackConsumptionBSDReadinessEveryIoctlReadbackGated",
            helper,
        )
        self.assertIn("callbackConsumptionIfnetLookupJoinExact", helper)
        self.assertIn(
            "callbackConsumptionBSDReadinessOnlyENXIORetried", helper
        )
        self.assertIn(
            "CNDPhysicalBluetoothSelectorCaptureLifecycleSample(", helper
        )
        self.assertIn('stringWithFormat:\n            @"bsd-readiness-attempt-%02u"', helper)
        consumption = self.selector[
            self.selector.index(
                "static BOOL CNDPhysicalBluetoothSelectorConsumeStockCallback("
            ):
            self.selector.index(
                "static BOOL CNDPhysicalBluetoothSelectorAuthorizationGate("
            )
        ]
        self.assertIn("BOOL bsdReadinessExact = flagsBeforeRead", consumption)
        self.assertIn(
            "socketOpened && bsdReadinessExact && multicastFlagBefore",
            consumption,
        )

    def test_readiness_precedes_trigger_and_post_trigger_flags_are_not_retried(self) -> None:
        consumption_start = self.selector.index(
            "static BOOL CNDPhysicalBluetoothSelectorConsumeStockCallback("
        )
        consumption_end = self.selector.index(
            "static BOOL CNDPhysicalBluetoothSelectorAuthorizationGate(",
            consumption_start,
        )
        consumption = self.selector[consumption_start:consumption_end]
        readiness = consumption.index(
            "CNDPhysicalBluetoothSelectorWaitForBSDInterface("
        )
        trigger = consumption.index(
            'report[@"callbackTriggerAttempted"] = @YES', readiness
        )
        post_flags = consumption.index(
            '@"callbackConsumptionFlagsAfter"', trigger
        )
        self.assertLess(readiness, trigger)
        self.assertLess(trigger, post_flags)
        self.assertIn(
            "BOOL flagsReset = unicastAddAttempted && socketOpened",
            consumption,
        )
        self.assertEqual(
            consumption.count(
                "CNDPhysicalBluetoothSelectorWaitForBSDInterface("
            ),
            1,
        )

    def test_schema_nine_has_exact_read_only_lifecycle_chain(self) -> None:
        self.assertIn(
            "CNDPhysicalBluetoothSelectorIOServiceStateOffset = 0x48",
            self.selector,
        )
        self.assertIn(
            "CNDPhysicalBluetoothSelectorUserClientControllerOffset = 0xe0",
            self.selector,
        )
        self.assertIn(
            "CNDPhysicalBluetoothSelectorControllerInterfaceOffset = 0x120",
            self.selector,
        )
        self.assertIn(
            "CNDPhysicalBluetoothSelectorInterfaceNetworkStateOffset = 0xd8",
            self.selector,
        )
        self.assertIn(
            "CNDPhysicalBluetoothSelectorIfnetReferenceFlagsOffset = 0x78",
            self.selector,
        )
        for vtable in (
            "CNDPhysicalBluetoothSelectorStaticIOMachPortVtable",
            "CNDPhysicalBluetoothSelectorStaticUserClientVtable",
            "CNDPhysicalBluetoothSelectorStaticControllerVtable",
            "CNDPhysicalBluetoothSelectorStaticInterfaceVtable",
        ):
            self.assertIn(vtable, self.selector)
        self.assertIn('sample[@"userClientInactive"]', self.selector)
        self.assertIn('sample[@"controllerInactive"]', self.selector)
        self.assertIn('sample[@"interfaceInactive"]', self.selector)
        self.assertIn('sample[@"interfaceNetworkInactive"]', self.selector)
        self.assertIn('sample[@"ifnetAttached"]', self.selector)
        self.assertIn('sample[@"ifnetDetaching"]', self.selector)
        self.assertIn('sample[@"ifnetReady"]', self.selector)
        self.assertIn('@"post-selector"', self.selector)
        self.assertIn('@"post-interface-observation"', self.selector)
        self.assertIn('@"pre-connection-close"', self.selector)
        self.assertIn('sample[@"readOnly"] = @YES', self.selector)
        self.assertNotIn("kexploit_krw_write_checked", self.selector)

    def test_schema_nine_joins_ifnet_identity_to_the_bounded_head_walk(self) -> None:
        self.assertIn(
            "CNDPhysicalBluetoothSelectorIfnetNameOffset = 0x18",
            self.selector,
        )
        self.assertIn(
            "CNDPhysicalBluetoothSelectorIfnetXNameOffset = 0x20",
            self.selector,
        )
        self.assertIn(
            "CNDPhysicalBluetoothSelectorIfnetLinkNextOffset = 0x38",
            self.selector,
        )
        self.assertIn(
            "CNDPhysicalBluetoothSelectorIfnetIndexOffset = 0xb8",
            self.selector,
        )
        self.assertIn(
            "CNDPhysicalBluetoothSelectorIfnetUnitOffset = 0xba",
            self.selector,
        )
        self.assertIn(
            "CNDPhysicalBluetoothSelectorStaticIfnetHead",
            self.selector,
        )
        self.assertIn("CND_BT_SELECTOR_IFNET_LIST_LIMIT 256U", self.selector)
        self.assertIn("ifnetListTargetMatchCount", self.selector)
        self.assertIn("ifnetListTraversalEndedAtNull", self.selector)
        self.assertIn('result[@"ifnetListAtomicSnapshot"] = @NO', self.selector)
        self.assertIn("ifXNameMatchesExpectedBSDName", self.selector)
        self.assertIn("ifNameUnitMatchesExpectedBSDName", self.selector)

    def test_every_remote_ioctl_rewrites_and_reads_back_the_exact_ifreq(self) -> None:
        helper_start = self.selector.index(
            "static BOOL CNDPhysicalBluetoothSelectorRemoteIoctl("
        )
        helper_end = self.selector.index(
            "static BOOL CNDPhysicalBluetoothSelectorWaitForBSDInterface(",
            helper_start,
        )
        helper = self.selector[helper_start:helper_end]
        rewrite = helper.index("remote_write(\n        requestAddress, pristineRequest")
        readback = helper.index("remote_read(\n        requestAddress", rewrite)
        exact = helper.index("requestBytesExact", readback)
        gate = helper.index("if (!requestValidationPassed)", exact)
        call = helper.index('do_remote_call_stable(\n        CND_BT_BROKER_CALL_TIMEOUT_MS, "ioctl"', gate)
        self.assertLess(rewrite, readback)
        self.assertLess(readback, exact)
        self.assertLess(exact, gate)
        self.assertLess(gate, call)
        self.assertIn("RequestReadbackName", helper)
        self.assertIn("RequestReadbackHex", helper)
        self.assertIn("RequestValidationPassed", helper)

    def test_lifecycle_transition_requires_prior_attached_sample(self) -> None:
        summary_start = self.selector.index(
            "CNDPhysicalBluetoothSelectorSummarizeLifecycleTimeline("
        )
        summary_end = self.selector.index(
            "static io_service_t CNDPhysicalBluetoothSelectorCopyExactInterfaceService(",
            summary_start,
        )
        summary = self.selector[summary_start:summary_end]
        attached = summary.index("attachedObserved = YES")
        transition_gate = summary.index(
            "if (!hadPriorAttachedSample || transitionObserved || !exact"
        )
        transition = summary.index("transitionObserved = YES", transition_gate)
        self.assertLess(attached, transition_gate)
        self.assertLess(transition_gate, transition)
        self.assertIn("user-client-inactive", summary)
        self.assertIn("controller-inactive", summary)
        self.assertIn("interface-ioservice-inactive", summary)
        self.assertIn("interface-network-stack-inactive", summary)
        self.assertIn("ifnet-detaching", summary)

    def test_cleanup_closes_connection_then_proves_exact_removal(self) -> None:
        cleanup = self.selector[self.selector.index("cleanup: {"):]
        release = cleanup.index('"IOObjectRelease"')
        close = cleanup.index('"IOServiceClose"')
        removal = cleanup.index("CNDPhysicalBluetoothSelectorRegistryIDs")
        unmap = cleanup.index('"munmap"')
        destroy = cleanup.index("destroy_remote_call()")
        self.assertLess(release, close)
        self.assertLess(close, removal)
        self.assertLess(removal, unmap)
        self.assertLess(unmap, destroy)
        self.assertIn("remainingCandidates.count == 0", cleanup)
        self.assertIn("interfaceRemovalVerified = !selectorDispatched", cleanup)
        self.assertIn("interfaceCleanupVerified", cleanup)
        self.assertIn("cleanupComplete", cleanup)

    def test_probe_does_not_expand_into_adjacent_capabilities(self) -> None:
        for forbidden in (
            "remote_call_transfer_send_right_to_target(",
            "remote_call_deallocate_target_send_right(",
            "kexploit_opa334(",
            "kcall1(",
            "IOConnectCallScalarMethod",
            "ioctl(",
            "kwrite",
            "mprotect",
            "PROT_EXEC",
        ):
            self.assertNotIn(forbidden, self.selector)
        self.assertIn('@"callbackTriggerAttempted": @NO', self.selector)
        self.assertIn('@"callbackFieldWriteAttempted": @NO', self.selector)
        self.assertIn('@"callbackInvocationAttempted": @NO', self.selector)
        self.assertIn('@"callbackConsumptionKernelWriteAttempted"] = @NO', self.selector)
        self.assertIn('@"callbackConsumptionCallbackFieldWriteAttempted"] = @NO', self.selector)
        self.assertIn('@"newExecutableMappingUsed": @NO', self.selector)

    def test_baseline_schema_five_probe_remains_selector_free(self) -> None:
        baseline_end = self.source.index(
            "#pragma mark - Target-resident selector-0 lifecycle probe"
        )
        baseline = self.source[:baseline_end]
        self.assertIn('@"schemaVersion": @5', baseline)
        self.assertIn('@"externalMethodSelectorInvoked": @NO', baseline)
        self.assertNotIn("do_remote_call_stable_with_stack_args(", baseline)

    def test_documentation_keeps_schema_nine_implemented_separate_from_physical_proof(self) -> None:
        self.assertIn("schema-5 selector lifecycle", self.doc)
        self.assertIn("schema-3 physical run passed that preflight", self.doc)
        self.assertIn("Schema 8", self.doc)
        self.assertIn("Schema 9", self.doc)
        self.assertIn("schema-6 physical-negative", self.doc)
        self.assertIn("ENXIO", self.doc)
        self.assertIn("implemented", self.doc)
        self.assertIn("selector was not dispatched", self.doc)
        self.assertIn("a signer oracle", self.doc)
        self.assertIn("ifnet + 0x2a8", self.doc)
        self.assertIn("unfinished", self.doc)


if __name__ == "__main__":
    unittest.main()
