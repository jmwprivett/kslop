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
        self.assertIn('@"schemaVersion": @11', self.selector)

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
        self.assertNotIn("SIOCADDMULTI", action)
        self.assertNotIn("bsd-ready-attempts", action)
        self.assertNotIn("callbackConsumptionUnicastAddResult", action)
        self.assertIn("source-restore=%s/%s", action)
        self.assertIn("callbackConsumptionIndexControlResult", action)
        self.assertIn("callbackConsumptionIndexMulticastResult", action)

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

    def test_exact_created_interface_gets_chosen_callback_observation_before_consumption(self) -> None:
        identity = self.selector.index("if (!interfaceCreated) goto cleanup;")
        observation = self.selector.index(
            "CNDPhysicalBluetoothSelectorObserveCreatedInterfaceCallback(",
            identity,
        )
        consumption = self.selector.index(
            "CNDPhysicalBluetoothSelectorConsumeChosenCallback(", observation
        )
        cleanup = self.selector.index('failureStage = @"cleanup";', consumption)
        self.assertLess(identity, observation)
        self.assertLess(observation, consumption)
        self.assertLess(consumption, cleanup)
        self.assertIn("kexploit_krw_read_checked", self.selector)
        self.assertIn("CNDPhysicalBluetoothSelectorIfnetCheckMultiOffset = 0x2a8", self.selector)
        self.assertIn("CNDPhysicalBluetoothSelectorLegacyIfOutputOffset = 0x238", self.selector)
        self.assertIn("CNDPhysicalBluetoothSelectorStaticENOEXECReturn", self.selector)
        self.assertIn("CNDPhysicalBluetoothSelectorExpectedBTIC", self.selector)
        self.assertIn("createdInterfaceObservationProcessIdentityExact", self.selector)
        self.assertIn("createdInterfaceObservationCheckMultiLooksPACEncoded", self.selector)
        self.assertIn("createdInterfaceObservationCheckMultiTargetExact", self.selector)
        self.assertIn("createdInterfaceExpectedCheckMultiObserved", self.selector)
        self.assertIn("createdInterfaceObservationServiceReleased", self.selector)
        self.assertIn(
            "bluetoothIOUserEthernetSelectorZeroChosenPCCallbackLifecycleProved",
            self.selector,
        )
        self.assertNotIn("task_get_ipc_port_kobject(", self.selector)
        self.assertNotIn("kexploit_krw_ready()", self.selector)

    def test_schema_eleven_uses_the_index_native_chosen_callback_discriminator(self) -> None:
        self.assertIn("CNDPhysicalBluetoothSelectorConsumeChosenCallback(", self.selector)
        self.assertIn('CND_BT_BROKER_CALL_TIMEOUT_MS, "__error"', self.selector)
        self.assertIn('CND_BT_BROKER_CALL_TIMEOUT_MS, "socket"', self.selector)
        self.assertIn('CND_BT_BROKER_CALL_TIMEOUT_MS, "setsockopt"', self.selector)
        self.assertIn('CND_BT_BROKER_CALL_TIMEOUT_MS, "close"', self.selector)
        self.assertIn("MCAST_JOIN_GROUP", self.selector)
        self.assertIn("MCAST_LEAVE_GROUP", self.selector)
        self.assertIn("IPPROTO_IP", self.selector)
        self.assertIn("IFF_MULTICAST", self.selector)
        self.assertIn("ENOEXEC", self.selector)
        self.assertIn("EINVAL", self.selector)
        self.assertIn("EADDRNOTAVAIL", self.selector)
        self.assertIn("callbackConsumptionOneBitDifferentialExact", self.selector)
        self.assertIn("callbackConsumptionIndexControlBranchExact", self.selector)
        self.assertIn(
            "callbackConsumptionIndexNativeCallbackResultExact", self.selector
        )
        self.assertIn("callbackConsumptionMembershipCleanupComplete", self.selector)
        self.assertIn("callbackConsumptionPostObservation", self.selector)
        self.assertIn("callbackConsumptionCheckMultiRawStable", self.selector)
        self.assertIn("callbackConsumptionNameBasedIoctlAttempted", self.selector)
        self.assertIn("callbackConsumptionPFInetBucketEmptyBefore", self.selector)
        self.assertIn(
            "bluetoothIOUserEthernetSelectorZeroChosenPCCallbackConsumptionLifecycleProved",
            self.selector,
        )
        self.assertIn(
            "bluetoothIOUserEthernetSelectorZeroChosenPCCallbackConsumptionLifecycleProved",
            self.settings,
        )
        self.assertNotIn("kexploit_krw_write_checked", self.selector)

    def test_schema_eleven_pins_the_producer_and_existing_enoexec_entry(self) -> None:
        for token in (
            "CNDPhysicalBluetoothSelectorStaticCheckMultiGOT",
            "CNDPhysicalBluetoothSelectorStaticInitIfnetParams",
            "CNDPhysicalBluetoothSelectorStaticCheckMultiProducer",
            "CNDPhysicalBluetoothSelectorStaticENOEXECReturn",
            "UINT32_C(0xd0feced0)",
            "UINT32_C(0xf9401210)",
            "UINT32_C(0xd29c9fd1)",
            "UINT32_C(0xdac10230)",
            "UINT32_C(0xf9002670)",
            "UINT32_C(0xd503245f)",
            "UINT32_C(0x52800100)",
            "UINT32_C(0xd65f03c0)",
            '@"callbackSourceProducerDiscriminator"] = @"0xe4fe"',
        ):
            self.assertIn(token, self.selector)

    def test_source_mutation_preserves_and_restores_the_full_region_before_observation(self) -> None:
        prepare = self.selector.index(
            "CNDPhysicalBluetoothSelectorPrepareChosenCallbackCanary("
        )
        arm = self.selector.index(
            "CNDPhysicalBluetoothSelectorArmChosenCallbackCanary(", prepare
        )
        write = self.selector.index(
            "kexploit_early_kwrite32bytes_checked(", arm
        )
        restore = self.selector.index(
            "CNDPhysicalBluetoothSelectorRestoreChosenCallbackCanary(", write
        )
        self.assertLess(prepare, arm)
        self.assertLess(arm, write)
        self.assertLess(write, restore)
        self.assertIn("uint8_t originalRegion[EARLY_KRW_LENGTH]", self.selector)
        self.assertIn("uint8_t armedRegion[EARLY_KRW_LENGTH]", self.selector)
        self.assertIn("memcmp(\n        observed, canary->originalRegion", self.selector)

        call = self.selector.index(
            'CND_BT_BROKER_CALL_TIMEOUT_MS, "IOConnectCallMethod"'
        )
        immediate = self.selector.index('@"Immediate"', call)
        cookie = self.selector.index("remote_read64(controllerCookieAddress)", call)
        registry_poll = self.selector.index(
            "CNDPhysicalBluetoothSelectorInterfaces();", cookie
        )
        observation = self.selector.index(
            "CNDPhysicalBluetoothSelectorObserveCreatedInterfaceCallback(",
            registry_poll,
        )
        self.assertLess(call, immediate)
        self.assertLess(immediate, cookie)
        self.assertLess(cookie, registry_poll)
        self.assertLess(registry_poll, observation)
        self.assertIn("callbackSourceRestoredBeforeCallbackTrigger", self.selector)

    def test_cleanup_retries_and_requires_exact_source_restoration(self) -> None:
        helper = self.selector[
            self.selector.index(
                "static BOOL CNDPhysicalBluetoothSelectorRestoreChosenCallbackCanary("
            ):
            self.selector.index(
                "static uint64_t CNDPhysicalBluetoothSelectorDecodeSMRPointer("
            )
        ]
        self.assertIn("attempt < 3", helper)
        self.assertIn("canary->originalRegion", helper)
        cleanup = self.selector[self.selector.index("cleanup: {"):]
        final = cleanup.index('@"Final"')
        remote_release = cleanup.index('"IOObjectRelease"')
        self.assertLess(final, remote_release)
        self.assertIn("callbackSourceCleanupComplete &&", cleanup)
        self.assertIn("callbackSourceFinalRestored", cleanup)

    def test_schema_eleven_withdraws_name_poll_and_requires_parser_mismatch(self) -> None:
        consumption = self.selector[
            self.selector.index(
                "static BOOL CNDPhysicalBluetoothSelectorConsumeChosenCallback("
            ):
            self.selector.index(
                "static BOOL CNDPhysicalBluetoothSelectorAuthorizationGate("
            )
        ]
        active = consumption[:consumption.index("#if 0")]
        self.assertIn("CNDPhysicalBluetoothSelectorParseIfunitName", self.selector)
        self.assertIn("ifunitParserAmbiguous", self.selector)
        self.assertIn("nameBasedIfreqAddressable", self.selector)
        self.assertIn("parserAmbiguous &&", active)
        self.assertIn("!nameBasedAddressable", active)
        self.assertIn("pfInetBucketEmptyBefore", active)
        self.assertNotIn("CNDPhysicalBluetoothSelectorWaitForBSDInterface(", active)
        self.assertNotIn("SIOCGIFFLAGS", active)
        self.assertNotIn("SIOCADDMULTI", active)

    def test_index_identity_and_control_precede_the_callback_trigger(self) -> None:
        consumption_start = self.selector.index(
            "static BOOL CNDPhysicalBluetoothSelectorConsumeChosenCallback("
        )
        consumption_end = self.selector.index(
            "static BOOL CNDPhysicalBluetoothSelectorAuthorizationGate(",
            consumption_start,
        )
        consumption = self.selector[consumption_start:consumption_end]
        active = consumption[:consumption.index("#if 0")]
        pre_join = active.index('@"before-index-native-trigger"')
        control = active.index("callbackConsumptionIndexControlBranchExact")
        trigger = active.index("callbackTriggerAttempted", control)
        multicast = active.index("MCAST_JOIN_GROUP", trigger)
        post_join = active.index('@"after-index-native-trigger"', multicast)
        self.assertLess(pre_join, control)
        self.assertLess(control, trigger)
        self.assertLess(trigger, multicast)
        self.assertLess(multicast, post_join)
        self.assertIn("callbackConsumptionIndexIdentityStable", active)

    def test_schema_eleven_has_exact_read_only_lifecycle_chain(self) -> None:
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
        self.assertIn('@"pre-index-native-trigger"', self.selector)
        self.assertIn('@"post-index-native-trigger"', self.selector)
        self.assertIn('@"pre-connection-close"', self.selector)
        self.assertIn('sample[@"readOnly"] = @YES', self.selector)
        self.assertIn('sample[@"readOnly"] = @YES', self.selector)

    def test_schema_eleven_joins_ifnet_identity_parser_and_protocol_bucket(self) -> None:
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
            "CNDPhysicalBluetoothSelectorIfnetFlagsOffset = 0xbe",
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
        self.assertIn("ifunitParsedStem", self.selector)
        self.assertIn("ifunitParsedUnit", self.selector)
        self.assertIn("ifunitParserAmbiguous", self.selector)
        self.assertIn("pfInetProtocolBucketEmpty", self.selector)

    def test_every_remote_setsockopt_rewrites_and_reads_back_the_request(self) -> None:
        helper_start = self.selector.index(
            "static BOOL CNDPhysicalBluetoothSelectorRemoteSetSockOpt("
        )
        helper_end = self.selector.index(
            "static BOOL CNDPhysicalBluetoothSelectorConsumeChosenCallback(",
            helper_start,
        )
        helper = self.selector[helper_start:helper_end]
        rewrite = helper.index("remote_write(\n        requestAddress, pristineRequest")
        readback = helper.index("remote_read(\n        requestAddress", rewrite)
        exact = helper.index("requestBytesExact", readback)
        gate = helper.index(
            "if (!requestWritten || !requestRead || !requestBytesExact)", exact
        )
        call = helper.index(
            'do_remote_call_stable(\n        CND_BT_BROKER_CALL_TIMEOUT_MS, "setsockopt"',
            gate,
        )
        self.assertLess(rewrite, readback)
        self.assertLess(readback, exact)
        self.assertLess(exact, gate)
        self.assertLess(gate, call)
        self.assertIn("RequestReadbackHex", helper)
        self.assertIn("RequestValidationPassed", helper)
        self.assertIn("RequestLength", helper)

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
        self.assertIn("interfaceRemovalVerified = !selectorCallAttempted", cleanup)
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
            "early_kwrite64(",
            "kwrite64(",
            "mprotect",
            "PROT_EXEC",
        ):
            self.assertNotIn(forbidden, self.selector)
        self.assertIn('@"callbackTriggerAttempted": @NO', self.selector)
        self.assertIn('@"callbackFieldWriteAttempted": @NO', self.selector)
        self.assertIn('@"callbackInvocationAttempted": @NO', self.selector)
        self.assertIn('@"kernelWriteUsedDirectlyByProbe": @YES', self.selector)
        self.assertIn("kexploit_early_kwrite32bytes_checked", self.selector)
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

    def test_documentation_keeps_schema_eleven_implemented_separate_from_physical_proof(self) -> None:
        self.assertIn("schema-5 broker result is physical-proved", self.doc)
        self.assertIn("schema-3 physical run passed that preflight", self.doc)
        self.assertIn("schema-8 physical-negative", self.doc)
        self.assertIn("Schema 9", self.doc)
        self.assertIn("Schema 10", self.doc)
        self.assertIn("Schema 11", self.doc)
        self.assertIn("schema-6 physical-negative", self.doc)
        self.assertIn("ENXIO", self.doc)
        self.assertIn("implemented", self.doc)
        self.assertIn("schema-10", self.doc)
        self.assertIn("chosen-PC", self.doc)
        self.assertIn("+0x2a8", self.doc)
        self.assertIn("unfinished", self.doc)


if __name__ == "__main__":
    unittest.main()
