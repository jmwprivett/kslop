"""Contract checks for the physical bluetoothd selector-0 lifecycle probe."""

from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[2]
SOURCE_PATH = ROOT / "Cyanide/probes/CNDPhysicalBluetoothIOUserEthernetBrokerProbe.m"
HEADER_PATH = ROOT / "Cyanide/probes/CNDPhysicalBluetoothIOUserEthernetSelectorProbe.h"
SETTINGS_PATH = ROOT / "Cyanide/SettingsViewController.m"
KRW_HEADER_PATH = ROOT / "Cyanide/kexploit/kexploit_opa334.h"
KRW_SOURCE_PATH = ROOT / "Cyanide/kexploit/kexploit_opa334.m"
REMOTE_HEADER_PATH = ROOT / "Cyanide/TaskRop/RemoteCall.h"
DOC_PATH = ROOT / "docs/research/physical-bluetooth-iouserethernet-selector-probe.md"
CURRENT_RESEARCH_PATH = ROOT / "current-research.md"


class PhysicalBluetoothIOUserEthernetSelectorProbeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.source = SOURCE_PATH.read_text(encoding="utf-8")
        cls.selector = cls.source[cls.source.index(
            "#pragma mark - Target-resident selector-0 lifecycle probe"
        ):]
        cls.header = HEADER_PATH.read_text(encoding="utf-8")
        cls.settings = SETTINGS_PATH.read_text(encoding="utf-8")
        cls.krw_header = KRW_HEADER_PATH.read_text(encoding="utf-8")
        cls.krw_source = KRW_SOURCE_PATH.read_text(encoding="utf-8")
        cls.remote_header = REMOTE_HEADER_PATH.read_text(encoding="utf-8")
        cls.doc = DOC_PATH.read_text(encoding="utf-8")
        cls.current_research = CURRENT_RESEARCH_PATH.read_text(encoding="utf-8")

    def test_schema_thirteen_has_a_separate_entry_point_and_report(self) -> None:
        self.assertIn("CNDPhysicalBluetoothIOUserEthernetSelectorProbeRun(", self.header)
        self.assertIn(
            "CNDPhysicalBluetoothIOUserEthernetSelectorProbeIsSupported(",
            self.header,
        )
        self.assertIn("CNDPhysicalBluetoothIOUserEthernetSelectorProbe.json", self.selector)
        self.assertIn('@"schemaVersion": @13', self.selector)

    def test_settings_reuses_shared_krw_before_probe_entry(self) -> None:
        start = self.settings.index(
            "static void settings_run_physical_bluetooth_selector_probe_action("
        )
        end = self.settings.index(
            "static void settings_run_physical_bluetooth_broker_probe_action(", start
        )
        action = self.settings[start:end]
        self.assertLess(
            action.index("settings_ensure_krw_for_probe()"),
            action.index("CNDPhysicalBluetoothIOUserEthernetSelectorProbeRun("),
        )
        self.assertNotIn("kexploit_opa334(", action)
        self.assertNotIn("krw_persistence_recover", action)
        self.assertIn("field-restore=%s/%s", action)
        self.assertIn("callbackConsumptionBaselineJoinResult", action)
        self.assertIn("callbackConsumptionArmedJoinResult", action)
        self.assertIn("callbackConsumptionPostRestoreJoinResult", action)
        self.assertIn(
            "bluetoothIOUserEthernetSelectorZeroSignedDonorChosenPCCallbackConsumptionLifecycleProved",
            action,
        )

    def test_exact_scope_and_existing_idle_daemon_initializer(self) -> None:
        self.assertIn(
            "CNDPhysicalBluetoothIOUserEthernetBrokerProbeIsSupported(&reason)",
            self.selector,
        )
        self.assertIn(
            "init_remote_call_identity_bootstrap_original_thread_only_with_provoker(",
            self.selector,
        )
        self.assertIn("CNDPhysicalBluetoothBrokerQueueBootstrapProvoker", self.selector)
        self.assertIn("selector-post-arm-bootstrap", self.selector)
        self.assertIn("bootstrapLivenessFailure", self.selector)

    def test_target_validation_and_stack_abi_precede_selector(self) -> None:
        marker = self.selector.index('"getpid"')
        preflight = self.selector.index("do_remote_call_stable_with_stack_args(", marker)
        open_call = self.selector.index('"IOServiceOpen"', preflight)
        connection_service = self.selector.index('"IOConnectGetService"', open_call)
        class_check = self.selector.index('"IOObjectConformsTo"', connection_service)
        selector_call = self.selector.index(
            "do_remote_call_stable_with_stack_args(", class_check
        )
        self.assertLess(marker, preflight)
        self.assertLess(preflight, open_call)
        self.assertLess(open_call, connection_service)
        self.assertLess(connection_service, class_check)
        self.assertLess(class_check, selector_call)
        self.assertIn("uint64_t stackArguments[2] = {0, 0};", self.selector)
        self.assertIn("registerArguments, stackArguments, 2", self.selector)
        self.assertIn("selectorStackArgumentABIVerified", self.selector)
        self.assertIn("do_remote_call_stable_with_stack_args(", self.remote_header)

    def test_interface_is_created_stock_before_donor_preflight(self) -> None:
        selector_call = self.selector.index(
            'CND_BT_BROKER_CALL_TIMEOUT_MS, "IOConnectCallMethod"'
        )
        identity = self.selector.index("if (!interfaceCreated) goto cleanup;", selector_call)
        observation = self.selector.index(
            "CNDPhysicalBluetoothSelectorObserveCreatedInterfaceCallback(", identity
        )
        stock_kind = self.selector.index('@"stock-ether-check-multi"', observation)
        prepare = self.selector.index(
            "CNDPhysicalBluetoothSelectorPrepareSignedDonorCanary(", stock_kind
        )
        consume = self.selector.index(
            "CNDPhysicalBluetoothSelectorConsumeSignedDonorCallback(", prepare
        )
        self.assertLess(selector_call, identity)
        self.assertLess(identity, observation)
        self.assertLess(observation, stock_kind)
        self.assertLess(stock_kind, prepare)
        self.assertLess(prepare, consume)
        self.assertIn("createdInterfaceStockCheckMultiObserved", self.selector)
        self.assertIn("CNDPhysicalBluetoothSelectorIfnetCheckMultiOffset = 0x2a8", self.selector)

    def test_exact_consumer_and_signed_donor_are_pinned(self) -> None:
        for token in (
            "CNDPhysicalBluetoothSelectorStaticCheckMultiConsumer",
            "UINT64_C(0xfffffff0084811d8)",
            "CNDPhysicalBluetoothSelectorStaticKmodInfoStartSlot",
            "UINT64_C(0xfffffff00b44accc)",
            "CNDPhysicalBluetoothSelectorStaticKmodStart",
            "UINT64_C(0xfffffff009551224)",
            "CNDPhysicalBluetoothSelectorStaticKmodDispatchSlot",
            "UINT64_C(0xfffffff00b44ace0)",
            "UINT32_C(0xf9415689)",
            "UINT32_C(0xd29c9fd1)",
            "UINT32_C(0xd73f0931)",
            "UINT32_C(0xd503245f)",
            "UINT32_C(0xd71f0a11)",
            "UINT32_C(0x52800000)",
            "UINT32_C(0xd65f03c0)",
            '@"callbackDonorPACKey"] = @"IA"',
            '@"callbackDonorPACDiscriminator"] = @"0xe4fe"',
            '@"callbackDonorAddressDiversity"] = @NO',
        ):
            self.assertIn(token, self.selector)

    def test_preflight_requires_stock_field_donor_and_idle_dispatch(self) -> None:
        start = self.selector.index(
            "static BOOL CNDPhysicalBluetoothSelectorPrepareSignedDonorCanary("
        )
        end = self.selector.index(
            "static BOOL CNDPhysicalBluetoothSelectorReadDonorGuards(", start
        )
        helper = self.selector[start:end]
        self.assertIn("canary->originalRaw == expectedOriginalRaw", helper)
        self.assertIn("canary->originalTarget == expectedOriginalTarget", helper)
        self.assertIn("donorStripped == canary->donorTarget", helper)
        self.assertIn("canary->dispatchSlotOriginal == 0", helper)
        self.assertIn("memcmp(\n        consumer", helper)
        self.assertIn("memcmp(\n        donor", helper)
        self.assertIn("canary->snapshotCaptured = callbackExact", helper)

    def test_checked_qword_api_wraps_existing_checked_primitive(self) -> None:
        self.assertIn(
            "bool kexploit_early_kwrite64_checked(uint64_t where, uint64_t what);",
            self.krw_header,
        )
        start = self.krw_source.index(
            "bool kexploit_early_kwrite64_checked(uint64_t where, uint64_t what)"
        )
        wrapper = self.krw_source[start:start + 220]
        self.assertIn("return early_kwrite64_checked(where, what);", wrapper)
        self.assertIn("kexploit_early_kwrite64_checked(", self.selector)

    def test_arm_changes_only_mutable_field_and_rechecks_guards(self) -> None:
        start = self.selector.index(
            "static BOOL CNDPhysicalBluetoothSelectorArmSignedDonorCanary("
        )
        end = self.selector.index(
            "static BOOL CNDPhysicalBluetoothSelectorRestoreSignedDonorCanary(", start
        )
        arm = self.selector[start:end]
        self.assertIn("canary->callbackFieldAddress, canary->donorRaw", arm)
        self.assertIn("CNDPhysicalBluetoothSelectorReadDonorGuards(", arm)
        self.assertIn('@"BeforeArm"', arm)
        self.assertIn('@"AfterArm"', arm)
        self.assertIn("observed == canary->donorRaw", arm)
        write_tail = arm.split("kexploit_early_kwrite64_checked(", 1)[-1]
        self.assertNotIn("canary->donorSlotAddress,", write_tail)
        self.assertNotIn("canary->dispatchSlotAddress,", write_tail)

    def test_fresh_control_group_discriminates_armed_and_restored(self) -> None:
        start = self.selector.index(
            "static BOOL CNDPhysicalBluetoothSelectorConsumeSignedDonorCallback("
        )
        end = self.selector.index(
            "static BOOL CNDPhysicalBluetoothSelectorAuthorizationGate(", start
        )
        consume = self.selector[start:end]
        self.assertIn("group->sin_family = AF_INET", consume)
        self.assertIn("IN_MULTICAST(multicastHostAddress)", consume)
        self.assertIn("IN_MULTICAST(controlHostAddress)", consume)
        self.assertIn("controlHostAddress != multicastHostAddress", consume)
        self.assertIn("callbackConsumptionGroupsFreshBefore", consume)
        self.assertIn("callbackConsumptionControlBaselineJoin", consume)
        self.assertIn("controlBaselineErrno == EAFNOSUPPORT", consume)
        self.assertIn("callbackConsumptionControlGroupStillFresh", consume)
        self.assertIn("&controlRequest, &postRestoreResult", consume)
        self.assertIn("callbackConsumptionBaselineJoin", consume)
        self.assertIn("baselineErrno == EAFNOSUPPORT", consume)
        self.assertIn("callbackConsumptionArmedJoin", consume)
        self.assertIn("armedResult == 0 && armedErrno == 0", consume)
        self.assertIn("callbackConsumptionPostRestoreJoin", consume)
        self.assertIn("postRestoreErrno == EAFNOSUPPORT", consume)
        self.assertIn("MCAST_JOIN_GROUP", consume)
        self.assertIn("MCAST_LEAVE_GROUP", consume)
        self.assertIn("EADDRNOTAVAIL", consume)
        self.assertNotIn("AF_UNSPEC", consume)

    def test_unexpected_restored_success_is_explicitly_removed(self) -> None:
        start = self.selector.index(
            "static BOOL CNDPhysicalBluetoothSelectorConsumeSignedDonorCallback("
        )
        end = self.selector.index(
            "static BOOL CNDPhysicalBluetoothSelectorAuthorizationGate(", start
        )
        consume = self.selector[start:end]
        self.assertIn("postRestoreResult == 0", consume)
        self.assertIn("callbackConsumptionPostRestoreLeave", consume)
        self.assertIn("callbackConsumptionPostRestoreAbsence", consume)
        self.assertIn("callbackConsumptionPostRestoreUnexpectedJoinRemoved", consume)
        self.assertIn("callbackConsumptionControlGroupInterfaceAbsentAfter", consume)
        self.assertIn("postRestoreMembershipAbsent || socketClosed", consume)

    def test_baseline_precedes_arm_and_restore_precedes_post_trigger(self) -> None:
        start = self.selector.index(
            "static BOOL CNDPhysicalBluetoothSelectorConsumeSignedDonorCallback("
        )
        end = self.selector.index(
            "static BOOL CNDPhysicalBluetoothSelectorAuthorizationGate(", start
        )
        consume = self.selector[start:end]
        baseline = consume.index("callbackConsumptionBaselineJoin")
        arm = consume.index("CNDPhysicalBluetoothSelectorArmSignedDonorCanary(")
        armed = consume.index("callbackConsumptionArmedJoin", arm)
        armed_leave = consume.index("callbackConsumptionArmedLeave", armed)
        immediate = consume.index(
            "CNDPhysicalBluetoothSelectorRestoreSignedDonorCanary(", armed_leave
        )
        post = consume.index("callbackConsumptionPostRestoreJoin", immediate)
        observation = consume.index(
            "CNDPhysicalBluetoothSelectorObserveCreatedInterfaceCallback(", post
        )
        self.assertLess(baseline, arm)
        self.assertLess(arm, armed)
        self.assertLess(armed, armed_leave)
        self.assertLess(armed_leave, immediate)
        self.assertLess(immediate, post)
        self.assertLess(post, observation)
        self.assertIn("This repair is not gated on RemoteCall health", consume)

    def test_every_setsockopt_rewrites_and_reads_back_request(self) -> None:
        start = self.selector.index(
            "static BOOL CNDPhysicalBluetoothSelectorRemoteSetSockOpt("
        )
        end = self.selector.index(
            "static BOOL CNDPhysicalBluetoothSelectorConsumeChosenCallback(", start
        )
        helper = self.selector[start:end]
        rewrite = helper.index("remote_write(\n        requestAddress, pristineRequest")
        readback = helper.index("remote_read(\n        requestAddress", rewrite)
        exact = helper.index("requestBytesExact", readback)
        gate = helper.index(
            "if (!requestWritten || !requestRead || !requestBytesExact)", exact
        )
        call = helper.index('CND_BT_BROKER_CALL_TIMEOUT_MS, "setsockopt"', gate)
        self.assertLess(rewrite, readback)
        self.assertLess(readback, exact)
        self.assertLess(exact, gate)
        self.assertLess(gate, call)

    def test_index_identity_requires_parser_mismatch_and_empty_bucket(self) -> None:
        start = self.selector.index(
            "static BOOL CNDPhysicalBluetoothSelectorConsumeSignedDonorCallback("
        )
        end = self.selector.index(
            "static BOOL CNDPhysicalBluetoothSelectorAuthorizationGate(", start
        )
        consume = self.selector[start:end]
        self.assertIn("parserAmbiguous &&", consume)
        self.assertIn("!nameBasedAddressable", consume)
        self.assertIn("multicastFlagBefore", consume)
        self.assertIn("pfInetBucketEmptyBefore", consume)
        self.assertIn("indexIdentityStable", consume)
        self.assertNotIn("CNDPhysicalBluetoothSelectorWaitForBSDInterface(", consume)
        self.assertNotIn("SIOCADDMULTI", consume)

    def test_restoration_is_bounded_and_first_outer_cleanup_action(self) -> None:
        start = self.selector.index(
            "static BOOL CNDPhysicalBluetoothSelectorRestoreSignedDonorCanary("
        )
        end = self.selector.index(
            "static uint64_t CNDPhysicalBluetoothSelectorDecodeSMRPointer(", start
        )
        restore = self.selector[start:end]
        self.assertIn("attempt < 3", restore)
        self.assertIn("canary->callbackFieldAddress, canary->originalRaw", restore)
        self.assertIn("observed == canary->originalRaw", restore)
        self.assertIn("CNDPhysicalBluetoothSelectorReadDonorGuards(", restore)

        cleanup = self.selector[self.selector.index("cleanup: {"):]
        final = cleanup.index("CNDPhysicalBluetoothSelectorRestoreSignedDonorCanary(")
        remote_release = cleanup.index('"IOObjectRelease"')
        self.assertLess(final, remote_release)
        self.assertIn("callbackFieldCleanupComplete &&", cleanup)
        self.assertIn("callbackFieldFinalRestored", cleanup)

    def test_lifecycle_and_cleanup_keep_exact_identity(self) -> None:
        for token in (
            "CNDPhysicalBluetoothSelectorStaticIOMachPortVtable",
            "CNDPhysicalBluetoothSelectorStaticUserClientVtable",
            "CNDPhysicalBluetoothSelectorStaticControllerVtable",
            "CNDPhysicalBluetoothSelectorStaticInterfaceVtable",
            '@"post-selector"',
            '@"post-interface-observation"',
            '@"pre-signed-donor-trigger"',
            '@"post-signed-donor-trigger"',
            '@"pre-connection-close"',
            'sample[@"readOnly"] = @YES',
            "ifnetListTargetMatchCount",
            "ifnetListTraversalEndedAtNull",
            "pfInetProtocolBucketEmpty",
        ):
            self.assertIn(token, self.selector)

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

    def test_result_is_narrow_signed_donor_chosen_pc_evidence(self) -> None:
        self.assertIn(
            "physical-bluetooth-iouserethernet-selector-zero-signed-donor-chosen-pc-callback-consumption-lifecycle-proved",
            self.selector,
        )
        self.assertIn(
            "bluetoothIOUserEthernetSelectorZeroSignedDonorChosenPCCallbackConsumptionLifecycleProved",
            self.selector,
        )
        self.assertIn("fixed-ABI chosen-existing-PC", self.selector)
        self.assertIn('@"kernelCallUsed": @NO', self.selector)
        self.assertIn('@"kcall1Used": @NO', self.selector)
        self.assertIn('@"newExecutableMappingUsed": @NO', self.selector)
        self.assertIn('@"protectedStaticMutationAttempted": @NO', self.selector)
        self.assertIn('@"callbackSourceMutationAttempted": @NO', self.selector)

    def test_probe_does_not_expand_into_adjacent_capabilities(self) -> None:
        for forbidden in (
            "remote_call_transfer_send_right_to_target(",
            "remote_call_deallocate_target_send_right(",
            "kexploit_opa334(",
            "kcall1(",
            "IOConnectCallScalarMethod",
            "early_kwrite64(",
            "kwrite64(",
            "mprotect",
            "PROT_EXEC",
        ):
            self.assertNotIn(forbidden, self.selector)
        self.assertIn('@"callbackTriggerAttempted": @NO', self.selector)
        self.assertIn('@"callbackFieldWriteAttempted": @NO', self.selector)
        self.assertIn('@"kernelWriteUsedDirectlyByProbe": @YES', self.selector)
        self.assertIn('@"callbackConsumptionGlobalFieldWriteAttempted"] = @NO', self.selector)
        self.assertIn(
            'CND_SCHEMA12_SET("callbackConsumptionProtectedStaticWriteAttempted", @NO)',
            self.selector,
        )

    def test_baseline_schema_five_probe_remains_selector_free(self) -> None:
        baseline = self.source[:self.source.index(
            "#pragma mark - Target-resident selector-0 lifecycle probe"
        )]
        self.assertIn('@"schemaVersion": @5', baseline)
        self.assertIn('@"externalMethodSelectorInvoked": @NO', baseline)
        self.assertNotIn("do_remote_call_stable_with_stack_args(", baseline)

    def test_documentation_records_closed_got_and_schema_twelve_boundary(self) -> None:
        self.assertIn("schema 10 is physical-proved", self.doc)
        self.assertIn("Schema 11 is physically closed", self.doc)
        self.assertIn("Schema 13 is implemented", self.doc)
        self.assertIn("post-restoration join was also `0/0`", self.doc)
        self.assertIn("kexploit_early_kwrite64_checked", self.doc)
        self.assertIn("does not establish chosen registers", self.doc)
        self.assertIn(
            "schema-12 signed-donor discriminator physically negative",
            self.current_research,
        )
        self.assertIn("Do not mutate `__DATA_CONST` again", self.current_research)
        self.assertNotIn(
            "stock `EADDRNOTAVAIL` on an `AF_UNSPEC`", self.current_research
        )


if __name__ == "__main__":
    unittest.main()
