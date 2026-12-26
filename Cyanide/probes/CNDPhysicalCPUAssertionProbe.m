#import "CNDPhysicalCPUAssertionProbe.h"

#import "../DSKeepAlive.h"
#import "../TaskRop/RemoteCall.h"
#import "../kexploit/CNDLabKernelProvider.h"
#import "../kexploit/kexploit_opa334.h"
#import "../kexploit/krw.h"
#import "../kexploit/kutils.h"
#import "../kexploit/offsets.h"
#import "../kexploit/persistence.h"
#import "../tweaks/remote_objc.h"

#import <UIKit/UIKit.h>
#include <dlfcn.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#include <unistd.h>

#define CND_CPU_PRODUCT "iPhone17,2"
#define CND_CPU_BUILD "23A341"
#define CND_CPU_SPRINGBOARD "SpringBoard"
#define CND_CPU_SPRINGBOARD_BUNDLE "com.apple.springboard"
#define CND_CPU_ASSOCIATION_SELECTOR "cnd_physical_cyanide_cpu_grant_probe"

extern uint64_t g_kernel_base;
extern uint64_t g_kernel_slide;

static const NSTimeInterval CNDCPUGrantDuration = 150.0;
static const NSTimeInterval CNDCPUBackgroundMinimum = 65.0;
static const NSTimeInterval CNDCPUPostGrace = 45.0;
static const NSTimeInterval CNDCPUObservationEnd = 90.0;
static const NSTimeInterval CNDCPUHeartbeatInterval = 5.0;
static volatile int32_t gCNDCPUProbeRunning;

@interface CNDCPUObservation : NSObject
@property(nonatomic) CNDPhysicalCPUAssertionProbeMode mode;
@property(nonatomic, copy) CNDPhysicalCPUAssertionProbeCompletion completion;
@property(nonatomic, strong) NSMutableDictionary<NSString *, id> *report;
@property(nonatomic, strong) NSMutableArray<NSNumber *> *backgroundBeats;
@property(nonatomic) dispatch_source_t timer;
@property(nonatomic) id backgroundObserver;
@property(nonatomic) id foregroundObserver;
@property(nonatomic) NSTimeInterval backgroundUptime;
@property(nonatomic) BOOL returning;
@property(nonatomic) BOOL finishing;
@end
@implementation CNDCPUObservation
@end

static CNDCPUObservation *gCNDCPUObservation;

static NSString *CNDCPUProcessNonce(void)
{
    static NSString *nonce;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        nonce = NSUUID.UUID.UUIDString;
    });
    return nonce;
}

static NSString *CNDCPUSysctlString(const char *name)
{
    char value[128] = {0};
    size_t length = sizeof(value);
    if (sysctlbyname(name, value, &length, NULL, 0) != 0 || !value[0]) {
        return @"";
    }
    return [NSString stringWithUTF8String:value] ?: @"";
}

static int64_t CNDCPUBootSeconds(void)
{
    struct timeval boot = {0};
    size_t length = sizeof(boot);
    return sysctlbyname("kern.boottime", &boot, &length, NULL, 0) == 0 &&
            length == sizeof(boot) ? boot.tv_sec : 0;
}

static NSString *CNDCPUHex(uint64_t value)
{
    return [NSString stringWithFormat:@"0x%016llx",
        (unsigned long long)value];
}

static NSString *CNDCPUReportPath(CNDPhysicalCPUAssertionProbeMode mode)
{
    NSArray<NSString *> *documents = NSSearchPathForDirectoriesInDomains(
        NSDocumentDirectory, NSUserDomainMask, YES);
    NSString *directory = documents.firstObject ?: NSTemporaryDirectory();
    return [directory stringByAppendingPathComponent:
        mode == CNDPhysicalCPUAssertionProbeModeControl
            ? @"CNDPhysicalCPUAssertionControl.json"
            : @"CNDPhysicalCPUAssertionGrant.json"];
}

static BOOL CNDCPUWriteReport(NSMutableDictionary<NSString *, id> *report,
                              CNDPhysicalCPUAssertionProbeMode mode)
{
    NSString *path = CNDCPUReportPath(mode);
    report[@"reportPath"] = path;
    report[@"reportSaved"] = @YES;
    NSError *error = nil;
    NSData *data = [NSJSONSerialization dataWithJSONObject:report
        options:NSJSONWritingPrettyPrinted | NSJSONWritingSortedKeys
        error:&error];
    BOOL saved = data && [data writeToFile:path
        options:NSDataWritingAtomic error:&error];
    if (!saved) {
        report[@"reportSaved"] = @NO;
        report[@"reportSaveError"] = error.localizedDescription ?: @"unknown";
    }
    return saved;
}

static NSDictionary<NSString *, id> *CNDCPULoadControl(void)
{
    NSData *data = [NSData dataWithContentsOfFile:
        CNDCPUReportPath(CNDPhysicalCPUAssertionProbeModeControl)];
    id result = data ? [NSJSONSerialization JSONObjectWithData:data
        options:0 error:nil] : nil;
    return [result isKindOfClass:NSDictionary.class] ? result : nil;
}

BOOL CNDPhysicalCPUAssertionProbeIsSupported(
    NSString * _Nullable * _Nullable reasonOut)
{
    NSString *product = CNDCPUSysctlString("hw.machine");
    NSString *build = CNDCPUSysctlString("kern.osversion");
    BOOL supported = !cnd_lab_vphone_guest() &&
        [product isEqualToString:@CND_CPU_PRODUCT] &&
        [build isEqualToString:@CND_CPU_BUILD];
    if (reasonOut) {
        *reasonOut = supported ? @"Physical iPhone17,2 / 23A341 matched."
            : @"Requires the physical iPhone17,2 on build 23A341; VM refused.";
    }
    return supported;
}

BOOL CNDPhysicalCPUAssertionProbeIsRunning(void)
{
    return __sync_fetch_and_add(&gCNDCPUProbeRunning, 0) != 0;
}

static BOOL CNDCPUExactMethod(uint64_t cls, const char *name,
                              BOOL classMethod, const char *expected)
{
    if (!cls || !remote_call_current_success()) return NO;
    uint64_t selector = r_sel(name);
    uint64_t method = selector ? r_dlsym_call(R_TIMEOUT,
        classMethod ? "class_getClassMethod" : "class_getInstanceMethod",
        cls, selector, 0, 0, 0, 0, 0, 0) : 0;
    uint64_t types = method ? r_dlsym_call(R_TIMEOUT,
        "method_getTypeEncoding", method, 0, 0, 0, 0, 0, 0, 0) : 0;
    char actual[96] = {0};
    return types && r_read_cstring(types, actual, sizeof(actual)) &&
        strcmp(actual, expected) == 0 && remote_call_current_success();
}

static BOOL CNDCPUSpringBoardIdentity(
    uint64_t *procOut, pid_t *pidOut)
{
    offsets_init();
    if (!off_proc_p_pid || !g_kernel_base || !t1sz_boot ||
        t1sz_boot >= 64) return NO;
    uint64_t proc = proc_find_by_name(CND_CPU_SPRINGBOARD);
    int32_t pid = 0;
    if (!is_kaddr_valid(proc) ||
        !kexploit_krw_read_checked(proc + off_proc_p_pid,
                                   &pid, sizeof(pid)) ||
        pid <= 1 || proc_find(pid) != proc) return NO;
    if (procOut) *procOut = proc;
    if (pidOut) *pidOut = pid;
    return YES;
}

static BOOL CNDCPUOpenSpringBoard(
    NSMutableDictionary<NSString *, id> *result,
    pid_t expectedPID, uint64_t expectedProc)
{
    int init = init_remote_call(CND_CPU_SPRINGBOARD, false);
    result[@"remoteCallInitResult"] = @(init);
    result[@"remoteCallInitFailure"] = @(remote_call_last_init_failure());
    if (init != 0) return NO;
    RemoteCallDebugSnapshot snapshot = {0};
    BOOL copied = remote_call_copy_debug_snapshot(&snapshot);
    result[@"remoteCallTargetPID"] = @(snapshot.pid);
    result[@"remoteCallTargetProc"] = CNDCPUHex(snapshot.procAddr);
    result[@"remoteCallTargetTask"] = CNDCPUHex(snapshot.taskAddr);
    result[@"remoteCallLabBackend"] = @(snapshot.labBackend);
    result[@"remoteCallTransport"] = @"standard-krw-pac";
    uint64_t marker = do_remote_call_stable(
        2000, "getpid", 0, 0, 0, 0, 0, 0, 0, 0);
    result[@"remoteGetpid"] = @(marker);
    BOOL identity = copied && !snapshot.labBackend &&
        snapshot.pid == expectedPID && snapshot.procAddr == expectedProc &&
        marker == (uint64_t)expectedPID && remote_call_current_success();
    uint64_t bundleClass = identity ? r_class("NSBundle") : 0;
    uint64_t bundle = bundleClass
        ? r_msg2(bundleClass, "mainBundle", 0, 0, 0, 0) : 0;
    uint64_t identifier = bundle
        ? r_msg2(bundle, "bundleIdentifier", 0, 0, 0, 0) : 0;
    char bundleName[128] = {0};
    BOOL bundleExact = identifier &&
        r_read_nsstring(identifier, bundleName, sizeof(bundleName)) &&
        strcmp(bundleName, CND_CPU_SPRINGBOARD_BUNDLE) == 0;
    result[@"remoteBundleIdentifier"] =
        [NSString stringWithUTF8String:bundleName] ?: @"";
    uint64_t liveProc = 0;
    pid_t livePID = 0;
    BOOL kernelIdentityStillExact =
        CNDCPUSpringBoardIdentity(&liveProc, &livePID) &&
        livePID == expectedPID && liveProc == expectedProc;
    result[@"springBoardIdentityExact"] =
        @(identity && bundleExact && kernelIdentityStillExact);
    return [result[@"springBoardIdentityExact"] boolValue];
}

static NSDictionary<NSString *, id> *CNDCPUAcquireGrant(pid_t cyanidePID)
{
    NSMutableDictionary<NSString *, id> *result = [@{
        @"result": @"refused-before-remote-call",
        @"krwLifecycleOwner": @"SettingsViewController",
        @"krwLifecyclePolicy": @"shared-tweak-lifecycle",
        @"remoteCallInitializer": @"init_remote_call(SpringBoard,false)",
        @"kernelCallUsed": @NO,
        @"newExecutableMappingUsed": @NO,
    } mutableCopy];
    uint64_t springBoardProc = 0;
    pid_t springBoardPID = 0;
    if (!CNDCPUSpringBoardIdentity(&springBoardProc, &springBoardPID)) {
        result[@"result"] = @"refused-springboard-kernel-identity";
        return result;
    }
    result[@"springBoardPID"] = @(springBoardPID);
    result[@"springBoardProc"] = CNDCPUHex(springBoardProc);
    result[@"kernelBase"] = CNDCPUHex(g_kernel_base);
    result[@"kernelSlide"] = CNDCPUHex(g_kernel_slide);
    result[@"t1sz"] = @(t1sz_boot);
    BOOL opened = NO;
    uint64_t pool = 0, assertion = 0, errorSlot = 0, explanation = 0;
    uint64_t processInfo = 0, key = 0;
    BOOL acquired = NO, retained = NO;
    @try {
        opened = CNDCPUOpenSpringBoard(result,
            springBoardPID, springBoardProc);
        if (!opened) {
            result[@"result"] = @"refused-springboard-remotecall-identity";
        } else {
            pool = r_autorelease_pool_push();
            uint64_t frameworkPath = r_alloc_str(
                "/System/Library/PrivateFrameworks/"
                "RunningBoardServices.framework/RunningBoardServices");
            uint64_t framework = frameworkPath ? r_dlsym_call(
                R_TIMEOUT, "dlopen", frameworkPath, RTLD_NOW | RTLD_LOCAL,
                0, 0, 0, 0, 0, 0) : 0;
            if (frameworkPath) r_free(frameworkPath);
            uint64_t assertionClass = framework ? r_class("RBSAssertion") : 0;
            uint64_t targetClass = framework ? r_class("RBSTarget") : 0;
            uint64_t cpuClass = framework
                ? r_class("RBSCPUAccessGrant") : 0;
            uint64_t durationClass = framework
                ? r_class("RBSDurationAttribute") : 0;
            uint64_t arrayClass = r_class("NSArray");
            BOOL abi = CNDCPUExactMethod(assertionClass,
                    "initWithExplanation:target:attributes:", NO,
                    "@40@0:8@16@24@32") &&
                CNDCPUExactMethod(assertionClass,
                    "acquireWithError:", NO, "B24@0:8o^@16") &&
                CNDCPUExactMethod(assertionClass,
                    "invalidateSyncWithError:", NO, "B24@0:8o^@16") &&
                CNDCPUExactMethod(assertionClass,
                    "isValid", NO, "B16@0:8") &&
                CNDCPUExactMethod(assertionClass,
                    "state", NO, "Q16@0:8") &&
                CNDCPUExactMethod(assertionClass,
                    "attributes", NO, "@16@0:8") &&
                CNDCPUExactMethod(targetClass,
                    "targetWithPid:", YES, "@20@0:8i16") &&
                CNDCPUExactMethod(cpuClass,
                    "grant", YES, "@16@0:8") &&
                CNDCPUExactMethod(durationClass,
                    "invalidateAfterInterval:", YES, "@24@0:8d16");
            result[@"exactRunningBoardABI"] = @(abi);
            if (!abi || !pool || !arrayClass ||
                !remote_call_current_success()) {
                result[@"result"] = @"refused-runningboard-abi";
            } else {
                uint64_t processInfoClass = r_class("NSProcessInfo");
                processInfo = processInfoClass ? r_msg2(
                    processInfoClass, "processInfo", 0, 0, 0, 0) : 0;
                key = r_sel(CND_CPU_ASSOCIATION_SELECTOR);
                uint64_t existing = processInfo && key
                    ? r_dlsym_call(R_TIMEOUT, "objc_getAssociatedObject",
                        processInfo, key, 0, 0, 0, 0, 0, 0) : 0;
                errorSlot = r_dlsym_call(R_TIMEOUT, "calloc",
                    1, sizeof(uint64_t), 0, 0, 0, 0, 0, 0);
                BOOL priorCleared = existing == 0;
                if (existing && errorSlot) {
                    BOOL validBefore =
                        (r_msg2(existing, "isValid", 0, 0, 0, 0) & 1) != 0;
                    BOOL invalidated = !validBefore ||
                        (r_msg2(existing, "invalidateSyncWithError:",
                            errorSlot, 0, 0, 0) & 1) != 0;
                    BOOL invalidAfter =
                        (r_msg2(existing, "isValid", 0, 0, 0, 0) & 1) == 0;
                    result[@"priorProbeAssertionInvalidAfterCleanup"] =
                        @(invalidAfter);
                    if (invalidated && invalidAfter &&
                        remote_call_current_success()) {
                        (void)r_dlsym_call(R_TIMEOUT,
                            "objc_setAssociatedObject",
                            processInfo, key, 0, 1, 0, 0, 0, 0);
                        existing = r_dlsym_call(R_TIMEOUT,
                            "objc_getAssociatedObject",
                            processInfo, key, 0, 0, 0, 0, 0, 0);
                        priorCleared = existing == 0 &&
                            remote_call_current_success();
                    }
                }
                result[@"priorProbeAssertionCleared"] = @(priorCleared);
                if (!processInfo || !key || !errorSlot || !priorCleared ||
                    !remote_call_current_success()) {
                    result[@"result"] = @"refused-probe-assertion-slot";
                } else {
                    (void)r_dlsym_call(R_TIMEOUT, "memset", errorSlot,
                        0, sizeof(uint64_t), 0, 0, 0, 0, 0);
                    uint64_t target = r_msg2(targetClass,
                        "targetWithPid:", (uint32_t)cyanidePID, 0, 0, 0);
                    uint64_t cpu = r_msg2(cpuClass, "grant", 0, 0, 0, 0);
                    double durationSeconds = CNDCPUGrantDuration;
                    uint64_t duration = r_msg2_raw(durationClass,
                        "invalidateAfterInterval:",
                        &durationSeconds, sizeof(durationSeconds),
                        NULL, 0, NULL, 0, NULL, 0);
                    uint64_t attrs = cpu
                        ? r_msg2(arrayClass, "arrayWithObject:",
                            cpu, 0, 0, 0) : 0;
                    attrs = attrs && duration
                        ? r_msg2(attrs, "arrayByAddingObject:",
                            duration, 0, 0, 0) : 0;
                    explanation = r_nsstr_retained(
                        "Cyanide bounded physical CPU assertion probe");
                    uint64_t alloc = r_msg2(assertionClass,
                        "alloc", 0, 0, 0, 0);
                    assertion = alloc && explanation && target && attrs
                        ? r_msg2(alloc,
                            "initWithExplanation:target:attributes:",
                            explanation, target, attrs, 0) : 0;
                    uint64_t installedAttrs = assertion ? r_msg2(
                        assertion, "attributes", 0, 0, 0, 0) : 0;
                    BOOL attributesExact = installedAttrs &&
                        r_msg2(installedAttrs, "count", 0, 0, 0, 0) == 2 &&
                        (r_msg2(installedAttrs, "containsObject:",
                            cpu, 0, 0, 0) & 1) != 0 &&
                        (r_msg2(installedAttrs, "containsObject:",
                            duration, 0, 0, 0) & 1) != 0;
                    result[@"cpuGrantConstructed"] = @(cpu != 0);
                    result[@"durationAttributeConstructed"] =
                        @(duration != 0);
                    result[@"assertionConstructed"] = @(assertion != 0);
                    result[@"assertionAttributesExact"] =
                        @(attributesExact);
                    if (!assertion || !attributesExact ||
                        !remote_call_current_success()) {
                        result[@"result"] = @"failed-assertion-construction";
                    } else {
                        acquired = (r_msg2(assertion,
                            "acquireWithError:", errorSlot, 0, 0, 0) & 1) != 0;
                        BOOL valid = acquired && (r_msg2(assertion,
                            "isValid", 0, 0, 0, 0) & 1) != 0;
                        uint64_t state = valid ? r_msg2(assertion,
                            "state", 0, 0, 0, 0) : 0;
                        result[@"acquireReturnedTrue"] = @(acquired);
                        result[@"assertionValidAfterAcquire"] = @(valid);
                        result[@"assertionStateAfterAcquire"] = @(state);
                        if (valid && state == 1 &&
                            remote_call_current_success()) {
                            (void)r_dlsym_call(R_TIMEOUT,
                                "objc_setAssociatedObject",
                                processInfo, key, assertion, 1,
                                0, 0, 0, 0);
                            uint64_t observed = r_dlsym_call(
                                R_TIMEOUT, "objc_getAssociatedObject",
                                processInfo, key, 0, 0, 0, 0, 0, 0);
                            retained = observed == assertion &&
                                remote_call_current_success();
                            result[@"assertionRetainedInSpringBoard"] =
                                @(retained);
                            if (retained) {
                                result[@"assertionAddress"] =
                                    CNDCPUHex(assertion);
                                result[@"result"] = @"grant-armed";
                            }
                        }
                        if (!retained) {
                            result[@"result"] = acquired
                                ? @"failed-assertion-retention"
                                : @"runningboard-rejected-cpu-grant";
                        }
                    }
                }
            }
        }
        if (assertion && !retained && remote_call_current_success()) {
            if (processInfo && key) {
                (void)r_dlsym_call(R_TIMEOUT,
                    "objc_setAssociatedObject", processInfo, key,
                    0, 1, 0, 0, 0, 0);
                uint64_t observed = r_dlsym_call(R_TIMEOUT,
                    "objc_getAssociatedObject", processInfo, key,
                    0, 0, 0, 0, 0, 0);
                result[@"failedCandidateAssociationCleared"] =
                    @(observed == 0 && remote_call_current_success());
            }
            if (acquired && remote_call_current_success()) {
                (void)r_msg2(assertion,
                    "invalidateSyncWithError:", errorSlot, 0, 0, 0);
                result[@"failedCandidateInvalidAfterCleanup"] =
                    @((r_msg2(assertion, "isValid", 0, 0, 0, 0) & 1) == 0 &&
                      remote_call_current_success());
            }
        }
        if (assertion && remote_call_current_success()) {
            (void)r_msg2(assertion, "release", 0, 0, 0, 0);
        }
        if (explanation && remote_call_current_success()) {
            (void)r_msg2(explanation, "release", 0, 0, 0, 0);
        }
        if (errorSlot && remote_call_current_success()) r_free(errorSlot);
        if (pool && remote_call_current_success()) {
            result[@"autoreleasePoolPopped"] =
                @(r_autorelease_pool_pop(pool));
        }
    } @finally {
        int destroy = remote_call_has_local_state()
            ? destroy_remote_call() : 0;
        result[@"remoteCallDestroyResult"] = @(destroy);
        result[@"remoteCallCleaned"] = @(destroy == 0);
        pid_t livePID = 0;
        uint64_t liveProc = 0;
        result[@"springBoardIdentityStable"] =
            @(CNDCPUSpringBoardIdentity(&liveProc, &livePID) &&
              livePID == springBoardPID && liveProc == springBoardProc);
    }
    return result;
}

static NSDictionary<NSString *, id> *CNDCPUReleaseGrant(
    NSDictionary<NSString *, id> *armed)
{
    NSMutableDictionary<NSString *, id> *result = [@{
        @"cleanupResult": @"not-attempted",
        @"associationCleared": @NO,
        @"assertionInvalidAfterCleanup": @NO,
    } mutableCopy];
    pid_t expectedPID = [armed[@"springBoardPID"] intValue];
    NSString *expectedProc = armed[@"springBoardProc"];
    NSString *expectedAddress = armed[@"assertionAddress"];
    uint64_t expectedAssertion = strtoull(
        expectedAddress.UTF8String ?: "", NULL, 0);
    uint64_t liveProc = 0;
    pid_t livePID = 0;
    if (!CNDCPUSpringBoardIdentity(&liveProc, &livePID) ||
        livePID != expectedPID ||
        ![CNDCPUHex(liveProc) isEqualToString:expectedProc]) {
        result[@"cleanupResult"] = @"owner-replaced-or-identity-lost";
        result[@"springBoardIdentityStable"] = @NO;
        return result;
    }
    result[@"springBoardIdentityStable"] = @YES;
    BOOL opened = NO;
    uint64_t pool = 0, errorSlot = 0, retained = 0;
    @try {
        opened = CNDCPUOpenSpringBoard(result, livePID, liveProc);
        if (!opened) {
            result[@"cleanupResult"] = @"remotecall-identity-failed";
        } else {
            pool = r_autorelease_pool_push();
            uint64_t processInfoClass = r_class("NSProcessInfo");
            uint64_t processInfo = processInfoClass ? r_msg2(
                processInfoClass, "processInfo", 0, 0, 0, 0) : 0;
            uint64_t key = r_sel(CND_CPU_ASSOCIATION_SELECTOR);
            uint64_t existing = processInfo && key ? r_dlsym_call(
                R_TIMEOUT, "objc_getAssociatedObject", processInfo, key,
                0, 0, 0, 0, 0, 0) : 0;
            result[@"associationReadback"] = CNDCPUHex(existing);
            if (!processInfo || !key || !expectedAssertion ||
                existing != expectedAssertion ||
                !remote_call_current_success()) {
                result[@"cleanupResult"] = @"association-identity-mismatch";
            } else {
                retained = r_msg2(existing, "retain", 0, 0, 0, 0);
                errorSlot = r_dlsym_call(R_TIMEOUT, "calloc",
                    1, sizeof(uint64_t), 0, 0, 0, 0, 0, 0);
                if (retained != existing || !errorSlot ||
                    !remote_call_current_success()) {
                    result[@"cleanupResult"] = @"cleanup-preflight-failed";
                } else {
                    BOOL validBefore = (r_msg2(existing,
                        "isValid", 0, 0, 0, 0) & 1) != 0;
                    BOOL invalidateReturned = validBefore
                        ? (r_msg2(existing, "invalidateSyncWithError:",
                            errorSlot, 0, 0, 0) & 1) != 0 : YES;
                    BOOL invalidAfter = (r_msg2(existing,
                        "isValid", 0, 0, 0, 0) & 1) == 0;
                    result[@"assertionValidBeforeCleanup"] = @(validBefore);
                    result[@"invalidateReturnedSuccess"] =
                        @(invalidateReturned);
                    result[@"assertionInvalidAfterCleanup"] =
                        @(invalidAfter);
                    if (invalidateReturned && invalidAfter &&
                        remote_call_current_success()) {
                        (void)r_dlsym_call(R_TIMEOUT,
                            "objc_setAssociatedObject",
                            processInfo, key, 0, 1, 0, 0, 0, 0);
                        uint64_t after = r_dlsym_call(R_TIMEOUT,
                            "objc_getAssociatedObject", processInfo, key,
                            0, 0, 0, 0, 0, 0);
                        BOOL cleared = after == 0 &&
                            remote_call_current_success();
                        result[@"associationCleared"] = @(cleared);
                        result[@"cleanupResult"] = cleared
                            ? @"assertion-invalidated-and-cleared"
                            : @"association-clear-failed";
                    } else {
                        result[@"cleanupResult"] =
                            @"assertion-invalidation-failed";
                    }
                }
            }
        }
        if (retained && remote_call_current_success()) {
            (void)r_msg2(retained, "release", 0, 0, 0, 0);
        }
        if (errorSlot && remote_call_current_success()) r_free(errorSlot);
        if (pool && remote_call_current_success()) {
            result[@"autoreleasePoolPopped"] =
                @(r_autorelease_pool_pop(pool));
        }
    } @finally {
        int destroy = remote_call_has_local_state()
            ? destroy_remote_call() : 0;
        result[@"remoteCallDestroyResult"] = @(destroy);
        result[@"remoteCallCleaned"] = @(destroy == 0);
        if (destroy != 0) result[@"cleanupResult"] =
            @"remotecall-teardown-failed";
    }
    return result;
}

static void CNDCPUFinishObservation(CNDCPUObservation *observation);

static void CNDCPUStopObserving(CNDCPUObservation *observation)
{
    if (observation.timer) {
        dispatch_source_cancel(observation.timer);
        observation.timer = nil;
    }
    NSNotificationCenter *center = NSNotificationCenter.defaultCenter;
    if (observation.backgroundObserver) {
        [center removeObserver:observation.backgroundObserver];
        observation.backgroundObserver = nil;
    }
    if (observation.foregroundObserver) {
        [center removeObserver:observation.foregroundObserver];
        observation.foregroundObserver = nil;
    }
}

static void CNDCPUComplete(CNDCPUObservation *observation)
{
    observation.report[@"completedAt"] =
        @([[NSDate date] timeIntervalSince1970]);
    BOOL saved = CNDCPUWriteReport(observation.report, observation.mode);
    if (!saved) {
        observation.report[@"result"] = @"failed-report-save";
        observation.report[@"evidenceClass"] = @"not-run";
    }
    CNDCPUStopObserving(observation);
    gCNDCPUObservation = nil;
    __sync_lock_release(&gCNDCPUProbeRunning);
    if (observation.completion) {
        observation.completion([observation.report copy]);
    }
}

static NSUInteger CNDCPUQualifyingBeatPairs(
    NSArray<NSNumber *> *beats, NSTimeInterval backgroundUptime)
{
    NSUInteger pairs = 0;
    NSTimeInterval previous = 0;
    for (NSNumber *beat in beats) {
        NSTimeInterval offset = beat.doubleValue - backgroundUptime;
        if (offset < CNDCPUPostGrace ||
            offset > CNDCPUObservationEnd) continue;
        if (previous > 0 && offset - previous >= 4.0) pairs++;
        previous = offset;
    }
    return pairs;
}

static void CNDCPUFinishObservation(CNDCPUObservation *observation)
{
    if (!observation || observation.finishing) return;
    observation.finishing = YES;
    CNDCPUStopObserving(observation);
    NSTimeInterval now = NSProcessInfo.processInfo.systemUptime;
    NSTimeInterval elapsed = observation.backgroundUptime > 0
        ? now - observation.backgroundUptime : 0;
    observation.report[@"backgroundElapsedSeconds"] = @(elapsed);
    observation.report[@"backgroundHeartbeats"] =
        [observation.backgroundBeats copy];
    observation.report[@"qualifyingBeatPairs"] =
        @(CNDCPUQualifyingBeatPairs(observation.backgroundBeats,
                                   observation.backgroundUptime));
    observation.report[@"audioEnabledAtEnd"] =
        @(ds_keepalive_is_enabled());
    observation.report[@"audioRunningAtEnd"] =
        @(ds_keepalive_is_running());
    observation.report[@"cyanidePIDAtEnd"] = @(getpid());
    observation.report[@"bootSecondsAtEnd"] = @(CNDCPUBootSeconds());
    (void)CNDCPUWriteReport(observation.report, observation.mode);

    void (^classify)(NSDictionary<NSString *, id> *) =
        ^(NSDictionary<NSString *, id> *cleanup) {
        if (cleanup) observation.report[@"grantCleanup"] = cleanup;
        BOOL identity = [observation.report[@"cyanidePID"] intValue] ==
                getpid() &&
            [observation.report[@"bootSeconds"] longLongValue] ==
                CNDCPUBootSeconds() &&
            [observation.report[@"kernelUUID"] length] > 0 &&
            [observation.report[@"kernelUUID"]
                isEqualToString:CNDCPUSysctlString("kern.uuid")] &&
            [observation.report[@"bootSessionUUID"] length] > 0 &&
            [observation.report[@"processNonce"]
                isEqualToString:CNDCPUProcessNonce()] &&
            [observation.report[@"bootSessionUUID"]
                isEqualToString:CNDCPUSysctlString(
                    "kern.bootsessionuuid")];
        BOOL audioOff = ![observation.report[@"audioEnabledAtStart"] boolValue] &&
            ![observation.report[@"audioRunningAtStart"] boolValue] &&
            ![observation.report[@"audioEnabledAtEnd"] boolValue] &&
            ![observation.report[@"audioRunningAtEnd"] boolValue] &&
            ![observation.report[@"audioObservedDuringWindow"] boolValue];
        NSUInteger pairs = [observation.report[@"qualifyingBeatPairs"]
            unsignedIntegerValue];
        BOOL fullWindow = elapsed >= CNDCPUBackgroundMinimum;
        if (!identity) {
            observation.report[@"result"] = @"inconclusive-process-or-boot-changed";
        } else if (!audioOff) {
            observation.report[@"result"] = @"inconclusive-audio-lifetime-active";
        } else if (!fullWindow) {
            observation.report[@"result"] = @"inconclusive-short-background-window";
        } else if (observation.mode ==
                   CNDPhysicalCPUAssertionProbeModeControl) {
            observation.report[@"result"] = pairs == 0
                ? @"physical-cyanide-background-control-no-late-heartbeat"
                : @"inconclusive-control-remained-runnable";
        } else {
            NSDictionary *control = CNDCPULoadControl();
            BOOL controlExact =
                [control[@"result"] isEqualToString:
                    @"physical-cyanide-background-control-no-late-heartbeat"] &&
                [control[@"cyanidePID"] intValue] == getpid() &&
                [control[@"bootSeconds"] longLongValue] ==
                    CNDCPUBootSeconds() &&
                [control[@"processNonce"]
                    isEqualToString:CNDCPUProcessNonce()] &&
                [control[@"bootSessionUUID"]
                    isEqualToString:CNDCPUSysctlString(
                        "kern.bootsessionuuid")];
            NSDictionary *grant = observation.report[@"grantAcquisition"];
            BOOL grantExact = [grant[@"result"] isEqualToString:
                    @"grant-armed"] &&
                [observation.report[@"krwGenerationID"] length] > 0 &&
                [grant[@"assertionAttributesExact"] boolValue] &&
                [grant[@"assertionRetainedInSpringBoard"] boolValue] &&
                [grant[@"remoteCallCleaned"] boolValue] &&
                [grant[@"springBoardIdentityStable"] boolValue];
            BOOL cleanupExact =
                [cleanup[@"assertionInvalidAfterCleanup"] boolValue] &&
                [cleanup[@"associationCleared"] boolValue] &&
                [cleanup[@"remoteCallCleaned"] boolValue] &&
                [cleanup[@"springBoardIdentityStable"] boolValue];
            observation.report[@"controlExact"] = @(controlExact);
            observation.report[@"grantExact"] = @(grantExact);
            observation.report[@"cleanupExact"] = @(cleanupExact);
            if (!controlExact) {
                observation.report[@"result"] =
                    @"inconclusive-control-missing-or-stale";
            } else if (!grantExact || !cleanupExact) {
                observation.report[@"result"] =
                    @"failed-grant-or-cleanup-gate";
            } else if (pairs < 1) {
                observation.report[@"result"] =
                    @"physical-cpu-grant-did-not-maintain-cyanide-runtime";
            } else {
                observation.report[@"result"] =
                    @"physical-cyanide-cpu-grant-background-runtime-proved";
            }
        }
        observation.report[@"evidenceClass"] =
            [observation.report[@"result"] isEqualToString:
                @"physical-cyanide-cpu-grant-background-runtime-proved"]
                ? @"physical-proved" : @"physical-observed";
        CNDCPUComplete(observation);
    };

    if (observation.mode == CNDPhysicalCPUAssertionProbeModeGrant &&
        [observation.report[@"grantAcquisition"][@"result"]
            isEqualToString:@"grant-armed"]) {
        NSDictionary *armed = observation.report[@"grantAcquisition"];
        dispatch_async(dispatch_get_global_queue(
            QOS_CLASS_USER_INITIATED, 0), ^{
            NSDictionary *cleanup = CNDCPUReleaseGrant(armed);
            dispatch_async(dispatch_get_main_queue(), ^{
                classify(cleanup);
            });
        });
    } else {
        classify(nil);
    }
}

static void CNDCPUStartObserving(CNDCPUObservation *observation)
{
    gCNDCPUObservation = observation;
    NSNotificationCenter *center = NSNotificationCenter.defaultCenter;
    observation.backgroundObserver = [center
        addObserverForName:UIApplicationDidEnterBackgroundNotification
        object:nil queue:NSOperationQueue.mainQueue
        usingBlock:^(NSNotification *notification) {
            (void)notification;
            if (observation.finishing) return;
            observation.backgroundUptime =
                NSProcessInfo.processInfo.systemUptime;
            observation.report[@"backgroundEnteredAtUptime"] =
                @(observation.backgroundUptime);
            observation.report[@"backgroundEnteredAt"] =
                @([[NSDate date] timeIntervalSince1970]);
            (void)CNDCPUWriteReport(observation.report, observation.mode);
        }];
    observation.foregroundObserver = [center
        addObserverForName:UIApplicationWillEnterForegroundNotification
        object:nil queue:NSOperationQueue.mainQueue
        usingBlock:^(NSNotification *notification) {
            (void)notification;
            observation.returning = YES;
            CNDCPUFinishObservation(observation);
        }];
    observation.timer = dispatch_source_create(
        DISPATCH_SOURCE_TYPE_TIMER, 0, 0, dispatch_get_main_queue());
    dispatch_source_set_timer(observation.timer,
        dispatch_time(DISPATCH_TIME_NOW,
            (int64_t)(CNDCPUHeartbeatInterval * NSEC_PER_SEC)),
        (uint64_t)(CNDCPUHeartbeatInterval * NSEC_PER_SEC),
        100ULL * NSEC_PER_MSEC);
    dispatch_source_set_event_handler(observation.timer, ^{
        if (observation.finishing || observation.returning) return;
        NSTimeInterval now = NSProcessInfo.processInfo.systemUptime;
        if (observation.backgroundUptime == 0) {
            if (now - [observation.report[@"armedAtUptime"] doubleValue]
                    >= 25.0) {
                CNDCPUFinishObservation(observation);
            }
            return;
        }
        if (UIApplication.sharedApplication.applicationState !=
                UIApplicationStateBackground) return;
        if (ds_keepalive_is_enabled() || ds_keepalive_is_running()) {
            observation.report[@"audioObservedDuringWindow"] = @YES;
        }
        [observation.backgroundBeats addObject:@(now)];
        observation.report[@"backgroundHeartbeats"] =
            [observation.backgroundBeats copy];
        observation.report[@"lastBackgroundHeartbeatUptime"] = @(now);
        (void)CNDCPUWriteReport(observation.report, observation.mode);
        if (now - observation.backgroundUptime >=
                CNDCPUObservationEnd) {
            CNDCPUFinishObservation(observation);
        }
    });
    dispatch_resume(observation.timer);
    (void)CNDCPUWriteReport(observation.report, observation.mode);
}

void CNDPhysicalCPUAssertionProbeRun(
    CNDPhysicalCPUAssertionProbeMode mode,
    CNDPhysicalCPUAssertionProbeCompletion completion)
{
    if (!__sync_bool_compare_and_swap(&gCNDCPUProbeRunning, 0, 1)) {
        if (completion) completion(@{
            @"result": @"refused-probe-already-running",
            @"evidenceClass": @"not-run",
        });
        return;
    }
    dispatch_async(dispatch_get_main_queue(), ^{
        CNDCPUObservation *observation = [CNDCPUObservation new];
        observation.mode = mode;
        observation.completion = completion;
        observation.backgroundBeats = [NSMutableArray array];
        observation.report = [@{
            @"schema": @"com.zeroxjf.cyanide.physical-cpu-assertion-probe",
            @"schemaVersion": @1,
            @"mode": mode == CNDPhysicalCPUAssertionProbeModeControl
                ? @"control" : @"grant",
            @"result": @"pending-background-observation",
            @"evidenceClass": @"not-run",
            @"productType": CNDCPUSysctlString("hw.machine"),
            @"productBuildVersion": CNDCPUSysctlString("kern.osversion"),
            @"kernelUUID": CNDCPUSysctlString("kern.uuid"),
            @"bootSessionUUID": CNDCPUSysctlString(
                "kern.bootsessionuuid"),
            @"processNonce": CNDCPUProcessNonce(),
            @"cyanidePID": @(getpid()),
            @"bootSeconds": @(CNDCPUBootSeconds()),
            @"startedAt": @([[NSDate date] timeIntervalSince1970]),
            @"armedAtUptime": @(NSProcessInfo.processInfo.systemUptime),
            @"audioEnabledAtStart": @(ds_keepalive_is_enabled()),
            @"audioRunningAtStart": @(ds_keepalive_is_running()),
            @"audioObservedDuringWindow": @NO,
            @"grantDurationSeconds": @(CNDCPUGrantDuration),
            @"postGraceThresholdSeconds": @(CNDCPUPostGrace),
            @"requiredBackgroundSeconds": @(CNDCPUBackgroundMinimum),
            @"kernelCallUsed": @NO,
            @"newExecutableMappingUsed": @NO,
        } mutableCopy];
        if (mode == CNDPhysicalCPUAssertionProbeModeGrant) {
            observation.report[@"krwGenerationID"] =
                krw_persistence_current_generation_id() ?: @"";
        }
        NSString *reason = nil;
        if (mode != CNDPhysicalCPUAssertionProbeModeControl &&
            mode != CNDPhysicalCPUAssertionProbeModeGrant) {
            observation.report[@"result"] = @"refused-unknown-mode";
        } else if (!CNDPhysicalCPUAssertionProbeIsSupported(&reason)) {
            observation.report[@"result"] = @"refused-unsupported-environment";
            observation.report[@"message"] = reason ?: @"Unsupported.";
        } else if (CNDCPUBootSeconds() <= 0 ||
                   CNDCPUSysctlString("kern.uuid").length == 0 ||
                   CNDCPUSysctlString("kern.bootsessionuuid").length == 0 ||
                   UIApplication.sharedApplication.applicationState !=
                       UIApplicationStateActive) {
            observation.report[@"result"] =
                @"refused-boot-or-foreground-identity";
        } else if (ds_keepalive_is_enabled() ||
                   ds_keepalive_is_running()) {
            observation.report[@"result"] =
                @"refused-audio-keepalive-active";
        } else if (mode == CNDPhysicalCPUAssertionProbeModeGrant) {
            NSDictionary *control = CNDCPULoadControl();
            if (![control[@"result"] isEqualToString:
                    @"physical-cyanide-background-control-no-late-heartbeat"] ||
                [control[@"cyanidePID"] intValue] != getpid() ||
                [control[@"bootSeconds"] longLongValue] !=
                    CNDCPUBootSeconds() ||
                ![control[@"processNonce"]
                    isEqualToString:CNDCPUProcessNonce()] ||
                ![control[@"bootSessionUUID"]
                    isEqualToString:CNDCPUSysctlString(
                        "kern.bootsessionuuid")]) {
                observation.report[@"result"] =
                    @"refused-matching-control-required";
            }
        }
        if (![observation.report[@"result"] isEqualToString:
                @"pending-background-observation"]) {
            CNDCPUComplete(observation);
            return;
        }
        if (mode == CNDPhysicalCPUAssertionProbeModeControl) {
            CNDCPUStartObserving(observation);
            return;
        }
        dispatch_async(dispatch_get_global_queue(
            QOS_CLASS_USER_INITIATED, 0), ^{
            NSDictionary *grant = CNDCPUAcquireGrant(getpid());
            dispatch_async(dispatch_get_main_queue(), ^{
                observation.report[@"grantAcquisition"] = grant;
                observation.report[@"armedAtUptime"] =
                    @(NSProcessInfo.processInfo.systemUptime);
                if (![grant[@"result"] isEqualToString:@"grant-armed"] ||
                    ![grant[@"remoteCallCleaned"] boolValue] ||
                    ![grant[@"springBoardIdentityStable"] boolValue] ||
                    UIApplication.sharedApplication.applicationState !=
                        UIApplicationStateActive) {
                    observation.report[@"result"] =
                        @"failed-grant-acquisition-or-foreground-preflight";
                    if ([grant[@"result"] isEqualToString:@"grant-armed"]) {
                        CNDCPUFinishObservation(observation);
                    } else {
                        CNDCPUComplete(observation);
                    }
                    return;
                }
                CNDCPUStartObserving(observation);
            });
        });
    });
}
