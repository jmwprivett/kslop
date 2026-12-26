#import "CNDBackgroundCPUGrant.h"

#import "TaskRop/RemoteCall.h"
#import "kexploit/CNDLabKernelProvider.h"
#import "kexploit/kexploit_opa334.h"
#import "kexploit/krw.h"
#import "kexploit/kutils.h"
#import "kexploit/offsets.h"
#import "tweaks/remote_objc.h"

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
#define CND_CPU_ASSOCIATION_SELECTOR "cnd_snowboard_shared_cpu_grant"

extern uint64_t g_kernel_base;
extern uint64_t g_kernel_slide;

static NSString *CNDCPUSysctlString(const char *name)
{
    char value[128] = {0};
    size_t length = sizeof(value);
    if (sysctlbyname(name, value, &length, NULL, 0) != 0 || !value[0]) {
        return @"";
    }
    return [NSString stringWithUTF8String:value] ?: @"";
}

static NSString *CNDCPUHex(uint64_t value)
{
    return [NSString stringWithFormat:@"0x%016llx",
        (unsigned long long)value];
}

BOOL CNDBackgroundCPUGrantIsSupported(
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
    // Cylinder and other live tweaks own the legacy SpringBoard RemoteCall
    // state. Reinitializing it here overwrites their exception ports and
    // scratch state; destroying it afterward stops their live feed. Borrow
    // that exact session when present and leave its lifetime to its owner.
    BOOL borrowed = remote_call_has_local_state();
    result[@"remoteCallBorrowed"] = @(borrowed);
    int init = borrowed ? 0 : init_remote_call(CND_CPU_SPRINGBOARD, false);
    result[@"remoteCallInitResult"] = @(init);
    result[@"remoteCallInitFailure"] = borrowed
        ? @0 : @(remote_call_last_init_failure());
    if (init != 0) return NO;
    RemoteCallDebugSnapshot snapshot = {0};
    BOOL copied = remote_call_copy_debug_snapshot(&snapshot);
    result[@"remoteCallTargetPID"] = @(snapshot.pid);
    result[@"remoteCallTargetProc"] = CNDCPUHex(snapshot.procAddr);
    result[@"remoteCallTargetTask"] = CNDCPUHex(snapshot.taskAddr);
    result[@"remoteCallLabBackend"] = @(snapshot.labBackend);
    result[@"remoteCallTransport"] = @"standard-krw-pac";
    if (!copied || !snapshot.hasLocalState || !snapshot.success ||
        snapshot.pid != expectedPID ||
        snapshot.procAddr != expectedProc) return NO;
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

NSDictionary<NSString *, id> *CNDBackgroundCPUGrantAcquire(pid_t cyanidePID)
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
    BOOL borrowed = remote_call_has_local_state();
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
                    "grant", YES, "@16@0:8");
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
                    result[@"priorGrantAssertionInvalidAfterCleanup"] =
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
                result[@"priorGrantAssertionCleared"] = @(priorCleared);
                if (!processInfo || !key || !errorSlot || !priorCleared ||
                    !remote_call_current_success()) {
                    result[@"result"] = @"refused-shared-assertion-slot";
                } else {
                    (void)r_dlsym_call(R_TIMEOUT, "memset", errorSlot,
                        0, sizeof(uint64_t), 0, 0, 0, 0, 0);
                    uint64_t target = r_msg2(targetClass,
                        "targetWithPid:", (uint32_t)cyanidePID, 0, 0, 0);
                    uint64_t cpu = r_msg2(cpuClass, "grant", 0, 0, 0, 0);
                    uint64_t attrs = cpu
                        ? r_msg2(arrayClass, "arrayWithObject:",
                            cpu, 0, 0, 0) : 0;
                    explanation = r_nsstr_retained(
                        "Cyanide shared SnowBoard background CPU grant");
                    uint64_t alloc = r_msg2(assertionClass,
                        "alloc", 0, 0, 0, 0);
                    assertion = alloc && explanation && target && attrs
                        ? r_msg2(alloc,
                            "initWithExplanation:target:attributes:",
                            explanation, target, attrs, 0) : 0;
                    uint64_t installedAttrs = assertion ? r_msg2(
                        assertion, "attributes", 0, 0, 0, 0) : 0;
                    BOOL attributesExact = installedAttrs &&
                        r_msg2(installedAttrs, "count", 0, 0, 0, 0) == 1 &&
                        (r_msg2(installedAttrs, "containsObject:",
                            cpu, 0, 0, 0) & 1) != 0;
                    result[@"cpuGrantConstructed"] = @(cpu != 0);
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
        int destroy = !borrowed && remote_call_has_local_state()
            ? destroy_remote_call() : 0;
        result[@"remoteCallDestroyResult"] = @(destroy);
        result[@"remoteCallCleaned"] = borrowed
            ? @(remote_call_has_local_state() &&
                remote_call_current_success() &&
                remote_call_current_pid() == springBoardPID)
            : @(destroy == 0);
        pid_t livePID = 0;
        uint64_t liveProc = 0;
        result[@"springBoardIdentityStable"] =
            @(CNDCPUSpringBoardIdentity(&liveProc, &livePID) &&
              livePID == springBoardPID && liveProc == springBoardProc);
    }
    return result;
}

NSDictionary<NSString *, id> *CNDBackgroundCPUGrantRelease(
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
    if (!CNDCPUSpringBoardIdentity(&liveProc, &livePID)) {
        result[@"cleanupResult"] = @"owner-identity-unavailable";
        result[@"springBoardIdentityStable"] = @NO;
        return result;
    }
    if (livePID != expectedPID ||
        ![CNDCPUHex(liveProc) isEqualToString:expectedProc]) {
        result[@"cleanupResult"] = @"owner-replaced";
        result[@"springBoardIdentityStable"] = @NO;
        return result;
    }
    result[@"springBoardIdentityStable"] = @YES;
    BOOL opened = NO;
    BOOL borrowed = remote_call_has_local_state();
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
        int destroy = !borrowed && remote_call_has_local_state()
            ? destroy_remote_call() : 0;
        result[@"remoteCallDestroyResult"] = @(destroy);
        result[@"remoteCallCleaned"] = borrowed
            ? @(remote_call_has_local_state() &&
                remote_call_current_success() &&
                remote_call_current_pid() == livePID)
            : @(destroy == 0);
        if (destroy != 0) result[@"cleanupResult"] =
            @"remotecall-teardown-failed";
    }
    return result;
}

BOOL CNDBackgroundCPUGrantOwnerStable(NSDictionary<NSString *, id> *armed)
{
    uint64_t liveProc = 0;
    pid_t livePID = 0;
    return [armed[@"result"] isEqualToString:@"grant-armed"] &&
        CNDCPUSpringBoardIdentity(&liveProc, &livePID) &&
        livePID == [armed[@"springBoardPID"] intValue] &&
        [CNDCPUHex(liveProc) isEqualToString:armed[@"springBoardProc"]];
}
