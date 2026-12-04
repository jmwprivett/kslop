//
//  dynamic120.m
//  Cyanide
//
//  Requests higher refresh cadence by composing existing signed iOS code in
//  SpringBoard. No target-process image, hook, or executable mapping is added.
//

#import "dynamic120.h"

#import "remote_objc.h"
#import "../LogTextView.h"
#import "../TaskRop/RemoteCall.h"

#import <stdint.h>
#import <stdio.h>

typedef struct {
    float minimum;
    float maximum;
    float preferred;
} CNDDynamic120FrameRateRange;

typedef struct {
    uint32_t flags;
    uint32_t minimum;
    uint32_t preferred;
    uint32_t maximum;
    uint64_t phase;
    uint64_t load;
} CNDDynamic120UpdateRequest;

// Stock SpringBoard's SBIconView jitter animation uses this reason on 23A341.
// The value is descriptive/accounting metadata; the range is carried by the
// SBFFrameRateAssertion itself.
static const uint32_t kDynamic120SpringBoardReason = 0x00110022;

static uint64_t gDynamic120SpringBoardAssertion;
static uint64_t gDynamic120GlobalAssertion;
static bool gDynamic120GlobalConfirmed;

static bool dynamic120_device_policy_allows_apply(void)
{
    uint64_t screenClass = r_class("UIScreen");
    uint64_t screen = r_is_objc_ptr(screenClass)
        ? r_msg2(screenClass, "mainScreen", 0, 0, 0, 0) : 0;
    uint64_t maximumFPS = r_is_objc_ptr(screen) &&
        r_responds(screen, "maximumFramesPerSecond")
        ? r_msg2(screen, "maximumFramesPerSecond", 0, 0, 0, 0) : 0;
    if (!remote_call_current_success() || maximumFPS < 120) {
        printf("[DYNAMIC120] unsupported display maximumFPS=%llu\n",
               (unsigned long long)maximumFPS);
        log_user("[DYNAMIC120] This display did not report 120 Hz support; "
                 "no assertion was created.\n");
        return false;
    }

    uint64_t processInfoClass = r_class("NSProcessInfo");
    uint64_t processInfo = r_is_objc_ptr(processInfoClass)
        ? r_msg2(processInfoClass, "processInfo", 0, 0, 0, 0) : 0;
    if (!r_is_objc_ptr(processInfo) ||
        !r_responds(processInfo, "isLowPowerModeEnabled")) {
        log_user("[DYNAMIC120] Low Power Mode policy could not be read; "
                 "failing closed without an assertion.\n");
        return false;
    }
    bool lowPowerMode =
        (r_msg2(processInfo, "isLowPowerModeEnabled", 0, 0, 0, 0) & 1) != 0;
    if (!remote_call_current_success()) {
        log_user("[DYNAMIC120] Low Power Mode policy read failed; failing "
                 "closed without an assertion.\n");
        return false;
    }
    if (lowPowerMode) {
        log_user("[DYNAMIC120] Low Power Mode is active; stock display policy "
                 "was left unchanged. Turn it off and apply again.\n");
        return false;
    }
    printf("[DYNAMIC120] display capability maximumFPS=%llu lowPowerMode=0\n",
           (unsigned long long)maximumFPS);
    return true;
}

static bool dynamic120_method_encoding_exact(uint64_t cls,
                                             bool classMethod,
                                             const char *selectorName,
                                             const char *expected)
{
    if (!r_is_objc_ptr(cls) || !selectorName || !expected) return false;
    uint64_t selector = r_sel(selectorName);
    uint64_t method = selector
        ? r_dlsym_call(R_TIMEOUT,
                       classMethod ? "class_getClassMethod" :
                                     "class_getInstanceMethod",
                       cls, selector, 0, 0, 0, 0, 0, 0)
        : 0;
    uint64_t encoding = method
        ? r_dlsym_call(R_TIMEOUT, "method_getTypeEncoding",
                       method, 0, 0, 0, 0, 0, 0, 0)
        : 0;
    uint64_t expectedRemote = r_alloc_str(expected);
    bool exact = encoding && expectedRemote &&
        r_dlsym_call(R_TIMEOUT, "strcmp", encoding, expectedRemote,
                     0, 0, 0, 0, 0, 0) == 0 &&
        remote_call_current_success();
    char observed[192] = {0};
    if (encoding) (void)r_read_cstring(encoding, observed, sizeof(observed));
    if (expectedRemote && remote_call_current_success()) r_free(expectedRemote);
    printf("[DYNAMIC120] ABI class=0x%llx selector=%s expected=%s "
           "observed=%s exact=%d\n",
           (unsigned long long)cls, selectorName, expected,
           observed[0] ? observed : "unreadable", exact);
    return exact;
}

static bool dynamic120_read_update_request(
    uint64_t assertionClass,
    uint64_t assertion,
    CNDDynamic120UpdateRequest *request)
{
    if (!request) return false;
    *request = (CNDDynamic120UpdateRequest){0};
    uint64_t name = r_alloc_str("_updateRequest");
    uint64_t ivar = name
        ? r_dlsym_call(R_TIMEOUT, "class_getInstanceVariable",
                       assertionClass, name, 0, 0, 0, 0, 0, 0)
        : 0;
    uint64_t offset = ivar
        ? r_dlsym_call(R_TIMEOUT, "ivar_getOffset",
                       ivar, 0, 0, 0, 0, 0, 0, 0)
        : 0;
    uint64_t instanceSize = r_dlsym_call(
        R_TIMEOUT, "class_getInstanceSize",
        assertionClass, 0, 0, 0, 0, 0, 0, 0);
    if (name && remote_call_current_success()) r_free(name);
    return offset > 0 && offset <= 0x100 &&
        instanceSize >= offset + sizeof(*request) &&
        remote_read(assertion + offset, request, sizeof(*request));
}

static bool dynamic120_release_assertion(uint64_t assertion,
                                         const char *kind)
{
    if (!r_is_objc_ptr(assertion)) return true;

    bool ok = true;
    if (r_responds(assertion, "invalidate")) {
        (void)r_msg2(assertion, "invalidate", 0, 0, 0, 0);
        ok = remote_call_current_success();
    } else if (r_responds(assertion, "cancel")) {
        (void)r_msg2(assertion, "cancel", 0, 0, 0, 0);
        ok = remote_call_current_success();
    } else {
        ok = false;
    }

    if (remote_call_current_success()) {
        (void)r_msg2(assertion, "release", 0, 0, 0, 0);
        ok = ok && remote_call_current_success();
    } else {
        ok = false;
    }
    printf("[DYNAMIC120] release kind=%s assertion=0x%llx ok=%d\n",
           kind ? kind : "unknown", (unsigned long long)assertion, ok);
    return ok;
}

static uint64_t dynamic120_create_global_assertion(bool *confirmed)
{
    if (confirmed) *confirmed = false;

    uint64_t attributeClass =
        r_class("BLSRequestGlobalUnrestrictedFramerateAttribute");
    uint64_t pauseClass = r_class("BLSPauseOnSystemSleepAttribute");
    uint64_t backlightLifetimeClass =
        r_class("BLSValidWhenBacklightInactiveAttribute");
    uint64_t assertionClass = r_class("BLSAssertion");
    uint64_t arrayClass = r_class("NSMutableArray");
    if (!r_is_objc_ptr(attributeClass) ||
        !r_is_objc_ptr(pauseClass) ||
        !r_is_objc_ptr(backlightLifetimeClass) ||
        !r_is_objc_ptr(assertionClass) ||
        !r_is_objc_ptr(arrayClass) ||
        !dynamic120_method_encoding_exact(
            pauseClass, true, "pauseOnSystemSleep", "@16@0:8") ||
        !dynamic120_method_encoding_exact(
            backlightLifetimeClass, true,
            "ignoreWhenBacklightInactivates", "@16@0:8") ||
        !dynamic120_method_encoding_exact(
            assertionClass, true,
            "acquireWithExplanation:observer:attributes:",
            "@40@0:8@16@24@32") ||
        !r_responds(assertionClass,
                    "acquireWithExplanation:observer:attributes:")) {
        printf("[DYNAMIC120] global route unavailable attribute=0x%llx "
               "pause=0x%llx lifetime=0x%llx assertion=0x%llx "
               "array=0x%llx\n",
               (unsigned long long)attributeClass,
               (unsigned long long)pauseClass,
               (unsigned long long)backlightLifetimeClass,
               (unsigned long long)assertionClass,
               (unsigned long long)arrayClass);
        return 0;
    }

    uint64_t attribute = r_msg2(attributeClass, "alloc", 0, 0, 0, 0);
    if (r_is_objc_ptr(attribute)) {
        attribute = r_msg2(attribute, "init", 0, 0, 0, 0);
    }
    uint64_t pauseOnSleep = r_responds(pauseClass, "pauseOnSystemSleep")
        ? r_msg2(pauseClass, "pauseOnSystemSleep", 0, 0, 0, 0) : 0;
    uint64_t ignoreBacklightInactive =
        r_responds(backlightLifetimeClass,
                   "ignoreWhenBacklightInactivates")
        ? r_msg2(backlightLifetimeClass,
                 "ignoreWhenBacklightInactivates", 0, 0, 0, 0) : 0;
    uint64_t attributes = r_is_objc_ptr(attribute)
        ? r_msg2(arrayClass, "arrayWithObject:", attribute, 0, 0, 0)
        : 0;
    if (r_is_objc_ptr(attributes) && r_is_objc_ptr(pauseOnSleep)) {
        (void)r_msg2(attributes, "addObject:", pauseOnSleep, 0, 0, 0);
    }
    if (r_is_objc_ptr(attributes) &&
        r_is_objc_ptr(ignoreBacklightInactive)) {
        (void)r_msg2(attributes, "addObject:",
                     ignoreBacklightInactive, 0, 0, 0);
    }
    uint64_t explanation =
        r_nsstr_retained("Cyanide Dynamic 120 Hz (no injection)");
    uint64_t assertion = 0;
    if (r_is_objc_ptr(attributes) &&
        r_is_objc_ptr(pauseOnSleep) &&
        r_is_objc_ptr(ignoreBacklightInactive) &&
        r_is_objc_ptr(explanation)) {
        assertion = r_msg2(assertionClass,
                           "acquireWithExplanation:observer:attributes:",
                           explanation, 0, attributes, 0);
        if (r_is_objc_ptr(assertion)) {
            uint64_t retained = r_msg2(assertion, "retain", 0, 0, 0, 0);
            assertion = retained == assertion && remote_call_current_success()
                ? retained : 0;
        }
    }

    if (r_is_objc_ptr(explanation) && remote_call_current_success()) {
        (void)r_msg2(explanation, "release", 0, 0, 0, 0);
    }
    if (r_is_objc_ptr(attribute) && remote_call_current_success()) {
        (void)r_msg2(attribute, "release", 0, 0, 0, 0);
    }
    if (!r_is_objc_ptr(assertion) || !remote_call_current_success()) {
        printf("[DYNAMIC120] global assertion creation failed\n");
        return 0;
    }

    // BLS acquisition crosses an XPC service boundary. Give it a bounded
    // window to acknowledge, but retain the assertion even when confirmation
    // is not immediate; the SpringBoard-local route remains independently
    // verifiable and useful.
    bool acquired = false;
    bool active = false;
    for (unsigned int attempt = 0; attempt < 8; attempt++) {
        acquired = r_responds(assertion, "isAcquired") &&
            ((r_msg2(assertion, "isAcquired", 0, 0, 0, 0) & 1) != 0) &&
            remote_call_current_success();
        active = r_responds(assertion, "isActive") &&
            ((r_msg2(assertion, "isActive", 0, 0, 0, 0) & 1) != 0) &&
            remote_call_current_success();
        if (acquired && active) break;
        r_settle_us(100000);
    }
    if (confirmed) *confirmed = acquired && active;
    printf("[DYNAMIC120] global assertion=0x%llx acquired=%d active=%d\n",
           (unsigned long long)assertion, acquired, active);
    return assertion;
}

static uint64_t dynamic120_create_springboard_assertion(void)
{
    uint64_t assertionClass = r_class("SBFFrameRateAssertion");
    if (!r_is_objc_ptr(assertionClass) ||
        !dynamic120_method_encoding_exact(
            assertionClass, false,
            "initWithFrameRateRange:highFrameRateReason:",
            "@32@0:8{CAFrameRateRange=fff}16I28")) {
        printf("[DYNAMIC120] SBFFrameRateAssertion is unavailable\n");
        return 0;
    }

    uint64_t allocated = r_msg2(assertionClass, "alloc", 0, 0, 0, 0);
    if (!r_is_objc_ptr(allocated) ||
        !r_responds(allocated,
                    "initWithFrameRateRange:highFrameRateReason:")) {
        if (r_is_objc_ptr(allocated) && remote_call_current_success()) {
            (void)r_msg2(allocated, "release", 0, 0, 0, 0);
        }
        printf("[DYNAMIC120] SBF assertion initializer is unavailable\n");
        return 0;
    }

    const CNDDynamic120FrameRateRange range = {
        .minimum = 80.0f,
        .maximum = 120.0f,
        .preferred = 120.0f,
    };
    const uint32_t reason = kDynamic120SpringBoardReason;
    uint64_t assertion = r_msg2_main_raw(
        allocated, "initWithFrameRateRange:highFrameRateReason:",
        &range, sizeof(range), &reason, sizeof(reason),
        NULL, 0, NULL, 0);
    if (!r_is_objc_ptr(assertion) || !remote_call_current_success()) {
        if (r_is_objc_ptr(allocated) && remote_call_current_success()) {
            (void)r_msg2(allocated, "release", 0, 0, 0, 0);
        }
        printf("[DYNAMIC120] SBF assertion initialization failed\n");
        return 0;
    }

    // The initializer activates an existing UIKit update request and retains
    // a BSSimpleAssertion. Read back the complete embedded request so an
    // allocated wrapper alone cannot satisfy the success condition.
    CNDDynamic120UpdateRequest updateRequest = {0};
    bool updateRead = dynamic120_read_update_request(
        assertionClass, assertion, &updateRequest);
    uint64_t simpleAssertion = r_ivar_value(assertion, "_assertion");
    bool activated = updateRead &&
        updateRequest.minimum == 80 &&
        updateRequest.preferred == 120 &&
        updateRequest.maximum == 120 &&
        r_is_objc_ptr(simpleAssertion) &&
        remote_call_current_success();
    printf("[DYNAMIC120] SpringBoard assertion=0x%llx "
           "update=%u/%u/%u flags=0x%x phase=%llu load=%llu "
           "simple=0x%llx activated=%d reason=0x%x\n",
           (unsigned long long)assertion,
           updateRequest.minimum, updateRequest.preferred,
           updateRequest.maximum, updateRequest.flags,
           (unsigned long long)updateRequest.phase,
           (unsigned long long)updateRequest.load,
           (unsigned long long)simpleAssertion,
           activated, reason);
    if (!activated) {
        (void)dynamic120_release_assertion(assertion, "SpringBoard-unverified");
        return 0;
    }
    return assertion;
}

bool dynamic120_apply_in_session(void)
{
    if (gDynamic120SpringBoardAssertion || gDynamic120GlobalAssertion) {
        if (!dynamic120_stop_in_session()) {
            log_user("[DYNAMIC120] Existing assertions could not be revoked; "
                     "refusing to stack another generation.\n");
            return false;
        }
    }

    if (!dynamic120_device_policy_allows_apply()) return false;

    uint64_t pool = r_autorelease_pool_push();
    bool globalConfirmed = false;
    uint64_t globalAssertion =
        dynamic120_create_global_assertion(&globalConfirmed);
    uint64_t springBoardAssertion =
        dynamic120_create_springboard_assertion();

    if (!r_is_objc_ptr(springBoardAssertion)) {
        (void)dynamic120_release_assertion(globalAssertion,
                                           "global-after-local-failure");
        if (pool && remote_call_current_success()) {
            (void)r_autorelease_pool_pop(pool);
        }
        log_user("[DYNAMIC120] The signed SpringBoard frame-rate assertion "
                 "did not activate. No Dynamic 120 route was retained.\n");
        return false;
    }

    gDynamic120SpringBoardAssertion = springBoardAssertion;
    gDynamic120GlobalAssertion = globalAssertion;
    gDynamic120GlobalConfirmed = globalConfirmed;
    if (pool && remote_call_current_success()) {
        (void)r_autorelease_pool_pop(pool);
    }

    if (globalConfirmed) {
        log_user("[DYNAMIC120] Active: SpringBoard requests 80-120 Hz with "
                 "120 Hz preferred, and BacklightServices confirmed the "
                 "global unrestricted-framerate assertion.\n");
    } else {
        log_user("[DYNAMIC120] SpringBoard 120 Hz preference is active. "
                 "BacklightServices did not confirm global scope, so other "
                 "apps are not claimed as modified.\n");
    }
    return true;
}

bool dynamic120_stop_in_session(void)
{
    uint64_t springBoardAssertion = gDynamic120SpringBoardAssertion;
    uint64_t globalAssertion = gDynamic120GlobalAssertion;

    bool springBoardOK = dynamic120_release_assertion(
        springBoardAssertion, "SpringBoard");
    bool globalOK = dynamic120_release_assertion(globalAssertion, "global");
    if (springBoardOK) gDynamic120SpringBoardAssertion = 0;
    if (globalOK) gDynamic120GlobalAssertion = 0;
    if (!gDynamic120GlobalAssertion) gDynamic120GlobalConfirmed = false;

    bool ok = springBoardOK && globalOK;
    log_user(ok
        ? "[DYNAMIC120] Stock frame-rate policy restored for the retained assertions.\n"
        : "[DYNAMIC120] Assertion cleanup was incomplete; respring restores stock policy.\n");
    return ok;
}

void dynamic120_forget_remote_state(void)
{
    gDynamic120SpringBoardAssertion = 0;
    gDynamic120GlobalAssertion = 0;
    gDynamic120GlobalConfirmed = false;
}

bool dynamic120_is_active(void)
{
    return gDynamic120SpringBoardAssertion != 0;
}

Dynamic120Scope dynamic120_scope(void)
{
    if (!gDynamic120SpringBoardAssertion) return Dynamic120ScopeInactive;
    return gDynamic120GlobalConfirmed
        ? Dynamic120ScopeGlobal : Dynamic120ScopeSpringBoard;
}

const char *dynamic120_scope_name(Dynamic120Scope scope)
{
    switch (scope) {
        case Dynamic120ScopeSpringBoard: return "SpringBoard only";
        case Dynamic120ScopeGlobal: return "Global assertion confirmed";
        case Dynamic120ScopeInactive:
        default: return "Inactive";
    }
}
