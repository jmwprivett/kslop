#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

typedef NS_ENUM(NSInteger, CNDPhysicalCPUAssertionProbeMode) {
    CNDPhysicalCPUAssertionProbeModeControl = 0,
    CNDPhysicalCPUAssertionProbeModeGrant = 1,
};

typedef void (^CNDPhysicalCPUAssertionProbeCompletion)(
    NSDictionary<NSString *, id> *report);

BOOL CNDPhysicalCPUAssertionProbeIsSupported(
    NSString * _Nullable * _Nullable reasonOut);
BOOL CNDPhysicalCPUAssertionProbeIsRunning(void);

/// Physical iPhone17,2 / 23A341 only. The control observes normal
/// background suspension; the grant run requests a time-limited,
/// SpringBoard-owned RBS CPU grant for this exact Cyanide PID. The user
/// backgrounds Cyanide for 70 seconds and returns to complete each run.
/// No theme, shared-cache, code-signing, or kernel mutation is requested.
void CNDPhysicalCPUAssertionProbeRun(
    CNDPhysicalCPUAssertionProbeMode mode,
    CNDPhysicalCPUAssertionProbeCompletion completion);

NS_ASSUME_NONNULL_END
