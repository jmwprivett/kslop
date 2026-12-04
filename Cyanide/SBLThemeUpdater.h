#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

FOUNDATION_EXPORT NSString * const SBLPulsarThemeSourceIdentifier;

typedef void (^SBLThemeUpdateCompletion)(
    NSDictionary<NSString *, id> *_Nullable result,
    NSError *_Nullable error);

/// Reads the pinned GitHub Contents endpoint for themes/Pulsar.theme.zip and
/// compares its verified blob revision with the locally imported revision.
void SBLCheckForPulsarThemeUpdate(SBLThemeUpdateCompletion completion);

/// Downloads the archive described by a successful check, verifies its exact
/// Git blob identity, extracts it, and imports it as the selected local theme.
/// This stages theme data only; it never publishes icons or starts KRW.
void SBLDownloadPulsarThemeUpdate(
    NSDictionary<NSString *, id> *checkResult,
    SBLThemeUpdateCompletion completion);

BOOL SBLPulsarThemeUpdateIsPendingApply(void);
NSString *SBLPulsarThemeUpdateStatusSummary(void);
void SBLMarkPulsarThemeUpdateApplied(void);

NS_ASSUME_NONNULL_END
