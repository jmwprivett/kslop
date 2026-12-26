#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

typedef void (^CNDSnowBoardRemixProgress)(NSString *phase,
                                          NSUInteger completed,
                                          NSUInteger total,
                                          NSString *_Nullable bundleIdentifier);
typedef BOOL (^CNDSnowBoardRemixCancellation)(void);
typedef void (^CNDSnowBoardRemixStatusesCompletion)(NSArray<NSDictionary<NSString *, id> *> *statuses);

FOUNDATION_EXPORT NSString * const CNDSnowBoardRemixStatusesDidRefreshNotification;

/// Sequential coordinator. Every application remains an independent durable
/// transaction; a failure never invalidates already verified applications.
@interface CNDSnowBoardRemix : NSObject

+ (NSDictionary<NSString *, id> *)scanInstalledApplications;
+ (NSDictionary<NSString *, id> *)applySelectedThemeWithProgress:
    (nullable CNDSnowBoardRemixProgress)progress
    cancellation:(nullable CNDSnowBoardRemixCancellation)cancellation;
/// Explicit theme-revision migration. Active records whose saved theme bytes
/// changed are first restored to their journaled stock baseline, then
/// republished from the selected revision. Newly covered apps are added and
/// apps removed from the selected revision are restored to stock.
+ (NSDictionary<NSString *, id> *)applySelectedThemeUpdateWithProgress:
    (nullable CNDSnowBoardRemixProgress)progress
    cancellation:(nullable CNDSnowBoardRemixCancellation)cancellation;
+ (NSDictionary<NSString *, id> *)repairInstalledApplicationUpdatesWithProgress:
    (nullable CNDSnowBoardRemixProgress)progress
    cancellation:(nullable CNDSnowBoardRemixCancellation)cancellation;
/// Local LaunchServices and recovery-journal snapshot. Nil means a no-op
/// cannot be established locally and Update Repair must open IconServices.
+ (nullable NSDictionary<NSString *, id> *)automaticRepairLocalSnapshot;
+ (NSDictionary<NSString *, id> *)applySelectedThemeForBundleIdentifiers:
    (NSArray<NSString *> *)bundleIdentifiers
    progress:(nullable CNDSnowBoardRemixProgress)progress
    cancellation:(nullable CNDSnowBoardRemixCancellation)cancellation;
/// Restores persistent IconServices records only. Exact stock checkpoints are
/// reused on retry; process-local SpringBoard presentation is intentionally
/// left for the queue's required respring instead of opening a restore call.
+ (NSDictionary<NSString *, id> *)restoreAllWithProgress:
    (nullable CNDSnowBoardRemixProgress)progress
    cancellation:(nullable CNDSnowBoardRemixCancellation)cancellation;
+ (NSDictionary<NSString *, id> *)restoreBundleIdentifier:
    (NSString *)bundleIdentifier;

/// Applies or restores the per-boot shared-cache Transparency Fix. This is a
/// synchronous queue primitive and must run off the main thread. It performs
/// the guarded redirect/restore and exact readback only; it never kills,
/// restarts, or reopens either consumer after the write.
+ (NSDictionary<NSString *, id> *)setTransparencyFixEnabled:(BOOL)enabled;

/// Applies the complete per-boot static Icon Fixes transaction used by the
/// base SnowBoard Apply: Hail Mary flat-image transparency, then the exact
/// Clock, Calendar, Switcher, and App Library miniature presentation dispatch
/// redirects. This synchronous queue primitive requires the shared KRW
/// lifecycle to be ready already and performs no consumer injection, call,
/// migration, launch, or restart.
+ (NSDictionary<NSString *, id> *)applyIconFixes;
/// Explicit Manual Icon Fix transaction. It independently attempts every
/// component in canonical order and retains successful siblings when another
/// component fails, so App Library is never skipped because an earlier route
/// failed. It logs each route result and never resprings automatically.
+ (NSDictionary<NSString *, id> *)applyIconFixesIndependently;
/// Read-only health check used by Fixer Upper. It classifies all eight exact
/// Hail Mary, Clock, Calendar, Switcher, and App Library guards without
/// persisting probe reports. Unknown components are retried once and remain
/// independently fail-closed; they do not block exact-stock components.
+ (NSDictionary<NSString *, id> *)auditIconFixGuards;
/// Repairs only the component names returned in an audit's
/// `revertedComponents`. Each component re-proves its own route-scoped
/// permission and exact before state. Failures do not roll back successful
/// sibling repairs, and unrequested/unknown components are never mutated.
+ (NSDictionary<NSString *, id> *)repairIconFixComponents:
    (NSArray<NSString *> *)components;
/// Blanket counterpart used by SnowBoard Restore All. It restores App Library
/// miniatures, Switcher, Calendar, Clock, then Hail Mary transparency without
/// undoing a successful component merely because a later restore component
/// fails.
+ (NSDictionary<NSString *, id> *)restoreIconFixes;

/// Physical-device diagnostic that publishes only the two measured Share-sheet
/// records for com.apple.Sharing.AirDrop. It requires the exact selected-theme
/// asset, forces a fresh stock-to-theme cycle when an active AirDrop journal is
/// already present, refreshes only SharingUIService, and leaves a normal
/// durable recovery journal for the separate restore action below.
+ (NSDictionary<NSString *, id> *)applyIsolatedAirDropTest;
/// Read-only persistent audit for the two journaled AirDrop records. It checks
/// indexed/store hashes and the native source-registry association without
/// refreshing SpringBoard or SharingUIService.
+ (NSDictionary<NSString *, id> *)auditIsolatedAirDropTest;
/// Issues the exact measured AirDrop descriptors through resident signed code
/// while a diagnostic Share sheet is visible. It records those explicit probe
/// pixels, UIAirDropActivity provider pixels, and materialized tile pixels;
/// no temporary SharingUIService hook or executable mapping is installed.
+ (NSDictionary<NSString *, id> *)captureIsolatedAirDropPresentation;
/// Restores only the journaled AirDrop records and refreshes SharingUIService.
/// It does not run the broad SpringBoard presentation restore.
+ (NSDictionary<NSString *, id> *)restoreIsolatedAirDropTest;

/// Reconciles the process-wide transparent presentation mappings with the
/// durable IconServices journals and the user's presentation toggle. This
/// never launches the exploit. If KRW is not already available it reports a
/// pending state. The VM uses its root task bridge; physical arm64e may open
/// one signed-vnode RemoteCall for each new consumer PID.
+ (NSDictionary<NSString *, id> *)reconcilePresentationLifecycle;
/// Apply SpringBoard Tweaks: explicit transparency, Clock hand assets, and
/// bounded Clock/Calendar face-source redirects. No one-shot view paint is
/// used; the redirects remain active for the current SpringBoard process.
+ (NSDictionary<NSString *, id> *)applySpringBoardTweaks;
/// Presents Spotlight through one identity-bound SpringBoard RemoteCall using
/// the global `-[SpringBoard _toggleSearch]` path, settles the new Spotlight
/// identity, and installs its SpringBoard-owned lifetime assertion before that
/// same launch session closes.
+ (NSDictionary<NSString *, id> *)presentSpotlight;
/// Independent Spotlight transparency and Clock/Calendar source repair for
/// the current Spotlight process.
+ (NSDictionary<NSString *, id> *)repairSpotlightPresentation;
/// Target-state read-only applied-state audit. Compares every journaled
/// IconServices descriptor cache/store record with its themed hash, including
/// Home, folder-preview, switcher, App Library, notification, and transition
/// descriptors, then snapshots SpringBoard's canonical, live-leaf, and
/// materialized switcher identities. A successful run atomically stores only
/// a local rolling diagnostic baseline in Application Support; the next run
/// compares UUIDs, validation tokens, and hashes before advancing it. No
/// IconServices/SpringBoard publication, restore, invalidation, purge, reload,
/// relayout, or presentation change is performed.
+ (NSDictionary<NSString *, id> *)auditAppliedIconState;
/// Explicitly discards every local IconServices recovery journal without
/// inspecting or changing live icon state. The operator is responsible for
/// confirming that the device is already stock. A subsequent Apply sees no
/// active journals and republishes every otherwise eligible themed app.
+ (NSDictionary<NSString *, id> *)resetIconServicesJournals;
+ (NSArray<NSDictionary<NSString *, id> *> *)applicationStatuses;
/// Returns the last exact status snapshot without doing catalog or hash I/O.
/// The first caller should request a background refresh; an empty array means
/// that no snapshot has been published in this process yet.
+ (NSArray<NSDictionary<NSString *, id> *> *)cachedApplicationStatuses;
/// Drops the published UI snapshot. It does not alter any journal or target
/// file; the next background refresh repopulates it from exact state.
+ (void)invalidateCachedApplicationStatuses;
/// Performs one exact catalog walk and all journal hash checks on a utility
/// queue, then invokes completion on the main queue. Concurrent requests are
/// coalesced so navigation/reloads cannot start duplicate scans.
+ (void)refreshApplicationStatusesInBackgroundWithCompletion:
    (nullable CNDSnowBoardRemixStatusesCompletion)completion;
+ (BOOL)hasRecoveryData;
/// Automatic Repair watches normal app recovery data only. Isolated AirDrop
/// diagnostic journals remain recoverable through their separate actions.
+ (BOOL)hasAutomaticRepairData;

@end

NS_ASSUME_NONNULL_END
