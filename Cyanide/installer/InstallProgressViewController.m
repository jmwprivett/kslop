//
//  InstallProgressViewController.m
//  Cyanide
//

#import "InstallProgressViewController.h"
#import "CNDQueueActivityView.h"
#import "MainTabBarController.h"
#import "PackageQueue.h"
#import "QueueReviewViewController.h"
#import "../SettingsViewController.h"
#import "../LogTextView.h"
#import <sys/utsname.h>

@interface InstallProgressViewController ()
@property (nonatomic, strong) UILabel *bannerLabel;
@property (nonatomic, strong) LogTextView *logView;
@property (nonatomic, strong) UIActivityIndicatorView *spinner;
@property (nonatomic, strong) UILabel *statusLabel;
@property (nonatomic, strong) UIBarButtonItem *hideOrDoneButton;
@property (nonatomic, strong) CNDQueueActivityView *queueActivityView;
@property (nonatomic, assign) BOOL completed;
@property (nonatomic, assign) BOOL queueExecutionStarted;
@property (nonatomic, assign) BOOL activityPresentationAppeared;
@property (nonatomic, assign) BOOL shouldBeginSavedQueueRespringCountdown;
@property (nonatomic, assign) BOOL didPromptForHideHomeBarRespring;
@property (nonatomic, assign) BOOL didPromptForSystemEditRespring;
@property (nonatomic, assign) NSUInteger respringCountdownGeneration;
@property (nonatomic, assign) BOOL respringCountdownActive;
@property (nonatomic, assign) BOOL respringRetryAvailable;
@end

@implementation InstallProgressViewController

- (void)viewDidLoad
{
    [super viewDidLoad];
    self.overrideUserInterfaceStyle = UIUserInterfaceStyleDark;
    UIColor *bg = [UIColor colorWithRed:0.04 green:0.05 blue:0.07 alpha:1.0];
    self.view.backgroundColor = bg;
    self.title = @"Activity";
    self.modalInPresentation = NO;

    if (self.expectsPackageQueueCompletion) {
        [self buildQueueActivityInterface];
    } else {
        [self buildLogActivityInterface];
    }
    [self installActivityObservers];
}

- (void)buildQueueActivityInterface
{
    self.title = @"Applying Changes";
    self.navigationItem.hidesBackButton = YES;
    self.queueActivityView = [[CNDQueueActivityView alloc] initWithFrame:CGRectZero];
    self.queueActivityView.translatesAutoresizingMaskIntoConstraints = NO;
    [self.view addSubview:self.queueActivityView];
    [NSLayoutConstraint activateConstraints:@[
        [self.queueActivityView.topAnchor constraintEqualToAnchor:self.view.topAnchor],
        [self.queueActivityView.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor],
        [self.queueActivityView.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor],
        [self.queueActivityView.bottomAnchor constraintEqualToAnchor:self.view.bottomAnchor],
    ]];

    self.hideOrDoneButton = [[UIBarButtonItem alloc] initWithTitle:@"Done"
                                                             style:UIBarButtonItemStyleDone
                                                            target:self
                                                            action:@selector(didTapDone)];
    CNDQueueActivitySnapshot *activity =
        [PackageQueue sharedQueue].activitySnapshot;
    [self.queueActivityView updateWithSnapshot:activity
                                   transaction:[PackageQueue sharedQueue].durableTransaction
                                      animated:NO];
}

- (void)buildLogActivityInterface
{

    self.bannerLabel = [[UILabel alloc] init];
    self.bannerLabel.translatesAutoresizingMaskIntoConstraints = NO;
    self.bannerLabel.numberOfLines = 0;
    self.bannerLabel.font = [UIFont monospacedSystemFontOfSize:11.5 weight:UIFontWeightRegular];
    self.bannerLabel.textColor = [UIColor colorWithWhite:0.86 alpha:1.0];
    self.bannerLabel.backgroundColor = [UIColor colorWithRed:0.06 green:0.07 blue:0.10 alpha:1.0];
    self.bannerLabel.textAlignment = NSTextAlignmentLeft;
    self.bannerLabel.attributedText = [self buildBannerText];
    self.bannerLabel.layer.cornerRadius = 10;
    self.bannerLabel.clipsToBounds = YES;
    [self.view addSubview:self.bannerLabel];

    UIView *separator = [[UIView alloc] init];
    separator.translatesAutoresizingMaskIntoConstraints = NO;
    separator.backgroundColor = [UIColor colorWithWhite:1.0 alpha:0.07];
    [self.view addSubview:separator];

    self.logView = [[LogTextView alloc] initWithFrame:CGRectZero];
    // Restore/apply can follow a long prior session.  Keep presentation
    // responsive and show the recent tail first; the complete session remains
    // available in the persisted log file and the live view continues to
    // append new lines normally.
    self.logView.initialDisplayLineLimit = 2000;
    self.logView.translatesAutoresizingMaskIntoConstraints = NO;
    [self.view addSubview:self.logView];

    // Blurred footer
    UIBlurEffect *blur = [UIBlurEffect effectWithStyle:UIBlurEffectStyleSystemUltraThinMaterialDark];
    UIVisualEffectView *footer = [[UIVisualEffectView alloc] initWithEffect:blur];
    footer.translatesAutoresizingMaskIntoConstraints = NO;
    [self.view addSubview:footer];

    UIView *footerDivider = [[UIView alloc] init];
    footerDivider.translatesAutoresizingMaskIntoConstraints = NO;
    footerDivider.backgroundColor = [UIColor colorWithWhite:1.0 alpha:0.07];
    [footer.contentView addSubview:footerDivider];

    self.spinner = [[UIActivityIndicatorView alloc] initWithActivityIndicatorStyle:UIActivityIndicatorViewStyleMedium];
    self.spinner.translatesAutoresizingMaskIntoConstraints = NO;
    self.spinner.color = [UIColor colorWithWhite:0.75 alpha:1.0];
    [self.spinner startAnimating];
    [footer.contentView addSubview:self.spinner];

    self.statusLabel = [[UILabel alloc] init];
    self.statusLabel.translatesAutoresizingMaskIntoConstraints = NO;
    self.statusLabel.text = @"Running — stay here until complete.";
    self.statusLabel.font = [UIFont systemFontOfSize:13.5 weight:UIFontWeightRegular];
    self.statusLabel.textColor = [UIColor colorWithWhite:0.55 alpha:1.0];
    self.statusLabel.numberOfLines = 2;
    self.statusLabel.adjustsFontSizeToFitWidth = YES;
    self.statusLabel.minimumScaleFactor = 0.8;
    self.statusLabel.accessibilityIdentifier = @"queue.activity.status";
    [footer.contentView addSubview:self.statusLabel];

    [NSLayoutConstraint activateConstraints:@[
        [self.bannerLabel.topAnchor      constraintEqualToAnchor:self.view.safeAreaLayoutGuide.topAnchor constant:12],
        [self.bannerLabel.leadingAnchor  constraintEqualToAnchor:self.view.leadingAnchor constant:12],
        [self.bannerLabel.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor constant:-12],

        [separator.topAnchor      constraintEqualToAnchor:self.bannerLabel.bottomAnchor constant:12],
        [separator.leadingAnchor  constraintEqualToAnchor:self.view.leadingAnchor],
        [separator.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor],
        [separator.heightAnchor   constraintEqualToConstant:0.5],

        [self.logView.topAnchor      constraintEqualToAnchor:separator.bottomAnchor],
        [self.logView.leadingAnchor  constraintEqualToAnchor:self.view.leadingAnchor],
        [self.logView.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor],
        [self.logView.bottomAnchor   constraintEqualToAnchor:footer.topAnchor],

        [footer.leadingAnchor  constraintEqualToAnchor:self.view.leadingAnchor],
        [footer.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor],
        [footer.bottomAnchor   constraintEqualToAnchor:self.view.bottomAnchor],
        [footer.heightAnchor   constraintEqualToConstant:64.0],

        [footerDivider.topAnchor      constraintEqualToAnchor:footer.topAnchor],
        [footerDivider.leadingAnchor  constraintEqualToAnchor:footer.leadingAnchor],
        [footerDivider.trailingAnchor constraintEqualToAnchor:footer.trailingAnchor],
        [footerDivider.heightAnchor   constraintEqualToConstant:0.5],

        [self.spinner.leadingAnchor      constraintEqualToAnchor:footer.leadingAnchor constant:20.0],
        [self.spinner.centerYAnchor      constraintEqualToAnchor:footer.safeAreaLayoutGuide.topAnchor constant:22.0],
        [self.statusLabel.leadingAnchor  constraintEqualToAnchor:self.spinner.trailingAnchor constant:12.0],
        [self.statusLabel.trailingAnchor constraintEqualToAnchor:footer.trailingAnchor constant:-20.0],
        [self.statusLabel.centerYAnchor  constraintEqualToAnchor:self.spinner.centerYAnchor],
    ]];

    self.hideOrDoneButton = [[UIBarButtonItem alloc] initWithTitle:@"Hide"
                                                             style:UIBarButtonItemStylePlain
                                                            target:self
                                                            action:@selector(didTapDone)];
    self.navigationItem.rightBarButtonItem = self.hideOrDoneButton;
}

- (void)installActivityObservers
{

    NSString *completionNotification = self.expectsPackageQueueCompletion
        ? PackageQueueExecutionDidCompleteNotification
        : kSettingsActionsDidCompleteNotification;
    id completionObject = self.expectsPackageQueueCompletion
        ? [PackageQueue sharedQueue] : nil;
    [[NSNotificationCenter defaultCenter] addObserver:self
                                             selector:@selector(didReceiveCompleteNotification:)
                                                 name:completionNotification
                                               object:completionObject];
    [[NSNotificationCenter defaultCenter] addObserver:self
                                             selector:@selector(didReceiveReadyForRespringNotification:)
                                                 name:PackageQueueReadyForRespringNotification
                                               object:nil];
    if (self.expectsPackageQueueCompletion) {
        [[NSNotificationCenter defaultCenter] addObserver:self
                                                 selector:@selector(activityDidChange:)
                                                     name:PackageQueueActivityDidChangeNotification
                                                   object:[PackageQueue sharedQueue]];
        [[NSNotificationCenter defaultCenter] addObserver:self
                                                 selector:@selector(queueDidChange:)
                                                     name:PackageQueueDidChangeNotification
                                                   object:[PackageQueue sharedQueue]];
        [self refreshFromQueueSnapshot];
    }
}

- (void)dealloc
{
    [[NSNotificationCenter defaultCenter] removeObserver:self];
}

- (void)viewWillAppear:(BOOL)animated
{
    [super viewWillAppear:animated];
    if (self.expectsPackageQueueCompletion &&
        [self.tabBarController isKindOfClass:MainTabBarController.class]) {
        [(MainTabBarController *)self.tabBarController
            setQueueActivityPresentationVisible:YES animated:animated];
    }
}

- (void)viewDidAppear:(BOOL)animated
{
    [super viewDidAppear:animated];
    self.activityPresentationAppeared = YES;
    if (!self.expectsPackageQueueCompletion || self.queueExecutionStarted ||
        self.respringCountdownActive) return;

    CNDQueueExecutionSnapshot *snapshot =
        [PackageQueue sharedQueue].executionSnapshot;
    if (self.shouldBeginSavedQueueRespringCountdown ||
        snapshot.primaryAction == CNDQueuePrimaryActionRespring) {
        self.queueExecutionStarted = YES;
        [self startRespringCountdown];
        return;
    }
    if (snapshot.canCommit) {
        self.queueExecutionStarted = YES;
        log_user("[INSTALLER] ── Applying %ld pending change(s) ──\n",
                 (long)snapshot.legacyPendingCount);
        [[PackageQueue sharedQueue] commit];
    } else if ([PackageQueue sharedQueue].commitInFlight) {
        self.queueExecutionStarted = YES;
    } else {
        self.queueExecutionStarted = YES;
        self.completed = YES;
        CNDQueueExecutionSnapshot *current =
            [PackageQueue sharedQueue].executionSnapshot;
        [self.queueActivityView showCompletionWithSuccess:NO
            message:current.recoveryGuidance.length > 0
                ? current.recoveryGuidance
                : @"This queue can no longer be started. Review it and try again."];
        self.title = @"Unable to Start";
        self.navigationItem.rightBarButtonItem = self.hideOrDoneButton;
    }
}

- (void)viewWillDisappear:(BOOL)animated
{
    [super viewWillDisappear:animated];
    if (self.expectsPackageQueueCompletion &&
        (self.isMovingFromParentViewController ||
         self.navigationController.isBeingDismissed) &&
        [self.tabBarController isKindOfClass:MainTabBarController.class]) {
        [(MainTabBarController *)self.tabBarController
            setQueueActivityPresentationVisible:NO animated:animated];
    }
}

- (void)beginSavedQueueRespringCountdown
{
    self.shouldBeginSavedQueueRespringCountdown = YES;
}

- (void)activityDidChange:(NSNotification *)note
{
    CNDQueueActivitySnapshot *snapshot =
        note.userInfo[PackageQueueActivitySnapshotUserInfoKey];
    if (![snapshot isKindOfClass:CNDQueueActivitySnapshot.class]) {
        snapshot = [PackageQueue sharedQueue].activitySnapshot;
    }
    [self.queueActivityView updateWithSnapshot:snapshot
                                   transaction:[PackageQueue sharedQueue].durableTransaction
                                      animated:YES];
}

- (void)queueDidChange:(NSNotification *)note
{
    (void)note;
    [self.queueActivityView updateWithSnapshot:
        [PackageQueue sharedQueue].activitySnapshot
                                   transaction:[PackageQueue sharedQueue].durableTransaction
                                      animated:YES];
    [self refreshFromQueueSnapshot];
}

- (void)refreshFromQueueSnapshot
{
    if (!self.expectsPackageQueueCompletion || self.completed ||
        self.respringCountdownActive || self.respringRetryAvailable) return;
    CNDQueueExecutionSnapshot *snapshot =
        [PackageQueue sharedQueue].executionSnapshot;
    if (snapshot.primaryAction == CNDQueuePrimaryActionRespring) {
        if (!self.activityPresentationAppeared) {
            self.shouldBeginSavedQueueRespringCountdown = YES;
            return;
        }
        [self startRespringCountdown];
        return;
    }
    if (self.statusLabel) {
        self.statusLabel.text = snapshot.activityStatus;
        self.statusLabel.accessibilityHint = snapshot.recoveryGuidance;
    }
}

- (void)startRespringCountdown
{
    if (self.completed || self.respringCountdownActive) return;
    self.respringCountdownActive = YES;
    self.modalInPresentation = YES;
    self.hideOrDoneButton.enabled = NO;
    if (self.expectsPackageQueueCompletion) {
        self.navigationItem.rightBarButtonItem = nil;
    }
    [self.spinner startAnimating];
    self.spinner.hidden = NO;
    NSUInteger generation = ++self.respringCountdownGeneration;
    [self runRespringCountdownValue:3 generation:generation];
}

- (void)didReceiveCompleteNotification:(NSNotification *)note
{
    if (self.completed) return;
    self.completed = YES;
    [self.spinner stopAnimating];
    self.spinner.hidden = YES;
    NSNumber *successValue = note.userInfo[kSettingsActionsDidCompleteSuccessKey];
    BOOL success = successValue != nil ? successValue.boolValue : YES;
    NSString *message = note.userInfo[kSettingsActionsDidCompleteMessageKey];
    if (self.expectsPackageQueueCompletion) {
        [self.queueActivityView showCompletionWithSuccess:success
                                                  message:message ?: @""];
    }
    self.statusLabel.text = message.length
        ? message
        : (success ? @"All tweaks applied in-session." : @"Failed — check the log above.");
    self.statusLabel.font = [UIFont systemFontOfSize:13.5 weight:UIFontWeightSemibold];
    self.statusLabel.textColor = success
        ? [UIColor colorWithRed:0.38 green:0.90 blue:0.55 alpha:1.0]
        : [UIColor colorWithRed:1.0 green:0.38 blue:0.32 alpha:1.0];
    self.title = success ? @"Complete" : @"Failed";
    self.hideOrDoneButton.title = @"Done";
    self.hideOrDoneButton.enabled = YES;
    if (self.expectsPackageQueueCompletion) {
        self.navigationItem.rightBarButtonItem = self.hideOrDoneButton;
    }
    if (success &&
        self.promptsForHideHomeBarRespring &&
        settings_hide_home_bar_respring_pending()) {
        [self scheduleHideHomeBarRespringPrompt];
    }
    if (success && self.promptsForSystemEditRespring) {
        [self scheduleSystemEditRespringPrompt];
    }
}

- (void)didReceiveReadyForRespringNotification:(NSNotification *)note
{
    (void)note;
    [self startRespringCountdown];
}

- (void)runRespringCountdownValue:(NSInteger)value
                        generation:(NSUInteger)generation
{
    if (!self.respringCountdownActive ||
        generation != self.respringCountdownGeneration) return;
    if (value <= 0) {
        self.statusLabel.text = @"Respringing now…";
        [self.queueActivityView showRespringCountdownValue:0];
        __weak typeof(self) weakSelf = self;
        settings_begin_system_edit_respring_with_completion(
            self, ^(BOOL started, NSString *message) {
                __strong typeof(weakSelf) self = weakSelf;
                if (!self || started) return;
                self.respringCountdownActive = NO;
                self.respringRetryAvailable = YES;
                self.respringCountdownGeneration++;
                self.modalInPresentation = NO;
                self.hideOrDoneButton.enabled = YES;
                [self.spinner stopAnimating];
                self.spinner.hidden = YES;
                self.title = @"Respring Pending";
                self.statusLabel.text = message.length
                    ? message
                    : @"Respring did not start. Tap Retry to continue the saved queue.";
                self.statusLabel.textColor =
                    [UIColor colorWithRed:1.0 green:0.55 blue:0.25 alpha:1.0];
                self.hideOrDoneButton.title = @"Retry";
                if (self.expectsPackageQueueCompletion) {
                    [self.queueActivityView showRespringFailure:
                        self.statusLabel.text ?: @""];
                    self.navigationItem.rightBarButtonItem =
                        self.hideOrDoneButton;
                }
            });
        return;
    }
    self.title = @"Respring Required";
    self.statusLabel.text = [NSString stringWithFormat:
        @"Pre-respring changes saved. Respringing in %ld…", (long)value];
    self.statusLabel.font =
        [UIFont systemFontOfSize:13.5 weight:UIFontWeightSemibold];
    self.statusLabel.textColor =
        [UIColor colorWithRed:0.55 green:0.65 blue:1.0 alpha:1.0];
    [self.queueActivityView showRespringCountdownValue:value];
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW,
                                 (int64_t)(NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{
        [self runRespringCountdownValue:value - 1 generation:generation];
    });
}

- (void)scheduleHideHomeBarRespringPrompt
{
    if (self.didPromptForHideHomeBarRespring) return;
    self.didPromptForHideHomeBarRespring = YES;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.35 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{
        if (!self.view.window) return;
        settings_present_hide_home_bar_respring_prompt(self);
    });
}

- (void)scheduleSystemEditRespringPrompt
{
    if (self.didPromptForSystemEditRespring) return;
    self.didPromptForSystemEditRespring = YES;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.35 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{
        if (!self.view.window) return;
        settings_begin_system_edit_respring(self);
    });
}

- (NSAttributedString *)buildBannerText {
    NSBundle *b = [NSBundle mainBundle];
    NSDictionary *info = b.infoDictionary;
    NSString *shortVer = info[@"CFBundleShortVersionString"] ?: @"?";
    NSString *build = info[@"CFBundleVersion"] ?: @"?";

    struct utsname u = {0};
    const char *machine = "device";
    if (uname(&u) == 0 && u.machine[0])
        machine = u.machine;
    NSString *ios = UIDevice.currentDevice.systemVersion ?: @"?";

    NSString *banner = [NSString stringWithFormat:
        @"     ╭───────────╮\n"
        @"     │ ▄▄▄▄▄▄▄▄▄ │\n"
        @"     ├───────────┤\n"
        @"     │ ░░░░░░░░░ │   K S L O P\n"
        @"     │ ░░░ K ░░░ │   %@ (%@)\n"
        @"     │ ░░░░░░░░░ │   %s • iOS %@\n"
        @"     │ ░░░░░░░░░ │\n"
        @"     ╰───────────╯",
        shortVer, build, machine, ios];

    NSMutableParagraphStyle *para = [[NSMutableParagraphStyle alloc] init];
    para.lineSpacing = 2.0;

    return [[NSAttributedString alloc] initWithString:banner attributes:@{
        NSFontAttributeName: [UIFont monospacedSystemFontOfSize:11.5 weight:UIFontWeightRegular],
        NSForegroundColorAttributeName: [UIColor colorWithWhite:0.86 alpha:1.0],
        NSParagraphStyleAttributeName: para,
    }];
}

- (void)didTapDone
{
    if (self.respringRetryAvailable && !self.respringCountdownActive) {
        self.respringRetryAvailable = NO;
        [self startRespringCountdown];
        return;
    }
    if (self.expectsPackageQueueCompletion && self.navigationController &&
        self.presentingViewController == nil) {
        if ([self.tabBarController isKindOfClass:MainTabBarController.class]) {
            [(MainTabBarController *)self.tabBarController
                setQueueActivityPresentationVisible:NO animated:YES];
        }
        NSMutableArray<__kindof UIViewController *> *stack =
            [self.navigationController.viewControllers mutableCopy];
        [stack removeObject:self];
        for (NSInteger index = (NSInteger)stack.count - 1; index >= 0; index--) {
            if ([stack[(NSUInteger)index]
                    isKindOfClass:QueueReviewViewController.class]) {
                [stack removeObjectAtIndex:(NSUInteger)index];
            }
        }
        [self.navigationController setViewControllers:stack animated:YES];
        return;
    }
    UIViewController *presenter = self.presentingViewController;
    UINavigationController *nav = [presenter isKindOfClass:UINavigationController.class]
        ? (UINavigationController *)presenter
        : presenter.navigationController;
    [self dismissViewControllerAnimated:YES completion:^{
        if (!nav) return;
        NSMutableArray<__kindof UIViewController *> *stack = [nav.viewControllers mutableCopy];
        NSInteger removed = 0;
        for (NSInteger i = (NSInteger)stack.count - 1; i >= 0; i--) {
            if ([stack[i] isKindOfClass:QueueReviewViewController.class]) {
                [stack removeObjectAtIndex:i];
                removed++;
            }
        }
        if (removed > 0) {
            [nav setViewControllers:stack animated:YES];
        }
    }];
}

@end
