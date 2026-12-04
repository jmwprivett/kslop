//
//  MainTabBarController.m
//  Cyanide
//

#import "MainTabBarController.h"
#import "QueuePopupBar.h"
#import "QueueReviewViewController.h"
#import "PackageQueue.h"
#import "DSKeepAlive.h"

static const CGFloat kPopupHeight  = 56.0;
static const CGFloat kPopupGap     = 8.0;
static const CGFloat kPopupPadding = 2.0;
static const CGFloat kKeepAliveBannerHeight = 22.0;

@interface CNDKeepAliveStatusBanner : UIView
@property (nonatomic, strong) UILabel *statusLabel;
- (void)refresh;
@end

@implementation CNDKeepAliveStatusBanner

- (instancetype)initWithFrame:(CGRect)frame
{
    self = [super initWithFrame:frame];
    if (!self) return nil;

    self.userInteractionEnabled = NO;
    self.accessibilityTraits = UIAccessibilityTraitStaticText;

    _statusLabel = [[UILabel alloc] initWithFrame:CGRectZero];
    _statusLabel.translatesAutoresizingMaskIntoConstraints = NO;
    _statusLabel.font = [UIFont monospacedSystemFontOfSize:10.0
                                                   weight:UIFontWeightSemibold];
    _statusLabel.textAlignment = NSTextAlignmentCenter;
    _statusLabel.textColor = UIColor.whiteColor;
    _statusLabel.adjustsFontForContentSizeCategory = YES;
    [self addSubview:_statusLabel];
    [NSLayoutConstraint activateConstraints:@[
        [_statusLabel.leadingAnchor constraintEqualToAnchor:self.leadingAnchor
                                                   constant:8.0],
        [_statusLabel.trailingAnchor constraintEqualToAnchor:self.trailingAnchor
                                                    constant:-8.0],
        [_statusLabel.centerYAnchor constraintEqualToAnchor:self.centerYAnchor],
    ]];
    [self refresh];
    return self;
}

- (void)refresh
{
    BOOL running = ds_keepalive_is_running();
    BOOL recovering = ds_keepalive_is_recovering();
    BOOL enabled = ds_keepalive_is_enabled();
    self.hidden = !enabled;
    self.accessibilityElementsHidden = !enabled;
    if (!enabled) return;

    if (running && !recovering) {
        self.statusLabel.text = @"●  KEEP ALIVE RUNNING";
        self.backgroundColor = [UIColor systemGreenColor];
        self.accessibilityLabel = @"Keep Alive running";
    } else {
        self.statusLabel.text = @"●  KEEP ALIVE RECOVERING";
        self.backgroundColor = [UIColor systemOrangeColor];
        self.accessibilityLabel = @"Keep Alive recovering";
    }
    self.statusLabel.textColor = UIColor.whiteColor;
}

@end

@interface MainTabBarController ()
@property (nonatomic, strong) QueuePopupBar *popupBar;
@property (nonatomic, copy) NSArray<NSLayoutConstraint *> *popupBarConstraints;
@property (nonatomic, strong) CNDKeepAliveStatusBanner *keepAliveStatusBanner;
@property (nonatomic, assign) BOOL queueActivityPresentationVisible;
@end

@implementation MainTabBarController

- (void)viewDidLoad
{
    [super viewDidLoad];

    self.popupBar = [[QueuePopupBar alloc] initWithFrame:CGRectZero];
    self.popupBar.translatesAutoresizingMaskIntoConstraints = NO;
    __weak typeof(self) weakSelf = self;
    self.popupBar.onTap = ^{ [weakSelf showQueueReview]; };
    [self.view addSubview:self.popupBar];

    self.keepAliveStatusBanner =
        [[CNDKeepAliveStatusBanner alloc] initWithFrame:CGRectZero];
    self.keepAliveStatusBanner.translatesAutoresizingMaskIntoConstraints = NO;
    [self.view addSubview:self.keepAliveStatusBanner];
    [NSLayoutConstraint activateConstraints:@[
        [self.keepAliveStatusBanner.leadingAnchor
            constraintEqualToAnchor:self.view.leadingAnchor],
        [self.keepAliveStatusBanner.trailingAnchor
            constraintEqualToAnchor:self.view.trailingAnchor],
        [self.keepAliveStatusBanner.topAnchor
            constraintEqualToAnchor:self.view.safeAreaLayoutGuide.topAnchor],
        [self.keepAliveStatusBanner.heightAnchor
            constraintEqualToConstant:kKeepAliveBannerHeight],
    ]];

    [self installPopupBarConstraintsIfReady];

    [[NSNotificationCenter defaultCenter] addObserver:self
                                             selector:@selector(queueDidChange:)
                                                 name:PackageQueueDidChangeNotification
                                               object:nil];
    [[NSNotificationCenter defaultCenter] addObserver:self
                                             selector:@selector(keepAliveDidChange:)
                                                 name:DSKeepAliveStateDidChangeNotification
                                               object:nil];
    [[NSNotificationCenter defaultCenter] addObserver:self
                                             selector:@selector(keepAliveDidChange:)
                                                 name:UIApplicationDidBecomeActiveNotification
                                               object:nil];
}

- (void)viewDidLayoutSubviews
{
    [super viewDidLayoutSubviews];
    [self installPopupBarConstraintsIfReady];
    [self.view bringSubviewToFront:self.keepAliveStatusBanner];
}

- (void)dealloc
{
    [[NSNotificationCenter defaultCenter] removeObserver:self];
}

- (BOOL)view:(UIView *)view sharesHierarchyWithView:(UIView *)otherView
{
    if (!view || !otherView) return NO;
    for (UIView *ancestor = view; ancestor; ancestor = ancestor.superview) {
        if ([otherView isDescendantOfView:ancestor]) return YES;
    }
    return NO;
}

- (void)installPopupBarConstraintsIfReady
{
    if (self.popupBarConstraints.count > 0) return;

    NSLayoutYAxisAnchor *bottomAnchor = self.view.safeAreaLayoutGuide.bottomAnchor;
    CGFloat bottomConstant = -kPopupGap;
    if ([self view:self.popupBar sharesHierarchyWithView:self.tabBar]) {
        bottomAnchor = self.tabBar.topAnchor;
    }

    self.popupBarConstraints = @[
        [self.popupBar.leadingAnchor  constraintEqualToAnchor:self.view.leadingAnchor  constant:12.0],
        [self.popupBar.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor constant:-12.0],
        [self.popupBar.bottomAnchor   constraintEqualToAnchor:bottomAnchor constant:bottomConstant],
        [self.popupBar.heightAnchor   constraintEqualToConstant:kPopupHeight],
    ];
    [NSLayoutConstraint activateConstraints:self.popupBarConstraints];
}

- (void)viewWillAppear:(BOOL)animated
{
    [super viewWillAppear:animated];
    [self.popupBar refreshFromQueueAnimated:NO];
    [self.keepAliveStatusBanner refresh];
    [self refreshChildInsetsAnimated:NO];
}

- (void)setViewControllers:(NSArray<UIViewController *> *)viewControllers animated:(BOOL)animated
{
    [super setViewControllers:viewControllers animated:animated];
    [self refreshChildInsetsAnimated:NO];
}

#pragma mark - Popup inset propagation

- (void)queueDidChange:(NSNotification *)note
{
    [self refreshChildInsetsAnimated:YES];
}

- (void)keepAliveDidChange:(NSNotification *)note
{
    (void)note;
    [self.keepAliveStatusBanner refresh];
    [self refreshChildInsetsAnimated:YES];
}

- (void)refreshChildInsetsAnimated:(BOOL)animated
{
    BOOL visible = [PackageQueue sharedQueue].pendingCount > 0 &&
        !self.queueActivityPresentationVisible;
    UIEdgeInsets insets = UIEdgeInsetsZero;
    if (!self.keepAliveStatusBanner.hidden) {
        insets.top = kKeepAliveBannerHeight;
    }
    if (visible) {
        insets.bottom = kPopupHeight + kPopupGap + kPopupPadding;
    }
    void (^apply)(void) = ^{
        for (UIViewController *vc in self.viewControllers) {
            vc.additionalSafeAreaInsets = insets;
        }
    };
    if (animated) {
        [UIView animateWithDuration:0.25 animations:apply];
    } else {
        apply();
    }
}

- (void)setQueueActivityPresentationVisible:(BOOL)visible animated:(BOOL)animated
{
    if (_queueActivityPresentationVisible == visible) return;
    _queueActivityPresentationVisible = visible;
    self.popupBar.presentationSuppressed = visible;
    [self refreshChildInsetsAnimated:animated];
}

- (void)showQueueReview
{
    UIViewController *selected = self.selectedViewController;
    UINavigationController *nav = [selected isKindOfClass:UINavigationController.class]
        ? (UINavigationController *)selected
        : selected.navigationController;
    if (!nav) return;

    // Don't re-push if it's already on top.
    if ([nav.topViewController isKindOfClass:QueueReviewViewController.class]) return;

    QueueReviewViewController *review = [[QueueReviewViewController alloc] init];
    [nav pushViewController:review animated:YES];
}

@end
