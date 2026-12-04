#import "CNDQueueActivityView.h"

#import "CNDQueuedActionCatalog.h"
#import "CNDDockAppCatalog.h"
#import "PackageCatalog.h"
#import "Package.h"
#import "../tweaks/snowboardlite.h"

#import <ImageIO/ImageIO.h>
#import <QuartzCore/QuartzCore.h>
#import <math.h>

static UIColor *CNDActivityPurple(void)
{
    return [UIColor colorWithRed:0.55 green:0.22 blue:1.0 alpha:1.0];
}

static UIColor *CNDActivityBlue(void)
{
    return [UIColor colorWithRed:0.25 green:0.55 blue:1.0 alpha:1.0];
}

static Package *CNDActivityPackageForAction(CNDQueuedAction *action)
{
    if (![action.kind isEqualToString:CNDQueuedActionKindPackage]) return nil;
    for (Package *package in [PackageCatalog allPackagesIncludingExperimental]) {
        if ([package.identifier isEqualToString:action.subjectIdentifier]) {
            return package;
        }
    }
    return nil;
}

static NSDictionary<NSString *, id> *CNDActivityPresentationForAction(
    CNDQueuedAction *action)
{
    if (!action) {
        return @{
            @"title": @"Preparing changes",
            @"detail": @"Validating the saved queue before anything is applied.",
            @"symbol": @"shippingbox.fill",
            @"color": CNDActivityPurple(),
        };
    }

    BOOL applying = [action.operation isEqualToString:
        CNDQueuedActionOperationInstall] ||
        [action.operation isEqualToString:CNDQueuedActionOperationApplyTheme];
    if ([action.kind isEqualToString:CNDQueuedActionKindSnowBoardRemix]) {
        BOOL applyTheme = [action.operation isEqualToString:
            CNDQueuedActionOperationApplyTheme];
        NSString *themeName = settings_snowboardlite_selected_theme_display_name();
        NSString *detail = applyTheme && themeName.length > 0
            ? [NSString stringWithFormat:
                @"Rendering and publishing icons from %@.", themeName]
            : (applyTheme
                ? @"Rendering and publishing the selected icon theme."
                : @"Returning journaled application icons to their verified stock state.");
        return @{
            @"title": applyTheme ? @"Applying SnowBoard theme" : @"Restoring application icons",
            @"detail": detail,
            @"symbol": applyTheme ? @"square.stack.3d.up.fill" : @"arrow.uturn.backward.circle.fill",
            @"color": CNDActivityPurple(),
        };
    }

    Package *package = CNDActivityPackageForAction(action);
    if (package) {
        NSString *title = nil;
        NSString *detail = nil;
        UIColor *color = CNDActivityBlue();
        switch (package.kind) {
            case PackageInstallKindControlCenterTheming:
                title = applying ? @"Applying Control Center theme" : @"Restoring Control Center resources";
                detail = applying
                    ? @"Writing the selected Control Center resources with rollback data."
                    : @"Restoring the preserved Control Center resources.";
                color = [UIColor systemIndigoColor];
                break;
            case PackageInstallKindFontChanger:
                title = applying ? @"Applying system fonts" : @"Restoring system fonts";
                detail = applying
                    ? @"Installing the selected font family before the shared respring."
                    : @"Returning the system font files to their saved originals.";
                color = [UIColor systemPinkColor];
                break;
            case PackageInstallKindHideHomeBar:
                title = applying ? @"Hiding the Home Bar" : @"Restoring the Home Bar";
                detail = @"Updating the protected system asset before respring.";
                color = [UIColor systemOrangeColor];
                break;
            case PackageInstallKindNanoRegistry:
                title = applying ? @"Applying Watch compatibility" : @"Restoring Watch compatibility";
                detail = @"Updating the pairing compatibility preferences and synchronizing them safely.";
                color = [UIColor systemTealColor];
                break;
            case PackageInstallKindCallRecordingSound:
                title = applying ? @"Silencing disclosure sounds" : @"Restoring disclosure sounds";
                detail = applying
                    ? @"Preserving the originals, then installing the selected silent resources."
                    : @"Restoring the preserved CallServices audio resources.";
                color = [UIColor systemOrangeColor];
                break;
            case PackageInstallKindOTA:
                title = applying ? @"Disabling OTA updates" : @"Enabling OTA updates";
                detail = @"Updating the system update policy and verifying the requested state.";
                color = [UIColor systemBlueColor];
                break;
            case PackageInstallKindToggle:
                title = [NSString stringWithFormat:@"%@ %@",
                    applying ? @"Activating" : @"Deactivating",
                    package.name ?: @"tweak"];
                detail = applying
                    ? @"Applying its current configuration to the active system session."
                    : @"Removing its live configuration from the active system session.";
                color = [UIColor systemCyanColor];
                break;
            case PackageInstallKindDirectTool:
            case PackageInstallKindLockscreenGlyphs:
                break;
        }
        return @{
            @"title": title ?: (package.name ?: @"Applying queued change"),
            @"detail": detail ?: @"Applying the queued package operation.",
            @"symbol": package.symbolName.length > 0 ? package.symbolName : @"shippingbox.fill",
            @"color": color,
        };
    }

    // Legacy/abandoned standalone actions intentionally receive only this safe
    // fallback. They retain queue compatibility without bespoke presentation.
    return @{
        @"title": @"Applying queued system action",
        @"detail": @"Running the saved system operation and recording its checkpoint.",
        @"symbol": @"gearshape.2.fill",
        @"color": [UIColor systemGrayColor],
    };
}

static NSString *CNDActivityPhaseDescription(NSString *phase,
                                             NSString *applicationName,
                                             NSUInteger completed,
                                             NSUInteger total)
{
    NSString *name = applicationName.length > 0 ? applicationName : nil;
    NSString *count = total > 0
        ? [NSString stringWithFormat:@"%lu of %lu",
            (unsigned long)MIN(completed + (name ? 1 : 0), total),
            (unsigned long)total]
        : nil;
    if ([phase isEqualToString:@"cataloging"]) return @"Finding installed applications…";
    if ([phase isEqualToString:@"matching"]) return @"Matching installed apps with the selected theme…";
    if ([phase isEqualToString:@"preflighting"]) {
        return name ? [NSString stringWithFormat:@"Checking %@%@%@", name,
            count ? @" · " : @"", count ?: @""] : @"Checking icon targets…";
    }
    if ([phase isEqualToString:@"rendering"]) {
        return name ? [NSString stringWithFormat:@"Preparing %@%@%@", name,
            count ? @" · " : @"", count ?: @""] : @"Preparing themed icons…";
    }
    if ([phase isEqualToString:@"publishing"] ||
        [phase isEqualToString:@"applying"] ||
        [phase isEqualToString:@"processing"]) {
        return name ? [NSString stringWithFormat:@"Applying %@%@%@", name,
            count ? @" · " : @"", count ?: @""] : @"Applying the current change…";
    }
    if ([phase isEqualToString:@"restoring"]) {
        return name ? [NSString stringWithFormat:@"Restoring %@%@%@", name,
            count ? @" · " : @"", count ?: @""] : @"Restoring application icons…";
    }
    if ([phase isEqualToString:@"rebasing-update"]) {
        return name ? [NSString stringWithFormat:@"Updating %@%@%@", name,
            count ? @" · " : @"", count ?: @""] : @"Updating saved icon checkpoints…";
    }
    if ([phase isEqualToString:@"finalizing-session"] ||
        [phase isEqualToString:@"finalizing"]) return @"Verifying the completed icon session…";
    if ([phase isEqualToString:@"installing-icon-fixes"]) return @"Installing the icon presentation mappings…";
    if ([phase isEqualToString:@"restoring-icon-fixes"]) return @"Restoring the icon presentation mappings…";
    if ([phase isEqualToString:@"applying-runtime-changes"]) return @"Applying the queued runtime configuration…";
    if ([phase isEqualToString:@"verifying-respring"]) return @"Verifying the new SpringBoard session…";
    if ([phase isEqualToString:@"action-completed"]) return @"Change applied and checkpointed.";
    if ([phase isEqualToString:@"ready-for-respring"]) return @"Changes are safely saved and ready for respring.";
    return @"Applying the saved queue…";
}

@interface CNDActivityHeroView : UIView
@property (nonatomic, strong) CAShapeLayer *trackLayer;
@property (nonatomic, strong) CAShapeLayer *progressLayer;
@property (nonatomic, strong) CAGradientLayer *gradientLayer;
@property (nonatomic, strong) UIImageView *imageView;
@property (nonatomic, strong) UIColor *accentColor;
- (void)setProgress:(CGFloat)progress animated:(BOOL)animated;
- (void)setImage:(nullable UIImage *)image
       symbolName:(NSString *)symbolName
            color:(UIColor *)color
         animated:(BOOL)animated;
@end

@implementation CNDActivityHeroView

- (instancetype)initWithFrame:(CGRect)frame
{
    if ((self = [super initWithFrame:frame])) {
        self.isAccessibilityElement = YES;
        self.backgroundColor = UIColor.clearColor;

        _trackLayer = [CAShapeLayer layer];
        _trackLayer.fillColor = UIColor.clearColor.CGColor;
        _trackLayer.strokeColor = [UIColor colorWithWhite:1.0 alpha:0.10].CGColor;
        _trackLayer.lineWidth = 13.0;
        [self.layer addSublayer:_trackLayer];

        _progressLayer = [CAShapeLayer layer];
        _progressLayer.fillColor = UIColor.clearColor.CGColor;
        _progressLayer.strokeColor = UIColor.whiteColor.CGColor;
        _progressLayer.lineWidth = 13.0;
        _progressLayer.lineCap = kCALineCapRound;
        _progressLayer.strokeEnd = 0.08;

        _gradientLayer = [CAGradientLayer layer];
        if (@available(iOS 12.0, *)) _gradientLayer.type = kCAGradientLayerConic;
        _gradientLayer.startPoint = CGPointMake(0.5, 0.5);
        _gradientLayer.endPoint = CGPointMake(0.5, 0.0);
        _gradientLayer.mask = _progressLayer;
        [self.layer addSublayer:_gradientLayer];

        _imageView = [[UIImageView alloc] initWithFrame:CGRectZero];
        _imageView.contentMode = UIViewContentModeScaleAspectFit;
        _imageView.layer.cornerRadius = 22.0;
        _imageView.layer.cornerCurve = kCACornerCurveContinuous;
        _imageView.clipsToBounds = YES;
        [self addSubview:_imageView];
        [self setAccentColor:CNDActivityPurple()];
    }
    return self;
}

- (void)layoutSubviews
{
    [super layoutSubviews];
    self.trackLayer.frame = self.bounds;
    self.gradientLayer.frame = self.bounds;
    self.progressLayer.frame = self.bounds;
    CGPoint center = CGPointMake(CGRectGetMidX(self.bounds), CGRectGetMidY(self.bounds));
    CGFloat radius = MAX(1.0, MIN(self.bounds.size.width, self.bounds.size.height) / 2.0 - 9.0);
    UIBezierPath *path = [UIBezierPath bezierPathWithArcCenter:center
                                                       radius:radius
                                                   startAngle:-M_PI_2
                                                     endAngle:(M_PI * 1.5)
                                                    clockwise:YES];
    self.trackLayer.path = path.CGPath;
    self.progressLayer.path = path.CGPath;
    CGFloat iconSide = MIN(self.bounds.size.width, self.bounds.size.height) * 0.43;
    self.imageView.frame = CGRectMake(center.x - iconSide / 2.0,
                                      center.y - iconSide / 2.0,
                                      iconSide, iconSide);
}

- (void)setAccentColor:(UIColor *)accentColor
{
    _accentColor = accentColor ?: CNDActivityPurple();
    UIColor *bright = [_accentColor colorWithAlphaComponent:1.0];
    UIColor *soft = [_accentColor colorWithAlphaComponent:0.25];
    self.gradientLayer.colors = @[(id)soft.CGColor, (id)bright.CGColor,
                                  (id)bright.CGColor, (id)soft.CGColor];
    self.imageView.layer.shadowColor = bright.CGColor;
    self.imageView.layer.shadowOpacity = 0.55;
    self.imageView.layer.shadowRadius = 16.0;
    self.imageView.layer.shadowOffset = CGSizeZero;
}

- (void)setProgress:(CGFloat)progress animated:(BOOL)animated
{
    progress = MAX(0.04, MIN(1.0, progress));
    [CATransaction begin];
    [CATransaction setAnimationDuration:animated && !UIAccessibilityIsReduceMotionEnabled()
        ? 0.35 : 0.0];
    self.progressLayer.strokeEnd = progress;
    [CATransaction commit];

    [self.gradientLayer removeAnimationForKey:@"activity-rotation"];
    if (progress < 0.999 && !UIAccessibilityIsReduceMotionEnabled()) {
        CABasicAnimation *rotation = [CABasicAnimation animationWithKeyPath:@"transform.rotation.z"];
        rotation.fromValue = @0;
        rotation.toValue = @(M_PI * 2.0);
        rotation.duration = 2.4;
        rotation.repeatCount = HUGE_VALF;
        [self.gradientLayer addAnimation:rotation forKey:@"activity-rotation"];
    }
    self.accessibilityValue = [NSString stringWithFormat:@"%ld percent",
        (long)llround(progress * 100.0)];
}

- (void)setImage:(UIImage *)image
       symbolName:(NSString *)symbolName
            color:(UIColor *)color
         animated:(BOOL)animated
{
    UIImage *next = image;
    if (!next) {
        UIImageSymbolConfiguration *configuration = [UIImageSymbolConfiguration
            configurationWithPointSize:52.0 weight:UIImageSymbolWeightSemibold];
        next = [UIImage systemImageNamed:symbolName ?: @"shippingbox.fill"
                       withConfiguration:configuration];
    }
    void (^changes)(void) = ^{
        self.imageView.image = next;
        self.imageView.tintColor = color;
        self.imageView.backgroundColor = image
            ? [UIColor colorWithWhite:1.0 alpha:0.04] : UIColor.clearColor;
    };
    if (animated && !UIAccessibilityIsReduceMotionEnabled()) {
        [UIView transitionWithView:self.imageView duration:0.22
                           options:UIViewAnimationOptionTransitionCrossDissolve |
                                   UIViewAnimationOptionBeginFromCurrentState
                        animations:changes completion:nil];
    } else {
        changes();
    }
}

@end

@interface CNDQueueActivityView ()
@property (nonatomic, strong) UIScrollView *scrollView;
@property (nonatomic, strong) UIStackView *contentStack;
@property (nonatomic, strong) CNDActivityHeroView *heroView;
@property (nonatomic, strong) UILabel *headlineLabel;
@property (nonatomic, strong) UILabel *detailLabel;
@property (nonatomic, strong) UILabel *progressLabel;
@property (nonatomic, strong) UIStackView *stepsStack;
@property (nonatomic, copy) NSDictionary<NSString *, NSData *> *themeIcons;
@property (nonatomic, copy) NSDictionary<NSString *, NSString *> *displayNames;
@property (nonatomic, strong) NSCache<NSString *, UIImage *> *imageCache;
@property (nonatomic, assign) BOOL assetLoadStarted;
@property (nonatomic, strong) CNDQueueActivitySnapshot *lastSnapshot;
@property (nonatomic, strong) CNDQueuedTransaction *lastTransaction;
@end

@implementation CNDQueueActivityView

- (instancetype)initWithFrame:(CGRect)frame
{
    if ((self = [super initWithFrame:frame])) {
        self.backgroundColor = [UIColor colorWithRed:0.02 green:0.025 blue:0.04 alpha:1.0];
        _imageCache = [[NSCache alloc] init];
        _imageCache.countLimit = 24;
        [self buildInterface];
    }
    return self;
}

- (UILabel *)labelWithTextStyle:(UIFontTextStyle)style weight:(UIFontWeight)weight
{
    UILabel *label = [[UILabel alloc] init];
    label.translatesAutoresizingMaskIntoConstraints = NO;
    UIFontDescriptor *descriptor = [UIFontDescriptor preferredFontDescriptorWithTextStyle:style];
    label.font = [UIFont systemFontOfSize:descriptor.pointSize weight:weight];
    label.adjustsFontForContentSizeCategory = YES;
    label.textColor = UIColor.whiteColor;
    return label;
}

- (void)buildInterface
{
    self.scrollView = [[UIScrollView alloc] init];
    self.scrollView.translatesAutoresizingMaskIntoConstraints = NO;
    self.scrollView.alwaysBounceVertical = YES;
    [self addSubview:self.scrollView];

    self.contentStack = [[UIStackView alloc] init];
    self.contentStack.translatesAutoresizingMaskIntoConstraints = NO;
    self.contentStack.axis = UILayoutConstraintAxisVertical;
    self.contentStack.alignment = UIStackViewAlignmentFill;
    self.contentStack.spacing = 16.0;
    [self.scrollView addSubview:self.contentStack];

    self.heroView = [[CNDActivityHeroView alloc] initWithFrame:CGRectZero];
    self.heroView.translatesAutoresizingMaskIntoConstraints = NO;
    [self.heroView.widthAnchor constraintEqualToConstant:184.0].active = YES;
    [self.heroView.heightAnchor constraintEqualToConstant:184.0].active = YES;
    UIView *heroContainer = [[UIView alloc] init];
    [heroContainer addSubview:self.heroView];
    [NSLayoutConstraint activateConstraints:@[
        [self.heroView.centerXAnchor constraintEqualToAnchor:heroContainer.centerXAnchor],
        [self.heroView.topAnchor constraintEqualToAnchor:heroContainer.topAnchor constant:4.0],
        [self.heroView.bottomAnchor constraintEqualToAnchor:heroContainer.bottomAnchor constant:-2.0],
    ]];
    [self.contentStack addArrangedSubview:heroContainer];

    self.headlineLabel = [self labelWithTextStyle:UIFontTextStyleTitle2
                                           weight:UIFontWeightBold];
    self.headlineLabel.textAlignment = NSTextAlignmentCenter;
    self.headlineLabel.numberOfLines = 0;
    [self.contentStack addArrangedSubview:self.headlineLabel];

    self.detailLabel = [self labelWithTextStyle:UIFontTextStyleBody
                                         weight:UIFontWeightRegular];
    self.detailLabel.textAlignment = NSTextAlignmentCenter;
    self.detailLabel.numberOfLines = 0;
    self.detailLabel.textColor = [UIColor colorWithWhite:0.68 alpha:1.0];
    [self.contentStack addArrangedSubview:self.detailLabel];

    self.progressLabel = [self labelWithTextStyle:UIFontTextStyleFootnote
                                           weight:UIFontWeightSemibold];
    self.progressLabel.textAlignment = NSTextAlignmentCenter;
    self.progressLabel.textColor = [UIColor colorWithWhite:0.55 alpha:1.0];
    self.progressLabel.numberOfLines = 0;
    [self.contentStack addArrangedSubview:self.progressLabel];

    self.stepsStack = [[UIStackView alloc] init];
    self.stepsStack.axis = UILayoutConstraintAxisVertical;
    self.stepsStack.spacing = 10.0;
    [self.contentStack addArrangedSubview:self.stepsStack];

    UILabel *logHint = [self labelWithTextStyle:UIFontTextStyleFootnote
                                         weight:UIFontWeightRegular];
    logHint.text = @"The complete technical output remains available live in the Log tab.";
    logHint.textAlignment = NSTextAlignmentCenter;
    logHint.numberOfLines = 0;
    logHint.textColor = [UIColor colorWithWhite:0.43 alpha:1.0];
    [self.contentStack addArrangedSubview:logHint];

    [NSLayoutConstraint activateConstraints:@[
        [self.scrollView.topAnchor constraintEqualToAnchor:self.topAnchor],
        [self.scrollView.leadingAnchor constraintEqualToAnchor:self.leadingAnchor],
        [self.scrollView.trailingAnchor constraintEqualToAnchor:self.trailingAnchor],
        [self.scrollView.bottomAnchor constraintEqualToAnchor:self.bottomAnchor],
        [self.contentStack.topAnchor constraintEqualToAnchor:self.scrollView.contentLayoutGuide.topAnchor constant:18.0],
        [self.contentStack.leadingAnchor constraintEqualToAnchor:self.scrollView.frameLayoutGuide.leadingAnchor constant:20.0],
        [self.contentStack.trailingAnchor constraintEqualToAnchor:self.scrollView.frameLayoutGuide.trailingAnchor constant:-20.0],
        [self.contentStack.bottomAnchor constraintEqualToAnchor:self.scrollView.contentLayoutGuide.bottomAnchor constant:-28.0],
    ]];
}

- (UIImage *)thumbnailForBundleIdentifier:(NSString *)bundleIdentifier
{
    NSString *key = bundleIdentifier.lowercaseString;
    if (key.length == 0) return nil;
    UIImage *cached = [self.imageCache objectForKey:key];
    if (cached) return cached;
    NSData *data = self.themeIcons[key];
    if (data.length == 0) return nil;
    CGImageSourceRef source = CGImageSourceCreateWithData((__bridge CFDataRef)data, nil);
    if (!source) return nil;
    NSDictionary *options = @{
        (__bridge NSString *)kCGImageSourceCreateThumbnailFromImageAlways: @YES,
        (__bridge NSString *)kCGImageSourceCreateThumbnailWithTransform: @YES,
        (__bridge NSString *)kCGImageSourceThumbnailMaxPixelSize: @160,
    };
    CGImageRef imageRef = CGImageSourceCreateThumbnailAtIndex(
        source, 0, (__bridge CFDictionaryRef)options);
    CFRelease(source);
    if (!imageRef) return nil;
    UIImage *image = [UIImage imageWithCGImage:imageRef scale:UIScreen.mainScreen.scale
                                   orientation:UIImageOrientationUp];
    CGImageRelease(imageRef);
    if (image) [self.imageCache setObject:image forKey:key];
    return image;
}

- (void)prepareSnowBoardAssetsIfNeededForTransaction:
    (CNDQueuedTransaction *)transaction
{
    if (self.assetLoadStarted) return;
    BOOL containsSnowBoard = NO;
    for (CNDQueuedAction *action in transaction.actions) {
        if ([action.kind isEqualToString:CNDQueuedActionKindSnowBoardRemix]) {
            containsSnowBoard = YES;
            break;
        }
    }
    if (!containsSnowBoard) return;
    self.assetLoadStarted = YES;
    __weak typeof(self) weakSelf = self;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        NSDictionary<NSString *, NSData *> *icons =
            settings_sbl_selected_theme_data() ?: @{};
        NSMutableDictionary<NSString *, NSData *> *foldedIcons =
            [NSMutableDictionary dictionaryWithCapacity:icons.count];
        [icons enumerateKeysAndObjectsUsingBlock:
            ^(NSString *key, NSData *data, BOOL *stop) {
                (void)stop;
                if ([key isKindOfClass:NSString.class] &&
                    [data isKindOfClass:NSData.class]) {
                    foldedIcons[key.lowercaseString] = data;
                }
            }];
        NSMutableDictionary<NSString *, NSString *> *names =
            [NSMutableDictionary dictionary];
        for (CNDDockApplication *application in
             [CNDDockAppCatalog installedApplications]) {
            if (application.bundleIdentifier.length > 0 &&
                application.displayName.length > 0) {
                names[application.bundleIdentifier.lowercaseString] =
                    application.displayName;
            }
        }
        dispatch_async(dispatch_get_main_queue(), ^{
            __strong typeof(weakSelf) self = weakSelf;
            if (!self) return;
            self.themeIcons = [foldedIcons copy];
            self.displayNames = [names copy];
            if (self.lastSnapshot) {
                [self updateWithSnapshot:self.lastSnapshot
                             transaction:self.lastTransaction
                                animated:YES];
            }
        });
    });
}

- (UIView *)stepViewWithTitle:(NSString *)title
                        detail:(NSString *)detail
                         state:(NSString *)state
                         color:(UIColor *)color
                    symbolName:(NSString *)symbolName
{
    UIView *card = [[UIView alloc] init];
    card.backgroundColor = [UIColor colorWithWhite:1.0 alpha:
        [state isEqualToString:@"current"] ? 0.10 : 0.055];
    card.layer.cornerRadius = 17.0;
    card.layer.cornerCurve = kCACornerCurveContinuous;
    card.layer.borderWidth = [state isEqualToString:@"current"] ? 1.2 : 0.5;
    card.layer.borderColor = ([state isEqualToString:@"current"]
        ? color : [UIColor colorWithWhite:1.0 alpha:0.09]).CGColor;

    NSString *statusSymbol = symbolName;
    UIColor *statusColor = color;
    if ([state isEqualToString:@"completed"]) {
        statusSymbol = @"checkmark.circle.fill";
        statusColor = [UIColor systemGreenColor];
    } else if ([state isEqualToString:@"failed"]) {
        statusSymbol = @"xmark.circle.fill";
        statusColor = [UIColor systemRedColor];
    } else if ([state isEqualToString:@"pending"]) {
        statusSymbol = @"circle";
        statusColor = [UIColor colorWithWhite:0.45 alpha:1.0];
    }
    UIImageView *icon = [[UIImageView alloc] initWithImage:
        [UIImage systemImageNamed:statusSymbol ?: @"circle"]];
    icon.translatesAutoresizingMaskIntoConstraints = NO;
    icon.tintColor = statusColor;
    icon.contentMode = UIViewContentModeScaleAspectFit;
    [card addSubview:icon];

    UILabel *titleLabel = [self labelWithTextStyle:UIFontTextStyleBody
                                             weight:UIFontWeightSemibold];
    titleLabel.text = title;
    titleLabel.numberOfLines = 1;
    UILabel *detailText = [self labelWithTextStyle:UIFontTextStyleSubheadline
                                            weight:UIFontWeightRegular];
    detailText.text = detail;
    detailText.numberOfLines = 2;
    detailText.textColor = [UIColor colorWithWhite:0.60 alpha:1.0];
    [card addSubview:titleLabel];
    [card addSubview:detailText];
    [NSLayoutConstraint activateConstraints:@[
        [icon.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:16.0],
        [icon.centerYAnchor constraintEqualToAnchor:card.centerYAnchor],
        [icon.widthAnchor constraintEqualToConstant:30.0],
        [icon.heightAnchor constraintEqualToConstant:30.0],
        [titleLabel.leadingAnchor constraintEqualToAnchor:icon.trailingAnchor constant:14.0],
        [titleLabel.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-14.0],
        [titleLabel.topAnchor constraintEqualToAnchor:card.topAnchor constant:13.0],
        [detailText.leadingAnchor constraintEqualToAnchor:titleLabel.leadingAnchor],
        [detailText.trailingAnchor constraintEqualToAnchor:titleLabel.trailingAnchor],
        [detailText.topAnchor constraintEqualToAnchor:titleLabel.bottomAnchor constant:2.0],
        [detailText.bottomAnchor constraintEqualToAnchor:card.bottomAnchor constant:-13.0],
        [card.heightAnchor constraintGreaterThanOrEqualToConstant:70.0],
    ]];
    card.accessibilityLabel = [NSString stringWithFormat:@"%@. %@. %@",
        title, detail, state];
    return card;
}

- (void)rebuildStepsForSnapshot:(CNDQueueActivitySnapshot *)snapshot
                     transaction:(CNDQueuedTransaction *)transaction
                     phaseDetail:(NSString *)phaseDetail
{
    for (UIView *view in self.stepsStack.arrangedSubviews.copy) {
        [self.stepsStack removeArrangedSubview:view];
        [view removeFromSuperview];
    }
    BOOL preparing = snapshot.state == CNDQueueActivityStateIdle ||
        snapshot.state == CNDQueueActivityStatePreparing;
    [self.stepsStack addArrangedSubview:[self stepViewWithTitle:@"Preparing changes"
        detail:@"Queue loaded and validated"
        state:preparing ? @"current" : @"completed"
        color:CNDActivityPurple() symbolName:@"checkmark.shield.fill"]];

    for (CNDQueuedAction *action in transaction.actions) {
        NSDictionary *presentation = CNDActivityPresentationForAction(action);
        BOOL current = [snapshot.actionRecordIdentifier
            isEqualToString:action.recordIdentifier] &&
            (snapshot.state == CNDQueueActivityStateRunning ||
             snapshot.state == CNDQueueActivityStateWaiting);
        NSString *state = @"pending";
        if (action.state == CNDQueuedActionStateSucceeded) state = @"completed";
        else if (action.state == CNDQueuedActionStateFailed) state = @"failed";
        else if (current) state = @"current";
        NSString *detail = current ? phaseDetail : presentation[@"detail"];
        [self.stepsStack addArrangedSubview:[self
            stepViewWithTitle:presentation[@"title"]
            detail:detail
            state:state
            color:presentation[@"color"]
            symbolName:presentation[@"symbol"]]];
    }

    BOOL needsRespring = transaction.preRespringSpringBoardPID > 1;
    for (CNDQueuedAction *action in transaction.actions) {
        if (action.phase != CNDQueuedActionPhaseAutomatic) needsRespring = YES;
    }
    NSString *finalState = @"pending";
    if (snapshot.state == CNDQueueActivityStateReadyForRespring) finalState = @"current";
    else if (snapshot.state == CNDQueueActivityStateCompleted) finalState = @"completed";
    else if (snapshot.state == CNDQueueActivityStateFailed) finalState = @"failed";
    [self.stepsStack addArrangedSubview:[self
        stepViewWithTitle:needsRespring ? @"Respring" : @"Finishing"
        detail:needsRespring
            ? @"Restarting the interface after every checkpoint is safely stored"
            : @"Saving the final queue state"
        state:finalState
        color:CNDActivityBlue()
        symbolName:needsRespring ? @"arrow.clockwise" : @"checkmark.seal.fill"]];
}

- (void)updateWithSnapshot:(CNDQueueActivitySnapshot *)snapshot
               transaction:(CNDQueuedTransaction *)transaction
                  animated:(BOOL)animated
{
    if (!snapshot) return;
    if (!transaction) transaction = self.lastTransaction;
    self.lastSnapshot = snapshot;
    if (transaction) self.lastTransaction = transaction;
    [self prepareSnowBoardAssetsIfNeededForTransaction:transaction];

    CNDQueuedAction *activeAction = nil;
    for (CNDQueuedAction *action in transaction.actions) {
        if ([action.recordIdentifier isEqualToString:
             snapshot.actionRecordIdentifier]) {
            activeAction = action;
            break;
        }
    }
    NSDictionary *presentation = CNDActivityPresentationForAction(activeAction);
    UIColor *color = presentation[@"color"] ?: CNDActivityPurple();
    NSString *applicationName = snapshot.bundleIdentifier.length > 0
        ? self.displayNames[snapshot.bundleIdentifier.lowercaseString] : nil;
    if (applicationName.length == 0 && snapshot.bundleIdentifier.length > 0) {
        applicationName = snapshot.bundleIdentifier;
    }
    NSString *phaseDetail = snapshot.message.length > 0
        ? snapshot.message
        : CNDActivityPhaseDescription(snapshot.phase, applicationName,
            snapshot.completedUnitCount, snapshot.totalUnitCount);

    NSUInteger totalActions = MAX(snapshot.totalActionCount,
        transaction.actions.count);
    self.headlineLabel.text = presentation[@"title"];
    self.detailLabel.text = presentation[@"detail"];
    self.progressLabel.text = phaseDetail;
    self.heroView.accentColor = color;

    CGFloat innerFraction = 0.18;
    if (snapshot.totalUnitCount > 0) {
        innerFraction = MIN(1.0,
            (CGFloat)snapshot.completedUnitCount /
            (CGFloat)snapshot.totalUnitCount);
        if (snapshot.bundleIdentifier.length > 0 && innerFraction < 1.0) {
            innerFraction = MIN(1.0, innerFraction +
                0.45 / (CGFloat)snapshot.totalUnitCount);
        }
    }
    CGFloat progress = totalActions > 0
        ? ((CGFloat)snapshot.completedActionCount + innerFraction) /
            (CGFloat)totalActions
        : 0.08;
    if (snapshot.state == CNDQueueActivityStatePreparing) progress = MAX(0.06, progress);
    if (snapshot.state == CNDQueueActivityStateReadyForRespring) progress = 0.96;
    if (snapshot.state == CNDQueueActivityStateCompleted) progress = 1.0;
    [self.heroView setProgress:progress animated:animated];

    UIImage *appIcon = nil;
    if ([activeAction.kind isEqualToString:CNDQueuedActionKindSnowBoardRemix] &&
        snapshot.bundleIdentifier.length > 0) {
        appIcon = [self thumbnailForBundleIdentifier:snapshot.bundleIdentifier];
    }
    [self.heroView setImage:appIcon
                 symbolName:presentation[@"symbol"]
                      color:appIcon ? UIColor.whiteColor : color
                   animated:animated];
    self.heroView.accessibilityLabel = [NSString stringWithFormat:@"%@. %@",
        self.headlineLabel.text ?: @"Applying changes", phaseDetail];

    [self rebuildStepsForSnapshot:snapshot transaction:transaction
                       phaseDetail:phaseDetail];
}

- (void)showRespringCountdownValue:(NSInteger)value
{
    UIColor *color = CNDActivityBlue();
    self.heroView.accentColor = color;
    [self.heroView setProgress:0.98 animated:YES];
    [self.heroView setImage:nil symbolName:@"arrow.clockwise"
                      color:color animated:YES];
    self.headlineLabel.text = value > 0
        ? [NSString stringWithFormat:@"Respringing in %ld", (long)value]
        : @"Respringing now…";
    self.detailLabel.text = @"Every completed action is saved. Cyanide will continue only from unfinished checkpoints.";
    self.progressLabel.text = @"Keep Cyanide open until the interface restarts.";
}

- (void)showRespringFailure:(NSString *)message
{
    UIColor *color = [UIColor systemOrangeColor];
    self.heroView.accentColor = color;
    [self.heroView setImage:nil symbolName:@"arrow.clockwise.circle.fill"
                      color:color animated:YES];
    self.headlineLabel.text = @"Respring still required";
    self.detailLabel.text = message.length > 0 ? message :
        @"The respring did not start. Your saved queue is still intact.";
    self.progressLabel.text = @"Tap Retry when you are ready.";
}

- (void)showCompletionWithSuccess:(BOOL)success message:(NSString *)message
{
    UIColor *color = success ? [UIColor systemGreenColor] : [UIColor systemRedColor];
    self.heroView.accentColor = color;
    [self.heroView setProgress:success ? 1.0 : 0.96 animated:YES];
    [self.heroView setImage:nil
                 symbolName:success ? @"checkmark.circle.fill" : @"xmark.circle.fill"
                      color:color animated:YES];
    self.headlineLabel.text = success ? @"Changes applied" : @"Action stopped";
    self.detailLabel.text = message.length > 0 ? message :
        (success ? @"Every queued change completed." :
         @"The unfinished saved queue can be reviewed and retried.");
    self.progressLabel.text = success
        ? @"The complete technical record is available in Log."
        : @"Open Log for the complete failure details.";
}

@end
