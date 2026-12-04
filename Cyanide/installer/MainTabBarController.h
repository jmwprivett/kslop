//
//  MainTabBarController.h
//  Cyanide
//
//  Hosts the QueuePopupBar above the system tab bar and routes the tap to
//  push the queue-review screen onto the active tab's nav stack.
//

#import <UIKit/UIKit.h>

NS_ASSUME_NONNULL_BEGIN

@interface MainTabBarController : UITabBarController
- (void)setQueueActivityPresentationVisible:(BOOL)visible animated:(BOOL)animated;
@end

NS_ASSUME_NONNULL_END
