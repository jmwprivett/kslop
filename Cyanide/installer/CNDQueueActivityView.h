#import <UIKit/UIKit.h>

#import "CNDQueueActivitySnapshot.h"
#import "CNDQueuedTransaction.h"

NS_ASSUME_NONNULL_BEGIN

/// User-facing synopsis for a durable queue run. This view consumes only typed
/// queue progress; the complete technical stream remains owned by the Log tab.
@interface CNDQueueActivityView : UIView

- (void)updateWithSnapshot:(CNDQueueActivitySnapshot *)snapshot
               transaction:(nullable CNDQueuedTransaction *)transaction
                  animated:(BOOL)animated;
- (void)showRespringCountdownValue:(NSInteger)value;
- (void)showRespringFailure:(NSString *)message;
- (void)showCompletionWithSuccess:(BOOL)success message:(NSString *)message;

@end

NS_ASSUME_NONNULL_END
