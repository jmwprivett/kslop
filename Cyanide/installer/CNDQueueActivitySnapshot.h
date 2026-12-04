#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

typedef NS_ENUM(NSInteger, CNDQueueActivityState) {
    CNDQueueActivityStateIdle = 0,
    CNDQueueActivityStatePreparing,
    CNDQueueActivityStateRunning,
    CNDQueueActivityStateWaiting,
    CNDQueueActivityStateReadyForRespring,
    CNDQueueActivityStateCompleted,
    CNDQueueActivityStateFailed,
};

FOUNDATION_EXPORT NSString *CNDQueueActivityStateName(
    CNDQueueActivityState state);

/// Immutable, process-local progress for the user-facing queue Activity screen.
/// Durable transaction/action checkpoints remain the execution authority; this
/// snapshot only adds current sub-phase and per-item progress that should not be
/// written into the saved queue schema.
@interface CNDQueueActivitySnapshot : NSObject <NSCopying>

@property (nonatomic, readonly, assign) CNDQueueActivityState state;
@property (nonatomic, readonly, copy) NSString *stateName;
@property (nonatomic, readonly, copy) NSString *transactionIdentifier;
@property (nonatomic, readonly, copy) NSString *actionRecordIdentifier;
@property (nonatomic, readonly, copy) NSString *actionKind;
@property (nonatomic, readonly, copy) NSString *subjectIdentifier;
@property (nonatomic, readonly, copy) NSString *operation;
@property (nonatomic, readonly, copy) NSString *phase;
@property (nonatomic, readonly, copy) NSString *bundleIdentifier;
@property (nonatomic, readonly, copy) NSString *message;
@property (nonatomic, readonly, assign) NSUInteger completedUnitCount;
@property (nonatomic, readonly, assign) NSUInteger totalUnitCount;
@property (nonatomic, readonly, assign) NSUInteger completedActionCount;
@property (nonatomic, readonly, assign) NSUInteger totalActionCount;
@property (nonatomic, readonly, copy) NSDate *updatedAt;

- (instancetype)init NS_UNAVAILABLE;
- (instancetype)initWithState:(CNDQueueActivityState)state
         transactionIdentifier:(nullable NSString *)transactionIdentifier
        actionRecordIdentifier:(nullable NSString *)actionRecordIdentifier
                    actionKind:(nullable NSString *)actionKind
             subjectIdentifier:(nullable NSString *)subjectIdentifier
                     operation:(nullable NSString *)operation
                         phase:(nullable NSString *)phase
              bundleIdentifier:(nullable NSString *)bundleIdentifier
                       message:(nullable NSString *)message
            completedUnitCount:(NSUInteger)completedUnitCount
                totalUnitCount:(NSUInteger)totalUnitCount
          completedActionCount:(NSUInteger)completedActionCount
              totalActionCount:(NSUInteger)totalActionCount
                     updatedAt:(NSDate *)updatedAt NS_DESIGNATED_INITIALIZER;

- (NSDictionary<NSString *, id> *)agentRepresentation;

@end

NS_ASSUME_NONNULL_END
