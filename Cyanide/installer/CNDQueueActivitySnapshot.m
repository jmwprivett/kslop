#import "CNDQueueActivitySnapshot.h"

NSString *CNDQueueActivityStateName(CNDQueueActivityState state)
{
    switch (state) {
        case CNDQueueActivityStateIdle: return @"idle";
        case CNDQueueActivityStatePreparing: return @"preparing";
        case CNDQueueActivityStateRunning: return @"running";
        case CNDQueueActivityStateWaiting: return @"waiting";
        case CNDQueueActivityStateReadyForRespring: return @"ready-for-respring";
        case CNDQueueActivityStateCompleted: return @"completed";
        case CNDQueueActivityStateFailed: return @"failed";
    }
    return @"unknown";
}

@implementation CNDQueueActivitySnapshot

- (instancetype)initWithState:(CNDQueueActivityState)state
         transactionIdentifier:(NSString *)transactionIdentifier
        actionRecordIdentifier:(NSString *)actionRecordIdentifier
                    actionKind:(NSString *)actionKind
             subjectIdentifier:(NSString *)subjectIdentifier
                     operation:(NSString *)operation
                         phase:(NSString *)phase
              bundleIdentifier:(NSString *)bundleIdentifier
                       message:(NSString *)message
            completedUnitCount:(NSUInteger)completedUnitCount
                totalUnitCount:(NSUInteger)totalUnitCount
          completedActionCount:(NSUInteger)completedActionCount
              totalActionCount:(NSUInteger)totalActionCount
                     updatedAt:(NSDate *)updatedAt
{
    if ((self = [super init])) {
        _state = state;
        _transactionIdentifier = [transactionIdentifier copy] ?: @"";
        _actionRecordIdentifier = [actionRecordIdentifier copy] ?: @"";
        _actionKind = [actionKind copy] ?: @"";
        _subjectIdentifier = [subjectIdentifier copy] ?: @"";
        _operation = [operation copy] ?: @"";
        _phase = [phase copy] ?: @"";
        _bundleIdentifier = [bundleIdentifier copy] ?: @"";
        _message = [message copy] ?: @"";
        _completedUnitCount = completedUnitCount;
        _totalUnitCount = totalUnitCount;
        _completedActionCount = completedActionCount;
        _totalActionCount = totalActionCount;
        _updatedAt = [updatedAt copy] ?: NSDate.date;
    }
    return self;
}

- (NSString *)stateName
{
    return CNDQueueActivityStateName(self.state);
}

- (id)copyWithZone:(NSZone *)zone
{
    return self;
}

- (NSDictionary<NSString *,id> *)agentRepresentation
{
    return @{
        @"state": self.stateName,
        @"transactionIdentifier": self.transactionIdentifier,
        @"actionRecordIdentifier": self.actionRecordIdentifier,
        @"actionKind": self.actionKind,
        @"subjectIdentifier": self.subjectIdentifier,
        @"operation": self.operation,
        @"phase": self.phase,
        @"bundleIdentifier": self.bundleIdentifier,
        @"message": self.message,
        @"completedUnitCount": @(self.completedUnitCount),
        @"totalUnitCount": @(self.totalUnitCount),
        @"completedActionCount": @(self.completedActionCount),
        @"totalActionCount": @(self.totalActionCount),
        @"updatedAt": self.updatedAt,
    };
}

@end
