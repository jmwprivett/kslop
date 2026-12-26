#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/// Exact physical iPhone17,2 / 23A341 SpringBoard-owned CPU grant.
BOOL CNDBackgroundCPUGrantIsSupported(NSString * _Nullable * _Nullable reasonOut);
/// Caller owns KRW preparation and the global RemoteCall action lock.
NSDictionary<NSString *, id> *CNDBackgroundCPUGrantAcquire(pid_t cyanidePID);
NSDictionary<NSString *, id> *CNDBackgroundCPUGrantRelease(
    NSDictionary<NSString *, id> *armed);
BOOL CNDBackgroundCPUGrantOwnerStable(NSDictionary<NSString *, id> *armed);

NS_ASSUME_NONNULL_END
