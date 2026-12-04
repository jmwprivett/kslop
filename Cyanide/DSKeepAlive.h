//
//  DSKeepAlive.h
//  Cyanide
//

#import <Foundation/Foundation.h>

FOUNDATION_EXPORT NSNotificationName const DSKeepAliveStateDidChangeNotification;

void ds_keepalive_apply_enabled(BOOL enabled);
/// Desired lifetime state. This remains YES while bounded audio recovery is
/// in progress, even though `ds_keepalive_is_running()` is temporarily false.
BOOL ds_keepalive_is_enabled(void);
/// Actual silent-player state used by the in-app status banner.
BOOL ds_keepalive_is_running(void);
/// Enabled but interrupted/stopped while recovery is pending or exhausted.
BOOL ds_keepalive_is_recovering(void);
