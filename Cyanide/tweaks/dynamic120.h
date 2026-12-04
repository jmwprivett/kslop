//
//  dynamic120.h
//  Cyanide
//
//  No-injection frame-rate assertions hosted by SpringBoard.
//

#ifndef dynamic120_h
#define dynamic120_h

#import <stdbool.h>

typedef enum {
    Dynamic120ScopeInactive = 0,
    Dynamic120ScopeSpringBoard,
    Dynamic120ScopeGlobal,
} Dynamic120Scope;

// Requires an active PID-bound SpringBoard RemoteCall session. The local
// SpringBoard assertion is the required route. The BacklightServices global
// unrestricted-framerate assertion is attempted as a capability extension and
// reported separately because entitlement policy may reject it on some builds.
bool dynamic120_apply_in_session(void);

// Invalidates and releases every assertion retained by the current
// SpringBoard incarnation.
bool dynamic120_stop_in_session(void);

// Drops stale remote pointers after SpringBoard exits or the RemoteCall state
// is abandoned. This performs no remote calls.
void dynamic120_forget_remote_state(void);

bool dynamic120_is_active(void);
Dynamic120Scope dynamic120_scope(void);
const char *dynamic120_scope_name(Dynamic120Scope scope);

#endif /* dynamic120_h */
