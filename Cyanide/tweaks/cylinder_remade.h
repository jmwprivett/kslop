//
//  cylinder_remade.h
//  Cyanide
//
//  RemoteCall-only Cylinder Remade runtime. No dylib is injected and no
//  SpringBoard method is hooked; precomputed Core Animation timelines are
//  scrubbed from Cyanide's existing live loop.
//

#ifndef cylinder_remade_h
#define cylinder_remade_h

#import "cylinder_effects.h"
#import <stdbool.h>
#import <stdint.h>

typedef struct {
    CNDCylinderEffect effect;
    uint32_t keyframeCount;
} CNDCylinderRemadeConfig;

typedef struct {
    uint32_t scrollGroups;
    uint32_t pages;
    uint32_t animatedLayers;
    uint32_t updatedGroups;
    bool moving;
} CNDCylinderRemadeTickReport;

// Requires an active PID-bound SpringBoard RemoteCall session.
bool cylinderremade_apply_in_session(CNDCylinderRemadeConfig config);

// Samples each installed scroll view and advances its paused animation clock.
// The caller owns serialization with every other SpringBoard RemoteCall user.
bool cylinderremade_tick_in_session(CNDCylinderRemadeTickReport *report);

// Frontmost-app transitions can leave SpringBoard's per-icon image alpha and
// Cylinder's paused animation ownership in their app-flight state. Queue a
// deferred, resting-state repair on the live loop.
void cylinderremade_request_icon_alpha_restore(void);

// Removes every installed animation, restores the original scroll-layer
// timing values, and releases retained remote objects.
bool cylinderremade_stop_in_session(void);

// Drops pointers after SpringBoard exits or the RemoteCall state is abandoned.
// Performs no remote calls.
void cylinderremade_forget_remote_state(void);

bool cylinderremade_is_active(void);
CNDCylinderEffect cylinderremade_active_effect(void);

#endif /* cylinder_remade_h */
