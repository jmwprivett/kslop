//
//  cylinder_remade.m
//  Cyanide
//
//  RemoteCall/Core Animation conversion of Cylinder Remade by Ryan Nair.
//  Upstream source: https://github.com/ryannair05/Cylinder-Remade
//

#import "cylinder_remade.h"

#import "remote_objc.h"
#import "../TaskRop/RemoteCall.h"

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <math.h>
#import <stdio.h>
#import <stdlib.h>
#import <string.h>

typedef struct {
    double x;
    double y;
} CRPoint;

typedef struct {
    double x;
    double y;
    double width;
    double height;
} CRRect;

enum {
    CRMaxGroups = 8,
    CRMaxPages = 32,
    CRMaxIconsPerPage = 96,
    CRMaxAnimatedLayers = CRMaxPages * (CRMaxIconsPerPage + 1),
    CRMinimumKeyframes = 17,
    CRMaximumKeyframes = 65,
    CRMaximumAnimationValues = CRMaximumKeyframes,
    // Let SpringBoard's app/home transition and its icon-flight cleanup finish
    // before reclaiming the icon/page layers. The live feed runs at 120 Hz.
    CRTransitionRepairDelayTicks = 144,
};

typedef struct {
    uint64_t invocation;
    uint64_t argumentBuffer;
} CRPreparedDoubleSetter;

typedef struct {
    uint64_t invocation;
    uint64_t returnBuffer;
} CRPreparedPointGetter;

typedef struct {
    uint64_t scrollView;
    uint64_t scrollLayer;
    double pageWidth;
    double originalTimeOffset;
    double originalBeginTime;
    float originalSpeed;
    double lastTimeline;
    double lastRawTimeline;
    double settledRawTimeline;
    uint32_t stableTickCount;
    uint32_t pageOriginCount;
    double pageOrigins[CRMaxPages];
    bool restSnapped;
    bool gestureArmed;
    uint64_t contentOffsetIvarOffset;
    CRPreparedDoubleSetter clockSetter;
    CRPreparedPointGetter offsetGetter;
} CRScrollGroup;

enum {
    CRAnimationTransform = 1U << 0,
    CRAnimationOpacity = 1U << 1,
    CRAnimationPositionX = 1U << 2,
};

typedef struct {
    uint64_t layer;
    uint8_t animationMask;
    uint64_t transformAnimation;
    uint64_t opacityAnimation;
    uint64_t positionAnimation;
} CRAnimatedLayer;

typedef struct {
    uint64_t listView;
    uint64_t iconVisibilityAssertion;
} CRInstalledPage;

typedef struct {
    bool active;
    CNDCylinderEffect effect;
    uint32_t keyframeCount;
    uint32_t pageCount;
    CRInstalledPage pages[CRMaxPages];
    CRScrollGroup groups[CRMaxGroups];
    uint32_t groupCount;
    CRAnimatedLayer animatedLayers[CRMaxAnimatedLayers];
    uint32_t animatedLayerCount;
} CRRuntimeState;

static CRRuntimeState gCylinder;
static uint32_t gCRTransitionRepairCountdown;

static const char *kCRTransformAnimationKey = "cyanide.cylinder.transform";
static const char *kCROpacityAnimationKey = "cyanide.cylinder.opacity";
static const char *kCRPositionAnimationKey = "cyanide.cylinder.position-x";

// Keep the deterministic scroll clock away from CAAnimation's non-positive
// begin-time boundary.  Applying the same integer bias to the parent clock and
// every animation center preserves page-relative displacement:
//     (bias + offset / width) - (bias + origin / width)
//   = offset / width - origin / width.
static const double kCRTimelineBias = 1024.0;

static bool cr_get_raw(uint64_t obj, const char *selector,
                       void *out, size_t outSize)
{
    if (!r_is_objc_ptr(obj) || !selector || !out || outSize == 0 ||
        !r_responds_main(obj, selector)) return false;
    memset(out, 0, outSize);
    return r_msg2_main_struct_ret(obj, selector, out, outSize,
                                  NULL, 0, NULL, 0, NULL, 0, NULL, 0);
}

static bool cr_get_rect(uint64_t obj, const char *selector, CRRect *out)
{
    return cr_get_raw(obj, selector, out, sizeof(*out));
}

static bool cr_get_point(uint64_t obj, const char *selector, CRPoint *out)
{
    return cr_get_raw(obj, selector, out, sizeof(*out));
}

static bool cr_get_double(uint64_t obj, const char *selector, double *out)
{
    return cr_get_raw(obj, selector, out, sizeof(*out));
}

static bool cr_get_float(uint64_t obj, const char *selector, float *out)
{
    return cr_get_raw(obj, selector, out, sizeof(*out));
}

static bool cr_convert_layer_time(uint64_t layer,
                                  double sourceTime,
                                  uint64_t sourceLayer,
                                  double *convertedOut)
{
    if (!r_is_objc_ptr(layer) || !r_is_objc_ptr(sourceLayer) ||
        !convertedOut || !isfinite(sourceTime) ||
        !r_responds_main(layer, "convertTime:fromLayer:")) return false;
    double converted = 0.0;
    if (!r_msg2_main_struct_ret(layer, "convertTime:fromLayer:",
                                &converted, sizeof(converted),
                                &sourceTime, sizeof(sourceTime),
                                &sourceLayer, sizeof(sourceLayer),
                                NULL, 0, NULL, 0) ||
        !isfinite(converted)) return false;
    *convertedOut = converted;
    return true;
}

static bool cr_animation_timing(uint64_t layer,
                                uint64_t scrollLayer,
                                double scrollMidpointTime,
                                double scrollHalfSpan,
                                double *beginTimeOut,
                                double *durationOut)
{
    double localStart = 0.0;
    double localEnd = 0.0;
    if (!beginTimeOut || !durationOut || !isfinite(scrollHalfSpan) ||
        scrollHalfSpan <= 0.0 ||
        !cr_convert_layer_time(layer, scrollMidpointTime - scrollHalfSpan,
                               scrollLayer, &localStart) ||
        !cr_convert_layer_time(layer, scrollMidpointTime + scrollHalfSpan,
                               scrollLayer, &localEnd)) return false;
    *beginTimeOut = localStart;
    *durationOut = localEnd - localStart;
    return isfinite(*beginTimeOut) && isfinite(*durationOut) &&
        *durationOut > 0.0;
}

static bool cr_set_double(uint64_t obj, const char *selector, double value)
{
    if (!r_is_objc_ptr(obj) || !r_responds_main(obj, selector)) return false;
    (void)r_msg2_main_raw(obj, selector,
                          &value, sizeof(value),
                          NULL, 0, NULL, 0, NULL, 0);
    return remote_call_current_success();
}

static bool cr_set_float(uint64_t obj, const char *selector, float value)
{
    if (!r_is_objc_ptr(obj) || !r_responds_main(obj, selector)) return false;
    (void)r_msg2_main_raw(obj, selector,
                          &value, sizeof(value),
                          NULL, 0, NULL, 0, NULL, 0);
    return remote_call_current_success();
}

static uint64_t cr_safe_main(uint64_t obj, const char *selector,
                             uint64_t a0, uint64_t a1,
                             uint64_t a2, uint64_t a3)
{
    if (!r_is_objc_ptr(obj) || !selector ||
        !r_responds_main(obj, selector)) return 0;
    return r_msg2_main(obj, selector, a0, a1, a2, a3);
}

static bool cr_rect_valid(CRRect rect)
{
    return isfinite(rect.x) && isfinite(rect.y) &&
        isfinite(rect.width) && rect.width > 1.0 &&
        isfinite(rect.height) && rect.height > 1.0;
}

static bool cr_point_valid(CRPoint point)
{
    return isfinite(point.x) && isfinite(point.y) &&
        fabs(point.x) < 1000000.0 && fabs(point.y) < 1000000.0;
}

static bool cr_pointer_seen(const uint64_t *items, uint32_t count, uint64_t item)
{
    for (uint32_t i = 0; i < count; i++) {
        if (items[i] == item) return true;
    }
    return false;
}

static int cr_copy_direct_page_array(uint64_t array,
                                     uint64_t listClass,
                                     uint64_t *out,
                                     int cap,
                                     const char *source)
{
    if (!r_is_objc_ptr(array) || !r_is_objc_ptr(listClass) || !out ||
        cap <= 0) return 0;

    if (!r_responds_main(array, "objectAtIndex:") &&
        r_responds_main(array, "allObjects")) {
        array = cr_safe_main(array, "allObjects", 0, 0, 0, 0);
    }
    if (!r_is_objc_ptr(array) || !r_responds_main(array, "count") ||
        !r_responds_main(array, "objectAtIndex:")) return 0;

    uint64_t count = r_msg2_main(array, "count", 0, 0, 0, 0);
    if (count == 0 || count > (uint64_t)cap) {
        printf("[CYLINDER] direct page lookup rejected %s count=%llu cap=%d\n",
               source ? source : "array", (unsigned long long)count, cap);
        return 0;
    }

    int used = 0;
    for (uint64_t i = 0; i < count && remote_call_current_success(); i++) {
        uint64_t listView = r_msg2_main(array, "objectAtIndex:",
                                        i, 0, 0, 0);
        bool valid = r_is_objc_ptr(listView) &&
            (r_msg2_main(listView, "isKindOfClass:",
                         listClass, 0, 0, 0) & 0xff) != 0;
        if (!valid || cr_pointer_seen(out, (uint32_t)used, listView)) continue;
        if (used >= cap) break;
        out[used++] = listView;
    }
    if (!remote_call_current_success()) return 0;

    printf("[CYLINDER] direct page lookup source=%s totalPages=%d\n",
           source ? source : "array", used);
    return used;
}

static int cr_collect_home_pages(uint64_t listClass, uint64_t *out, int cap)
{
    if (!r_is_objc_ptr(listClass) || !out || cap <= 0 ||
        !remote_call_current_success()) return 0;

    uint64_t controllerClass = r_class("SBIconController");
    uint64_t controller = cr_safe_main(controllerClass, "sharedInstance",
                                       0, 0, 0, 0);
    uint64_t manager = cr_safe_main(controller, "iconManager", 0, 0, 0, 0);
    if (!r_is_objc_ptr(controller) || !r_is_objc_ptr(manager)) {
        printf("[CYLINDER] direct page lookup missing icon controller/manager\n");
        return 0;
    }

    const char *rootSelectors[] = {
        "rootFolderController",
        "_rootFolderController",
        "rootFolderViewController",
        NULL,
    };
    uint64_t roots[] = { manager, controller };
    uint64_t root = 0;
    for (int owner = 0; owner < 2 && !r_is_objc_ptr(root); owner++) {
        for (int selector = 0;
             rootSelectors[selector] && !r_is_objc_ptr(root);
             selector++) {
            root = cr_safe_main(roots[owner], rootSelectors[selector],
                                0, 0, 0, 0);
        }
    }
    if (!r_is_objc_ptr(root)) {
        printf("[CYLINDER] direct page lookup missing root folder controller\n");
        return 0;
    }

    // The controller's indexed accessor is the authoritative loaded-page
    // surface on current SpringBoard. Prefer it so animations are attached to
    // the page objects that are actually on screen.
    if (r_responds_main(root, "iconListViewCount") &&
        r_responds_main(root, "iconListViewAtIndex:")) {
        uint64_t count = r_msg2_main(root, "iconListViewCount", 0, 0, 0, 0);
        if (count > 0 && count <= (uint64_t)cap) {
            int collected = 0;
            for (uint64_t i = 0;
                 i < count && remote_call_current_success();
                 i++) {
                uint64_t listView = r_msg2_main(root, "iconListViewAtIndex:",
                                                i, 0, 0, 0);
                bool valid = r_is_objc_ptr(listView) &&
                    (r_msg2_main(listView, "isKindOfClass:",
                                 listClass, 0, 0, 0) & 0xff) != 0;
                if (!valid || cr_pointer_seen(out, (uint32_t)collected,
                                              listView)) continue;
                out[collected++] = listView;
            }
            if (!remote_call_current_success()) return 0;
            printf("[CYLINDER] direct page lookup source=iconListViewAtIndex:"
                   " loadedPages=%d\n", collected);
            if (collected > 0) return collected;
        }
    }

    // Compatibility fallback for variants without indexed loaded-page access.
    const char *folderViewSelectors[] = {
        "folderViewIfLoaded",
        "rootFolderView",
        "folderView",
        "viewIfLoaded",
        NULL,
    };
    uint64_t folderView = 0;
    for (int i = 0; folderViewSelectors[i] && !r_is_objc_ptr(folderView); i++) {
        folderView = cr_safe_main(root, folderViewSelectors[i], 0, 0, 0, 0);
    }
    if (r_is_objc_ptr(folderView)) {
        const char *folderListSelectors[] = {
            "allIconListViews",
            "iconListViews",
            "visibleIconListViews",
            NULL,
        };
        for (int i = 0; folderListSelectors[i]; i++) {
            uint64_t array = cr_safe_main(folderView, folderListSelectors[i],
                                          0, 0, 0, 0);
            if (!r_is_objc_ptr(array)) continue;
            int collected = cr_copy_direct_page_array(
                array, listClass, out, cap, folderListSelectors[i]);
            if (collected > 0 || !remote_call_current_success())
                return collected;
        }
    }

    const char *arraySelectors[] = {
        "iconListViews",
        "visibleIconListViews",
        NULL,
    };
    for (int i = 0; arraySelectors[i]; i++) {
        uint64_t array = cr_safe_main(root, arraySelectors[i], 0, 0, 0, 0);
        if (!r_is_objc_ptr(array)) continue;
        int collected = cr_copy_direct_page_array(
            array, listClass, out, cap, arraySelectors[i]);
        if (collected > 0 || !remote_call_current_success()) return collected;
    }

    printf("[CYLINDER] direct page lookup has no supported all-pages accessor\n");
    return 0;
}

static uint64_t cr_find_scroll_view(uint64_t view, uint64_t scrollClass)
{
    uint64_t cursor = view;
    for (int depth = 0; depth < 14 && r_is_objc_ptr(cursor); depth++) {
        if ((r_msg2_main(cursor, "isKindOfClass:",
                         scrollClass, 0, 0, 0) & 0xff) != 0) {
            return cursor;
        }
        cursor = cr_safe_main(cursor, "superview", 0, 0, 0, 0);
    }
    return 0;
}

static uint64_t cr_content_offset_ivar_offset(uint64_t scrollClass)
{
    uint64_t name = r_alloc_str("_contentOffset");
    if (!name) return 0;
    uint64_t ivar = r_dlsym_call(R_TIMEOUT, "class_getInstanceVariable",
                                 scrollClass, name, 0, 0, 0, 0, 0, 0);
    r_free(name);
    if (!ivar) return 0;
    uint64_t offset = r_dlsym_call(R_TIMEOUT, "ivar_getOffset",
                                   ivar, 0, 0, 0, 0, 0, 0, 0);
    uint64_t size = r_dlsym_call(R_TIMEOUT, "class_getInstanceSize",
                                 scrollClass, 0, 0, 0, 0, 0, 0, 0);
    return offset >= sizeof(uint64_t) &&
        size >= offset + sizeof(CRPoint) && offset < 0x1000 ? offset : 0;
}

static bool cr_invoke_prepared(uint64_t invocation)
{
    if (!r_is_objc_ptr(invocation)) return false;
    uint64_t invoke = r_sel("invoke");
    if (!invoke) return false;
    (void)r_perform_main(invocation, invoke, 0, true);
    return remote_call_current_success();
}

static bool cr_prepare_invocation(uint64_t target, const char *selectorName,
                                  uint64_t *invocationOut)
{
    if (!r_is_objc_ptr(target) || !selectorName || !invocationOut) return false;
    *invocationOut = 0;
    uint64_t selector = r_sel(selectorName);
    uint64_t signature = selector
        ? r_msg2(target, "methodSignatureForSelector:", selector, 0, 0, 0)
        : 0;
    uint64_t invocationClass = r_class("NSInvocation");
    uint64_t invocation = r_is_objc_ptr(signature) && r_is_objc_ptr(invocationClass)
        ? r_msg2(invocationClass, "invocationWithMethodSignature:",
                 signature, 0, 0, 0)
        : 0;
    if (!r_is_objc_ptr(invocation)) return false;
    invocation = r_msg2(invocation, "retain", 0, 0, 0, 0);
    if (!r_is_objc_ptr(invocation)) return false;
    r_msg2(invocation, "setTarget:", target, 0, 0, 0);
    r_msg2(invocation, "setSelector:", selector, 0, 0, 0);
    *invocationOut = invocation;
    return remote_call_current_success();
}

static bool cr_prepare_double_setter(uint64_t target, const char *selector,
                                     CRPreparedDoubleSetter *setter)
{
    if (!setter) return false;
    *setter = (CRPreparedDoubleSetter){0};
    if (!cr_prepare_invocation(target, selector, &setter->invocation)) return false;
    setter->argumentBuffer = r_dlsym_call(R_TIMEOUT, "malloc",
                                          sizeof(double), 0, 0, 0,
                                          0, 0, 0, 0);
    double zero = 0.0;
    bool ok = setter->argumentBuffer &&
        remote_write(setter->argumentBuffer, &zero, sizeof(zero));
    if (ok) {
        r_msg2(setter->invocation, "setArgument:atIndex:",
               setter->argumentBuffer, 2, 0, 0);
        ok = remote_call_current_success();
    }
    if (!ok) {
        if (setter->argumentBuffer) r_free(setter->argumentBuffer);
        if (setter->invocation)
            r_msg2(setter->invocation, "release", 0, 0, 0, 0);
        *setter = (CRPreparedDoubleSetter){0};
    }
    return ok;
}

static bool cr_prepared_set_double(CRPreparedDoubleSetter *setter,
                                   double value)
{
    if (!setter || !r_is_objc_ptr(setter->invocation) ||
        !setter->argumentBuffer || !isfinite(value)) return false;
    if (!remote_write(setter->argumentBuffer, &value, sizeof(value))) return false;
    r_msg2(setter->invocation, "setArgument:atIndex:",
           setter->argumentBuffer, 2, 0, 0);
    return remote_call_current_success() &&
        cr_invoke_prepared(setter->invocation);
}

static void cr_destroy_double_setter(CRPreparedDoubleSetter *setter)
{
    if (!setter) return;
    if (setter->argumentBuffer) r_free(setter->argumentBuffer);
    if (r_is_objc_ptr(setter->invocation))
        r_msg2(setter->invocation, "release", 0, 0, 0, 0);
    *setter = (CRPreparedDoubleSetter){0};
}

static bool cr_prepare_point_getter(uint64_t target,
                                    CRPreparedPointGetter *getter)
{
    if (!getter) return false;
    *getter = (CRPreparedPointGetter){0};
    if (!cr_prepare_invocation(target, "contentOffset", &getter->invocation))
        return false;
    getter->returnBuffer = r_dlsym_call(R_TIMEOUT, "malloc",
                                        sizeof(CRPoint), 0, 0, 0,
                                        0, 0, 0, 0);
    if (!getter->returnBuffer) {
        r_msg2(getter->invocation, "release", 0, 0, 0, 0);
        *getter = (CRPreparedPointGetter){0};
        return false;
    }
    return true;
}

static bool cr_prepared_get_point(CRPreparedPointGetter *getter,
                                  CRPoint *point)
{
    if (!getter || !point || !r_is_objc_ptr(getter->invocation) ||
        !getter->returnBuffer || !cr_invoke_prepared(getter->invocation)) {
        return false;
    }
    r_msg2(getter->invocation, "getReturnValue:",
           getter->returnBuffer, 0, 0, 0);
    return remote_call_current_success() &&
        remote_read(getter->returnBuffer, point, sizeof(*point)) &&
        cr_point_valid(*point);
}

static void cr_destroy_point_getter(CRPreparedPointGetter *getter)
{
    if (!getter) return;
    if (getter->returnBuffer) r_free(getter->returnBuffer);
    if (r_is_objc_ptr(getter->invocation))
        r_msg2(getter->invocation, "release", 0, 0, 0, 0);
    *getter = (CRPreparedPointGetter){0};
}

static bool cr_group_content_offset(CRScrollGroup *group, CRPoint *point)
{
    if (!group || !point || !r_is_objc_ptr(group->scrollView)) return false;
    if (group->contentOffsetIvarOffset &&
        remote_read(group->scrollView + group->contentOffsetIvarOffset,
                    point, sizeof(*point)) && cr_point_valid(*point)) {
        return true;
    }
    return cr_prepared_get_point(&group->offsetGetter, point);
}

static bool cr_scroll_is_interacting(CRScrollGroup *group, bool *interacting)
{
    if (!group || !interacting || !r_is_objc_ptr(group->scrollView))
        return false;
    uint64_t tracking = r_msg2_main(group->scrollView, "isTracking",
                                    0, 0, 0, 0);
    uint64_t dragging = r_msg2_main(group->scrollView, "isDragging",
                                    0, 0, 0, 0);
    uint64_t decelerating = r_msg2_main(group->scrollView, "isDecelerating",
                                        0, 0, 0, 0);
    if (!remote_call_current_success()) return false;
    *interacting = (tracking & 0xff) != 0 ||
        (dragging & 0xff) != 0 || (decelerating & 0xff) != 0;
    return true;
}

static bool cr_scroll_is_tracking(CRScrollGroup *group, bool *tracking)
{
    if (!group || !tracking || !r_is_objc_ptr(group->scrollView))
        return false;
    uint64_t rawTracking = r_msg2_main(group->scrollView, "isTracking",
                                       0, 0, 0, 0);
    if (!remote_call_current_success()) return false;
    *tracking = (rawTracking & 0xff) != 0;
    return true;
}

static bool cr_nearest_page_raw_timeline(const CRScrollGroup *group,
                                         double rawTimeline,
                                         double *nearestOut)
{
    if (!group || !nearestOut || !isfinite(rawTimeline) ||
        group->pageWidth <= 1.0 || group->pageOriginCount == 0) return false;
    double nearest = group->pageOrigins[0] / group->pageWidth;
    double distance = fabs(rawTimeline - nearest);
    for (uint32_t i = 1; i < group->pageOriginCount; i++) {
        double candidate = group->pageOrigins[i] / group->pageWidth;
        double candidateDistance = fabs(rawTimeline - candidate);
        if (candidateDistance < distance) {
            nearest = candidate;
            distance = candidateDistance;
        }
    }
    if (!isfinite(nearest)) return false;
    // SpringBoard may expose only the currently loaded list view. Once the
    // scroll view settles more than half a page away from every installed
    // origin, keep the actual settled page instead of snapping the clock back
    // to the old page forever. The caller will rebuild that newly loaded page.
    if (distance > 0.5) {
        double settledPage = round(rawTimeline);
        if (isfinite(settledPage) &&
            fabs(rawTimeline - settledPage) <= 0.25) {
            nearest = settledPage;
        }
    }
    *nearestOut = nearest;
    return true;
}

static bool cr_register_page_origin(CRScrollGroup *group, double originX)
{
    if (!group || !isfinite(originX) ||
        group->pageOriginCount >= CRMaxPages) return false;
    for (uint32_t i = 0; i < group->pageOriginCount; i++) {
        if (fabs(group->pageOrigins[i] - originX) < 0.5) return true;
    }
    group->pageOrigins[group->pageOriginCount++] = originX;
    return true;
}

static uint64_t cr_make_transform_values(const CATransform3D *values,
                                         uint32_t count)
{
    if (!values || count == 0 || count > CRMaximumAnimationValues) return 0;
    uint64_t valueClass = r_class("NSValue");
    uint64_t arrayClass = r_class("NSArray");
    uint64_t valueBuffer = r_dlsym_call(R_TIMEOUT, "malloc",
                                        sizeof(CATransform3D), 0, 0, 0,
                                        0, 0, 0, 0);
    uint64_t pointerBuffer = r_dlsym_call(R_TIMEOUT, "malloc",
                                          sizeof(uint64_t) * count, 0, 0, 0,
                                          0, 0, 0, 0);
    uint64_t type = r_alloc_str(@encode(CATransform3D));
    if (!r_is_objc_ptr(valueClass) || !r_is_objc_ptr(arrayClass) ||
        !valueBuffer || !pointerBuffer || !type) {
        if (valueBuffer) r_free(valueBuffer);
        if (pointerBuffer) r_free(pointerBuffer);
        if (type) r_free(type);
        return 0;
    }

    uint64_t objects[CRMaximumAnimationValues] = {0};
    bool ok = true;
    for (uint32_t i = 0; i < count; i++) {
        if (!remote_write(valueBuffer, &values[i], sizeof(values[i]))) {
            ok = false;
            break;
        }
        objects[i] = r_msg2(valueClass, "value:withObjCType:",
                            valueBuffer, type, 0, 0);
        if (!r_is_objc_ptr(objects[i])) {
            ok = false;
            break;
        }
    }
    if (ok) ok = remote_write(pointerBuffer, objects,
                              sizeof(uint64_t) * count);
    uint64_t array = ok
        ? r_msg2(arrayClass, "arrayWithObjects:count:",
                 pointerBuffer, count, 0, 0)
        : 0;
    if (r_is_objc_ptr(array)) array = r_msg2(array, "retain", 0, 0, 0, 0);

    r_free(valueBuffer);
    r_free(pointerBuffer);
    r_free(type);
    return r_is_objc_ptr(array) ? array : 0;
}

static uint64_t cr_make_number_values(const double *values, uint32_t count)
{
    if (!values || count == 0 || count > CRMaximumAnimationValues) return 0;
    uint64_t arrayClass = r_class("NSArray");
    uint64_t valueBuffer = r_dlsym_call(R_TIMEOUT, "malloc",
                                        sizeof(double), 0, 0, 0,
                                        0, 0, 0, 0);
    uint64_t pointerBuffer = r_dlsym_call(R_TIMEOUT, "malloc",
                                          sizeof(uint64_t) * count, 0, 0, 0,
                                          0, 0, 0, 0);
    if (!r_is_objc_ptr(arrayClass) || !valueBuffer || !pointerBuffer) {
        if (valueBuffer) r_free(valueBuffer);
        if (pointerBuffer) r_free(pointerBuffer);
        return 0;
    }

    uint64_t objects[CRMaximumAnimationValues] = {0};
    bool ok = true;
    for (uint32_t i = 0; i < count; i++) {
        if (!remote_write(valueBuffer, &values[i], sizeof(values[i]))) {
            ok = false;
            break;
        }
        objects[i] = r_dlsym_call(R_TIMEOUT, "CFNumberCreate",
                                  0, (uint64_t)kCFNumberDoubleType,
                                  valueBuffer, 0, 0, 0, 0, 0);
        if (!r_is_objc_ptr(objects[i])) {
            ok = false;
            break;
        }
    }
    if (ok) ok = remote_write(pointerBuffer, objects,
                              sizeof(uint64_t) * count);
    uint64_t array = ok
        ? r_msg2(arrayClass, "arrayWithObjects:count:",
                 pointerBuffer, count, 0, 0)
        : 0;
    if (r_is_objc_ptr(array)) array = r_msg2(array, "retain", 0, 0, 0, 0);
    for (uint32_t i = 0; i < count; i++) {
        if (objects[i])
            (void)r_dlsym_call(R_TIMEOUT, "CFRelease",
                               objects[i], 0, 0, 0, 0, 0, 0, 0);
    }

    r_free(valueBuffer);
    r_free(pointerBuffer);
    return r_is_objc_ptr(array) ? array : 0;
}

static bool cr_add_keyframe_animation(uint64_t layer,
                                      const char *keyPathCString,
                                      const char *animationKeyCString,
                                      uint64_t values,
                                      double beginTime,
                                      double duration,
                                      bool discrete,
                                      uint64_t *retainedAnimationOut)
{
    if (!r_is_objc_ptr(layer) || !r_is_objc_ptr(values) ||
        !keyPathCString || !animationKeyCString || !isfinite(beginTime) ||
        !isfinite(duration) || duration <= 0.0 || !retainedAnimationOut) {
        return false;
    }
    *retainedAnimationOut = 0;
    uint64_t animationClass = r_class("CAKeyframeAnimation");
    uint64_t keyPath = r_nsstr_retained(keyPathCString);
    uint64_t animationKey = r_nsstr_retained(animationKeyCString);
    uint64_t calculationMode = r_nsstr_retained(discrete ? "discrete" : "linear");
    uint64_t both = r_nsstr_retained("both");
    uint64_t animation = r_is_objc_ptr(animationClass) && r_is_objc_ptr(keyPath)
        ? r_msg2(animationClass, "animationWithKeyPath:", keyPath, 0, 0, 0)
        : 0;
    bool ok = r_is_objc_ptr(animation) && r_is_objc_ptr(animationKey) &&
        r_is_objc_ptr(calculationMode) && r_is_objc_ptr(both);
    if (ok) {
        r_msg2(animation, "setValues:", values, 0, 0, 0);
        r_msg2_raw(animation, "setDuration:",
                   &duration, sizeof(duration),
                   NULL, 0, NULL, 0, NULL, 0);
        r_msg2_raw(animation, "setBeginTime:",
                   &beginTime, sizeof(beginTime),
                   NULL, 0, NULL, 0, NULL, 0);
        r_msg2(animation, "setCalculationMode:", calculationMode, 0, 0, 0);
        r_msg2(animation, "setFillMode:", both, 0, 0, 0);
        r_msg2(animation, "setRemovedOnCompletion:", 0, 0, 0, 0);
        uint64_t retained = r_msg2(animation, "retain", 0, 0, 0, 0);
        r_msg2_main(layer, "addAnimation:forKey:",
                    animation, animationKey, 0, 0);
        ok = r_is_objc_ptr(retained) && remote_call_current_success();
        if (ok) *retainedAnimationOut = retained;
        else if (r_is_objc_ptr(retained))
            r_msg2(retained, "release", 0, 0, 0, 0);
    }
    if (r_is_objc_ptr(keyPath)) r_msg2(keyPath, "release", 0, 0, 0, 0);
    if (r_is_objc_ptr(animationKey)) r_msg2(animationKey, "release", 0, 0, 0, 0);
    if (r_is_objc_ptr(calculationMode))
        r_msg2(calculationMode, "release", 0, 0, 0, 0);
    if (r_is_objc_ptr(both)) r_msg2(both, "release", 0, 0, 0, 0);
    return ok;
}

static bool cr_track_animated_layer(uint64_t layer, uint8_t mask,
                                    uint64_t retainedAnimation)
{
    if (!r_is_objc_ptr(layer) || !r_is_objc_ptr(retainedAnimation) || mask == 0)
        return false;
    CRAnimatedLayer *entry = NULL;
    for (uint32_t i = 0; i < gCylinder.animatedLayerCount; i++) {
        if (gCylinder.animatedLayers[i].layer == layer) {
            entry = &gCylinder.animatedLayers[i];
            break;
        }
    }
    if (!entry) {
        if (gCylinder.animatedLayerCount >= CRMaxAnimatedLayers) return false;
        uint64_t retainedLayer = r_msg2(layer, "retain", 0, 0, 0, 0);
        if (!r_is_objc_ptr(retainedLayer)) return false;
        entry = &gCylinder.animatedLayers[gCylinder.animatedLayerCount++];
        *entry = (CRAnimatedLayer){
            .layer = retainedLayer,
        };
    }
    uint64_t *slot = mask == CRAnimationTransform
        ? &entry->transformAnimation
        : (mask == CRAnimationOpacity
           ? &entry->opacityAnimation : &entry->positionAnimation);
    if (r_is_objc_ptr(*slot)) r_msg2(*slot, "release", 0, 0, 0, 0);
    *slot = retainedAnimation;
    entry->animationMask |= mask;
    return true;
}

static uint32_t cr_direct_subviews(uint64_t listView,
                                   uint64_t *views,
                                   uint32_t *sourceIndices,
                                   uint32_t capacity,
                                   uint32_t *totalOut)
{
    if (totalOut) *totalOut = 0;
    if (!r_is_objc_ptr(listView) || !views || !sourceIndices ||
        capacity == 0) return 0;
    uint64_t array = cr_safe_main(listView, "subviews", 0, 0, 0, 0);
    uint64_t count = r_is_objc_ptr(array)
        ? r_msg2_main(array, "count", 0, 0, 0, 0) : 0;
    if (count > UINT32_MAX || !r_responds_main(array, "objectAtIndex:"))
        return 0;
    if (totalOut) *totalOut = (uint32_t)count;
    uint32_t copied = (uint32_t)fmin((double)count, (double)capacity);
    for (uint32_t i = 0; i < copied; i++) {
        uint64_t view = r_msg2_main(array, "objectAtIndex:", i, 0, 0, 0);
        if (!r_is_objc_ptr(view)) return 0;
        views[i] = view;
        sourceIndices[i] = i;
    }
    return copied;
}

static uint32_t cr_icon_views(uint64_t listView, uint64_t iconClass,
                              uint64_t *icons, uint32_t *sourceIndices,
                              uint32_t capacity)
{
    if (!r_is_objc_ptr(listView) || !r_is_objc_ptr(iconClass) ||
        !icons || !sourceIndices || capacity == 0) return 0;
    const char *arraySelectors[] = {
        "iconViews",
        "visibleIconViews",
        "subviews",
        NULL,
    };
    for (int s = 0; arraySelectors[s]; s++) {
        uint64_t array = cr_safe_main(listView, arraySelectors[s], 0, 0, 0, 0);
        uint64_t count = r_is_objc_ptr(array)
            ? r_msg2_main(array, "count", 0, 0, 0, 0) : 0;
        if (count > 256 ||
            !r_responds_main(array, "objectAtIndex:")) continue;
        uint32_t found = 0;
        for (uint64_t i = 0; i < count && found < capacity; i++) {
            uint64_t icon = r_msg2_main(array, "objectAtIndex:", i, 0, 0, 0);
            if (!r_is_objc_ptr(icon) ||
                !(r_msg2_main(icon, "isKindOfClass:",
                              iconClass, 0, 0, 0) & 0xff) ||
                cr_pointer_seen(icons, found, icon)) continue;
            icons[found] = icon;
            sourceIndices[found] = (uint32_t)i;
            found++;
        }
        if (found > 0) return found;
    }
    printf("[CYLINDER] icon enumeration found no icon views\n");
    return 0;
}

static int cr_group_index(uint64_t scrollView)
{
    for (uint32_t i = 0; i < gCylinder.groupCount; i++) {
        if (gCylinder.groups[i].scrollView == scrollView) return (int)i;
    }
    return -1;
}

static int cr_compatible_group_for_width(double pageWidth)
{
    if (!isfinite(pageWidth) || pageWidth <= 1.0) return -1;
    int compatible = -1;
    for (uint32_t i = 0; i < gCylinder.groupCount; i++) {
        if (fabs(gCylinder.groups[i].pageWidth - pageWidth) > 2.0) continue;
        // A detached page cannot tell us which of two same-width scroll views
        // owns it.  Refuse an ambiguous assignment instead of driving it from
        // an unrelated clock.
        if (compatible >= 0) return -1;
        compatible = (int)i;
    }
    return compatible;
}

static int cr_add_group(uint64_t scrollView, double pageWidth,
                        uint64_t scrollClass)
{
    if (gCylinder.groupCount >= CRMaxGroups ||
        !r_is_objc_ptr(scrollView) || pageWidth <= 1.0) return -1;
    uint64_t layer = cr_safe_main(scrollView, "layer", 0, 0, 0, 0);
    if (!r_is_objc_ptr(layer)) return -1;

    CRScrollGroup group = {0};
    group.scrollView = r_msg2(scrollView, "retain", 0, 0, 0, 0);
    group.scrollLayer = r_msg2(layer, "retain", 0, 0, 0, 0);
    group.pageWidth = pageWidth;
    group.lastTimeline = NAN;
    group.lastRawTimeline = NAN;
    group.settledRawTimeline = NAN;
    bool timingOK = r_is_objc_ptr(group.scrollView) &&
        r_is_objc_ptr(group.scrollLayer) &&
        cr_get_float(layer, "speed", &group.originalSpeed) &&
        cr_get_double(layer, "timeOffset", &group.originalTimeOffset) &&
        cr_get_double(layer, "beginTime", &group.originalBeginTime);
    group.contentOffsetIvarOffset = cr_content_offset_ivar_offset(scrollClass);
    bool invocationsOK = cr_prepare_double_setter(layer, "setTimeOffset:",
                                                  &group.clockSetter) &&
        cr_prepare_point_getter(scrollView, &group.offsetGetter);
    if (!timingOK || !invocationsOK) {
        cr_destroy_double_setter(&group.clockSetter);
        cr_destroy_point_getter(&group.offsetGetter);
        if (r_is_objc_ptr(group.scrollView))
            r_msg2(group.scrollView, "release", 0, 0, 0, 0);
        if (r_is_objc_ptr(group.scrollLayer))
            r_msg2(group.scrollLayer, "release", 0, 0, 0, 0);
        return -1;
    }
    gCylinder.groups[gCylinder.groupCount] = group;
    return (int)gCylinder.groupCount++;
}

static bool cr_read_layer_baseline(uint64_t view,
                                   CATransform3D *transform,
                                   CRPoint *position,
                                   float *opacity,
                                   uint64_t *layerOut)
{
    uint64_t layer = cr_safe_main(view, "layer", 0, 0, 0, 0);
    if (!r_is_objc_ptr(layer) || !transform || !position || !opacity) return false;
    bool ok = cr_get_raw(layer, "transform", transform, sizeof(*transform)) &&
        cr_get_point(layer, "position", position) &&
        cr_get_float(layer, "opacity", opacity);
    if (ok && layerOut) *layerOut = layer;
    return ok && isfinite(*opacity);
}

static bool cr_restore_list_icon_alpha(uint64_t listView)
{
    if (!r_is_objc_ptr(listView)) return false;
    bool ok = true;
    if (r_responds_main(listView, "setAlphaForAllIcons:")) {
        ok = cr_set_double(listView, "setAlphaForAllIcons:", 1.0);
    }

    // App launch/close transitions own SBIconView.iconImageAlpha separately
    // from UIView.alpha and CALayer.opacity. On current SpringBoard the list
    // helper can miss an icon whose image view was borrowed for the app flight,
    // leaving only the glyph dim while its badge remains fully opaque. Repair
    // each materialized icon explicitly once the flight has completed.
    uint64_t iconClass = r_class("SBIconView");
    if (!r_is_objc_ptr(iconClass)) return false;
    uint64_t iconViews[CRMaxIconsPerPage] = {0};
    uint32_t sourceIndices[CRMaxIconsPerPage] = {0};
    uint32_t iconCount = cr_icon_views(listView, iconClass,
                                       iconViews, sourceIndices,
                                       CRMaxIconsPerPage);
    for (uint32_t i = 0; i < iconCount; i++) {
        if (r_responds_main(iconViews[i], "setIconImageAlpha:")) {
            ok = cr_set_double(iconViews[i], "setIconImageAlpha:", 1.0) && ok;
        } else if (r_responds_main(iconViews[i], "_applyIconImageAlpha:")) {
            ok = cr_set_double(iconViews[i], "_applyIconImageAlpha:", 1.0) && ok;
        }
    }
    return ok && remote_call_current_success();
}

static bool cr_restore_installed_icon_alpha(void)
{
    bool ok = true;
    for (uint32_t i = 0; i < gCylinder.pageCount; i++) {
        ok = cr_restore_list_icon_alpha(gCylinder.pages[i].listView) && ok;
    }
    return ok;
}

static uint64_t cr_require_all_icons_visible(uint64_t listView)
{
    if (!r_is_objc_ptr(listView) ||
        !r_responds_main(listView, "requireAllIconsShownForReason:") ||
        !r_responds_main(listView, "removeShowAllIconsAssertion:")) {
        return 0;
    }
    uint64_t reason = r_nsstr_retained("Cyanide Cylinder Remade");
    if (!r_is_objc_ptr(reason)) return 0;
    uint64_t assertion = r_msg2_main_retained_object(
        listView, "requireAllIconsShownForReason:", reason, 0, 0, 0);
    r_msg2(reason, "release", 0, 0, 0, 0);
    if (!r_is_objc_ptr(assertion)) return 0;
    if (r_responds_main(listView, "layoutIconsNow"))
        r_msg2_main(listView, "layoutIconsNow", 0, 0, 0, 0);
    if (!remote_call_current_success()) {
        r_msg2(assertion, "release", 0, 0, 0, 0);
        return 0;
    }
    return assertion;
}

static void cr_release_icon_visibility(uint64_t listView, uint64_t assertion)
{
    if (!r_is_objc_ptr(assertion)) return;
    if (r_is_objc_ptr(listView) &&
        r_responds_main(listView, "removeShowAllIconsAssertion:")) {
        r_msg2_main(listView, "removeShowAllIconsAssertion:",
                    assertion, 0, 0, 0);
    }
    if (remote_call_current_success())
        r_msg2(assertion, "release", 0, 0, 0, 0);
}

static bool cr_install_page(uint64_t listView,
                            CRScrollGroup *group,
                            uint64_t iconClass,
                            CNDCylinderEffect effect,
                            uint32_t keyframeCount)
{
    CRRect bounds = {0};
    CRRect frame = {0};
    if (!cr_get_rect(listView, "bounds", &bounds) || !cr_rect_valid(bounds) ||
        !cr_get_rect(listView, "frame", &frame) ||
        !cr_point_valid((CRPoint){frame.x, frame.y})) {
        return false;
    }
    double originX = frame.x;
    double scrollMidpointTime =
        kCRTimelineBias + originX / group->pageWidth;

    uint64_t pageLayer = 0;
    CATransform3D pageTransform = CATransform3DIdentity;
    CRPoint pagePosition = {0};
    float pageOpacity = 1.0f;
    if (!cr_read_layer_baseline(listView, &pageTransform,
                                &pagePosition, &pageOpacity, &pageLayer)) {
        return false;
    }

    // SpringBoard virtualizes offscreen home-screen pages.  Holding its
    // balanced icon-visibility assertion materializes the current direct icon
    // views before timelines are built and keeps those exact layer identities
    // stable across later swipes.  Without it, only the page visible while the
    // user taps Run receives icon animations.
    uint64_t iconVisibilityAssertion =
        cr_require_all_icons_visible(listView);
    // Cylinder Remade's original end-scroll path explicitly restores this
    // private per-icon alpha. It is separate from SBIconView.layer.opacity;
    // without the reset, icons involved in an app launch can stay dim while
    // their badges remain fully opaque.
    if (!cr_restore_list_icon_alpha(listView)) {
        cr_release_icon_visibility(listView, iconVisibilityAssertion);
        return false;
    }

    uint64_t iconViews[CRMaxIconsPerPage] = {0};
    uint32_t sourceIndices[CRMaxIconsPerPage] = {0};
    uint32_t directSubviewCount = 0;
    uint64_t ignoredSubviews[CRMaxIconsPerPage] = {0};
    uint32_t ignoredIndices[CRMaxIconsPerPage] = {0};
    uint32_t copiedSubviews = cr_direct_subviews(
        listView, ignoredSubviews, ignoredIndices, CRMaxIconsPerPage,
        &directSubviewCount);
    if (directSubviewCount == 0 || directSubviewCount > CRMaxIconsPerPage ||
        copiedSubviews != directSubviewCount) {
        cr_release_icon_visibility(listView, iconVisibilityAssertion);
        return false;
    }

    bool directTargets = cnd_cylinder_effect_targets_direct_subviews(effect);
    uint32_t iconCount = 0;
    if (cnd_cylinder_effect_uses_icons(effect)) {
        if (directTargets) {
            memcpy(iconViews, ignoredSubviews,
                   directSubviewCount * sizeof(iconViews[0]));
            memcpy(sourceIndices, ignoredIndices,
                   directSubviewCount * sizeof(sourceIndices[0]));
            iconCount = directSubviewCount;
        } else {
            iconCount = cr_icon_views(listView, iconClass,
                                      iconViews, sourceIndices,
                                      CRMaxIconsPerPage);
        }
    }
    CNDCylinderIconGeometry *icons = iconCount
        ? calloc(iconCount, sizeof(*icons)) : NULL;
    uint64_t *iconLayers = iconCount
        ? calloc(iconCount, sizeof(*iconLayers)) : NULL;
    if (iconCount && (!icons || !iconLayers)) {
        free(icons);
        free(iconLayers);
        cr_release_icon_visibility(listView, iconVisibilityAssertion);
        return false;
    }

    uint32_t usableIcons = 0;
    for (uint32_t i = 0; i < iconCount; i++) {
        CRRect inPage = {0};
        CATransform3D transform = CATransform3DIdentity;
        CRPoint position = {0};
        float opacity = 1.0f;
        uint64_t layer = 0;
        if (!cr_get_rect(iconViews[i], "frame", &inPage) ||
            !cr_rect_valid(inPage) ||
            !cr_read_layer_baseline(iconViews[i], &transform,
                                    &position, &opacity, &layer)) {
            if (directTargets) {
                usableIcons = 0;
                break;
            }
            continue;
        }
        double iconWidth = inPage.width;
        double iconHeight = inPage.height;
        if (isfinite(transform.m11) && fabs(transform.m11) > 1e-9)
            iconWidth /= transform.m11;
        if (isfinite(transform.m22) && fabs(transform.m22) > 1e-9)
            iconHeight /= transform.m22;
        icons[usableIcons] = (CNDCylinderIconGeometry){
            .centerX = inPage.x + inPage.width / 2.0,
            .centerY = inPage.y + inPage.height / 2.0,
            .originX = inPage.x,
            .originY = inPage.y,
            .width = iconWidth,
            .height = iconHeight,
            .baseOpacity = opacity,
            .sourceIndex = sourceIndices[i],
            .baseTransform = transform,
        };
        iconLayers[usableIcons] = layer;
        usableIcons++;
    }
    if (directTargets && usableIcons != iconCount) {
        free(icons);
        free(iconLayers);
        cr_release_icon_visibility(listView, iconVisibilityAssertion);
        return false;
    }
    iconCount = usableIcons;

    uint64_t rawColumns = r_responds_main(listView,
                                           "iconColumnsForCurrentOrientation")
        ? r_msg2_main(listView, "iconColumnsForCurrentOrientation",
                      0, 0, 0, 0) : 0;
    uint32_t columns = rawColumns > 0 && rawColumns <= UINT32_MAX
        ? (uint32_t)rawColumns : 4;
    CGRect localScreen = UIScreen.mainScreen.bounds;
    double sourceWidth = frame.width;
    double sourceHeight = frame.height;
    if (isfinite(pageTransform.m11) && fabs(pageTransform.m11) > 1e-9)
        sourceWidth /= pageTransform.m11;
    if (isfinite(pageTransform.m22) && fabs(pageTransform.m22) > 1e-9)
        sourceHeight /= pageTransform.m22;
    if (!isfinite(sourceWidth) || sourceWidth <= 1.0 ||
        !isfinite(sourceHeight) || sourceHeight <= 1.0) {
        free(icons);
        free(iconLayers);
        cr_release_icon_visibility(listView, iconVisibilityAssertion);
        return false;
    }
    CNDCylinderPageGeometry page = {
        .width = sourceWidth,
        .height = sourceHeight,
        .boundsWidth = bounds.width,
        .screenWidth = CGRectGetWidth(localScreen),
        .screenHeight = CGRectGetHeight(localScreen),
        .basePositionX = pagePosition.x,
        .baseOpacity = pageOpacity,
        .columns = columns,
        .subviewCount = directSubviewCount,
        .baseTransform = pageTransform,
    };

    size_t sampleStride = iconCount + 1;
    CNDCylinderLayerSample *samples = calloc(
        (size_t)keyframeCount * sampleStride, sizeof(*samples));
    uint8_t *iconUsage = iconCount ? calloc(iconCount, sizeof(*iconUsage)) : NULL;
    if (!samples || (iconCount && !iconUsage)) {
        free(iconUsage);
        free(samples);
        free(icons);
        free(iconLayers);
        cr_release_icon_visibility(listView, iconVisibilityAssertion);
        return false;
    }
    bool evaluated = true;
    for (uint32_t frame = 0; frame < keyframeCount; frame++) {
        double p = -1.0 + 2.0 * (double)frame /
            (double)(keyframeCount - 1);
        CNDCylinderLayerSample *base = &samples[(size_t)frame * sampleStride];
        if (!cnd_cylinder_evaluate(effect, &page, icons, iconCount,
                                   p * page.width, base, base + 1)) {
            evaluated = false;
            break;
        }
    }
    if (!evaluated) {
        free(iconUsage);
        free(samples);
        free(icons);
        free(iconLayers);
        cr_release_icon_visibility(listView, iconVisibilityAssertion);
        return false;
    }

    uint8_t pageUsage = 0;
    for (uint32_t f = 0; f < keyframeCount; f++) {
        CNDCylinderLayerSample *pageFrame =
            &samples[(size_t)f * sampleStride];
        if (pageFrame->animatesTransform) pageUsage |= CRAnimationTransform;
        if (pageFrame->animatesPositionX) pageUsage |= CRAnimationPositionX;
        if (pageFrame->animatesOpacity) pageUsage |= CRAnimationOpacity;
        for (uint32_t icon = 0; icon < iconCount; icon++) {
            CNDCylinderLayerSample *iconFrame = &pageFrame[1 + icon];
            if (iconFrame->animatesTransform)
                iconUsage[icon] |= CRAnimationTransform;
            if (iconFrame->animatesOpacity)
                iconUsage[icon] |= CRAnimationOpacity;
        }
    }

    CATransform3D transforms[CRMaximumAnimationValues];
    double numbers[CRMaximumAnimationValues];
    uint8_t pageMask = 0;
    double pageBeginTime = 0.0;
    double pageDuration = 0.0;
    double scrollHalfSpan = page.width / group->pageWidth;
    if (pageUsage &&
        !cr_animation_timing(pageLayer, group->scrollLayer,
                             scrollMidpointTime, scrollHalfSpan,
                             &pageBeginTime, &pageDuration)) {
        goto page_fail;
    }
    if (pageUsage & CRAnimationTransform) {
        for (uint32_t f = 0; f < keyframeCount; f++)
            transforms[f] = samples[(size_t)f * sampleStride].transform;
        uint64_t values = cr_make_transform_values(transforms,
                                                   keyframeCount);
        uint64_t retainedAnimation = 0;
        bool added = cr_add_keyframe_animation(pageLayer, "transform",
                                               kCRTransformAnimationKey,
                                               values,
                                               pageBeginTime,
                                               pageDuration, false,
                                               &retainedAnimation);
        if (r_is_objc_ptr(values)) r_msg2(values, "release", 0, 0, 0, 0);
        if (!added || !cr_track_animated_layer(
                pageLayer, CRAnimationTransform, retainedAnimation)) {
            if (r_is_objc_ptr(retainedAnimation))
                r_msg2(retainedAnimation, "release", 0, 0, 0, 0);
            goto page_fail;
        }
        pageMask |= CRAnimationTransform;
    }
    if (pageUsage & CRAnimationPositionX) {
        for (uint32_t f = 0; f < keyframeCount; f++)
            numbers[f] = samples[(size_t)f * sampleStride].positionX;
        uint64_t values = cr_make_number_values(numbers, keyframeCount);
        uint64_t retainedAnimation = 0;
        bool added = cr_add_keyframe_animation(pageLayer, "position.x",
                                               kCRPositionAnimationKey,
                                               values,
                                               pageBeginTime,
                                               pageDuration, false,
                                               &retainedAnimation);
        if (r_is_objc_ptr(values)) r_msg2(values, "release", 0, 0, 0, 0);
        if (!added || !cr_track_animated_layer(
                pageLayer, CRAnimationPositionX, retainedAnimation)) {
            if (r_is_objc_ptr(retainedAnimation))
                r_msg2(retainedAnimation, "release", 0, 0, 0, 0);
            goto page_fail;
        }
        pageMask |= CRAnimationPositionX;
    }
    if (pageUsage & CRAnimationOpacity) {
        for (uint32_t f = 0; f < keyframeCount; f++)
            numbers[f] = samples[(size_t)f * sampleStride].opacity;
        uint64_t values = cr_make_number_values(numbers, keyframeCount);
        uint64_t retainedAnimation = 0;
        bool discreteOpacity = effect == CNDCylinderEffectCardHorizontal ||
            effect == CNDCylinderEffectCardVertical;
        bool added = cr_add_keyframe_animation(pageLayer, "opacity",
                                               kCROpacityAnimationKey,
                                               values,
                                               pageBeginTime,
                                               pageDuration, discreteOpacity,
                                               &retainedAnimation);
        if (r_is_objc_ptr(values)) r_msg2(values, "release", 0, 0, 0, 0);
        if (!added || !cr_track_animated_layer(
                pageLayer, CRAnimationOpacity, retainedAnimation)) {
            if (r_is_objc_ptr(retainedAnimation))
                r_msg2(retainedAnimation, "release", 0, 0, 0, 0);
            goto page_fail;
        }
        pageMask |= CRAnimationOpacity;
    }

    for (uint32_t icon = 0; icon < iconCount; icon++) {
        uint8_t iconMask = 0;
        double iconBeginTime = 0.0;
        double iconDuration = 0.0;
        if (iconUsage[icon] &&
            !cr_animation_timing(iconLayers[icon], group->scrollLayer,
                                 scrollMidpointTime, scrollHalfSpan,
                                 &iconBeginTime, &iconDuration)) {
            goto page_fail;
        }
        if (iconUsage[icon] & CRAnimationTransform) {
            for (uint32_t f = 0; f < keyframeCount; f++) {
                transforms[f] = samples[(size_t)f * sampleStride +
                                        1 + icon].transform;
            }
            uint64_t values = cr_make_transform_values(transforms,
                                                       keyframeCount);
            uint64_t retainedAnimation = 0;
            bool added = cr_add_keyframe_animation(iconLayers[icon], "transform",
                                                   kCRTransformAnimationKey,
                                                   values,
                                                   iconBeginTime,
                                                   iconDuration, false,
                                                   &retainedAnimation);
            if (r_is_objc_ptr(values)) r_msg2(values, "release", 0, 0, 0, 0);
            if (!added || !cr_track_animated_layer(
                    iconLayers[icon], CRAnimationTransform,
                    retainedAnimation)) {
                if (r_is_objc_ptr(retainedAnimation))
                    r_msg2(retainedAnimation, "release", 0, 0, 0, 0);
                goto page_fail;
            }
            iconMask |= CRAnimationTransform;
        }
        if (iconUsage[icon] & CRAnimationOpacity) {
            for (uint32_t f = 0; f < keyframeCount; f++) {
                numbers[f] = samples[(size_t)f * sampleStride +
                                     1 + icon].opacity;
            }
            uint64_t values = cr_make_number_values(numbers,
                                                    keyframeCount);
            uint64_t retainedAnimation = 0;
            bool added = cr_add_keyframe_animation(iconLayers[icon], "opacity",
                                                   kCROpacityAnimationKey,
                                                   values,
                                                   iconBeginTime,
                                                   iconDuration, false,
                                                   &retainedAnimation);
            if (r_is_objc_ptr(values)) r_msg2(values, "release", 0, 0, 0, 0);
            if (!added || !cr_track_animated_layer(
                    iconLayers[icon], CRAnimationOpacity,
                    retainedAnimation)) {
                if (r_is_objc_ptr(retainedAnimation))
                    r_msg2(retainedAnimation, "release", 0, 0, 0, 0);
                goto page_fail;
            }
            iconMask |= CRAnimationOpacity;
        }
        (void)iconMask;
    }

    free(iconUsage);
    free(samples);
    free(icons);
    free(iconLayers);
    if (!cr_register_page_origin(group, originX)) goto page_fail_after_free;
    if (gCylinder.pageCount >= CRMaxPages) goto page_fail_after_free;
    uint64_t retainedListView = r_msg2(listView, "retain", 0, 0, 0, 0);
    if (!r_is_objc_ptr(retainedListView)) goto page_fail_after_free;
    gCylinder.pages[gCylinder.pageCount] = (CRInstalledPage){
        .listView = retainedListView,
        .iconVisibilityAssertion = iconVisibilityAssertion,
    };
    gCylinder.pageCount++;
    printf("[CYLINDER] installed page=0x%llx origin=%.1f icons=%u begin=%.3f\n",
           (unsigned long long)listView, originX, iconCount, pageBeginTime);
    return pageMask || iconCount > 0;

page_fail_after_free:
    cr_release_icon_visibility(listView, iconVisibilityAssertion);
    return false;

page_fail:
    free(iconUsage);
    free(samples);
    free(icons);
    free(iconLayers);
    cr_release_icon_visibility(listView, iconVisibilityAssertion);
    return false;
}

static void cr_remove_animation(uint64_t layer, const char *key)
{
    uint64_t remoteKey = r_nsstr_retained(key);
    if (r_is_objc_ptr(layer) && r_is_objc_ptr(remoteKey))
        r_msg2_main(layer, "removeAnimationForKey:", remoteKey, 0, 0, 0);
    if (r_is_objc_ptr(remoteKey)) r_msg2(remoteKey, "release", 0, 0, 0, 0);
}

static bool cr_reinstall_tracked_animations(void)
{
    uint64_t transformKey = r_nsstr_retained(kCRTransformAnimationKey);
    uint64_t opacityKey = r_nsstr_retained(kCROpacityAnimationKey);
    uint64_t positionKey = r_nsstr_retained(kCRPositionAnimationKey);
    bool ok = r_is_objc_ptr(transformKey) && r_is_objc_ptr(opacityKey) &&
        r_is_objc_ptr(positionKey);
    uint32_t restored = 0;
    for (uint32_t i = 0; ok && i < gCylinder.animatedLayerCount; i++) {
        CRAnimatedLayer *entry = &gCylinder.animatedLayers[i];
        if ((entry->animationMask & CRAnimationTransform) &&
            r_is_objc_ptr(entry->transformAnimation)) {
            r_msg2_main(entry->layer, "addAnimation:forKey:",
                        entry->transformAnimation, transformKey, 0, 0);
            ok = remote_call_current_success();
        }
        if (ok && (entry->animationMask & CRAnimationOpacity) &&
            r_is_objc_ptr(entry->opacityAnimation)) {
            r_msg2_main(entry->layer, "addAnimation:forKey:",
                        entry->opacityAnimation, opacityKey, 0, 0);
            ok = remote_call_current_success();
        }
        if (ok && (entry->animationMask & CRAnimationPositionX) &&
            r_is_objc_ptr(entry->positionAnimation)) {
            r_msg2_main(entry->layer, "addAnimation:forKey:",
                        entry->positionAnimation, positionKey, 0, 0);
            ok = remote_call_current_success();
        }
        if (ok) restored++;
    }
    if (r_is_objc_ptr(transformKey)) r_msg2(transformKey, "release", 0, 0, 0, 0);
    if (r_is_objc_ptr(opacityKey)) r_msg2(opacityKey, "release", 0, 0, 0, 0);
    if (r_is_objc_ptr(positionKey)) r_msg2(positionKey, "release", 0, 0, 0, 0);
    if (ok) printf("[CYLINDER] restored %u animation owners\n", restored);
    return ok;
}

static bool cr_repair_after_frontmost_transition(void)
{
    // SpringBoard may temporarily retime the page container and replace our
    // keyed animations while it borrows icon layers for the app flight. Re-pin
    // every group to its actual resting page, then reclaim the animation keys
    // before the user's first post-transition swipe.
    for (uint32_t i = 0; i < gCylinder.groupCount; i++) {
        CRScrollGroup *group = &gCylinder.groups[i];
        CRPoint offset = {0};
        double settledRawTimeline = 0.0;
        if (!cr_group_content_offset(group, &offset) ||
            !cr_nearest_page_raw_timeline(group,
                                          offset.x / group->pageWidth,
                                          &settledRawTimeline)) {
            return false;
        }
        double timeline = kCRTimelineBias + settledRawTimeline;
        if (!cr_set_float(group->scrollLayer, "setSpeed:", 0.0f) ||
            !cr_set_double(group->scrollLayer, "setBeginTime:", 0.0) ||
            !cr_prepared_set_double(&group->clockSetter, timeline)) {
            return false;
        }
        group->lastTimeline = timeline;
        group->lastRawTimeline = offset.x / group->pageWidth;
        group->settledRawTimeline = settledRawTimeline;
        group->stableTickCount = 0;
        group->restSnapped = true;
        group->gestureArmed = false;
    }
    return cr_reinstall_tracked_animations() &&
        cr_restore_installed_icon_alpha();
}

bool cylinderremade_stop_in_session(void)
{
    if (!gCylinder.active && gCylinder.groupCount == 0 &&
        gCylinder.animatedLayerCount == 0) {
        __atomic_store_n(&gCRTransitionRepairCountdown, 0,
                         __ATOMIC_RELEASE);
        return true;
    }
    bool ok = remote_call_current_success();
    uint32_t oldSettle = r_settle_us(0);
    for (uint32_t i = 0; i < gCylinder.animatedLayerCount; i++) {
        CRAnimatedLayer *entry = &gCylinder.animatedLayers[i];
        if (entry->animationMask & CRAnimationTransform)
            cr_remove_animation(entry->layer, kCRTransformAnimationKey);
        if (entry->animationMask & CRAnimationOpacity)
            cr_remove_animation(entry->layer, kCROpacityAnimationKey);
        if (entry->animationMask & CRAnimationPositionX)
            cr_remove_animation(entry->layer, kCRPositionAnimationKey);
        ok = ok && remote_call_current_success();
        if (r_is_objc_ptr(entry->transformAnimation))
            r_msg2(entry->transformAnimation, "release", 0, 0, 0, 0);
        if (r_is_objc_ptr(entry->opacityAnimation))
            r_msg2(entry->opacityAnimation, "release", 0, 0, 0, 0);
        if (r_is_objc_ptr(entry->positionAnimation))
            r_msg2(entry->positionAnimation, "release", 0, 0, 0, 0);
        if (r_is_objc_ptr(entry->layer))
            r_msg2(entry->layer, "release", 0, 0, 0, 0);
    }
    for (uint32_t i = 0; i < gCylinder.pageCount; i++) {
        cr_release_icon_visibility(
            gCylinder.pages[i].listView,
            gCylinder.pages[i].iconVisibilityAssertion);
        if (r_is_objc_ptr(gCylinder.pages[i].listView))
            r_msg2(gCylinder.pages[i].listView, "release", 0, 0, 0, 0);
    }
    for (uint32_t i = 0; i < gCylinder.groupCount; i++) {
        CRScrollGroup *group = &gCylinder.groups[i];
        if (r_is_objc_ptr(group->scrollLayer)) {
            ok = cr_set_double(group->scrollLayer, "setTimeOffset:",
                               group->originalTimeOffset) && ok;
            ok = cr_set_double(group->scrollLayer, "setBeginTime:",
                               group->originalBeginTime) && ok;
            ok = cr_set_float(group->scrollLayer, "setSpeed:",
                              group->originalSpeed) && ok;
        }
        cr_destroy_double_setter(&group->clockSetter);
        cr_destroy_point_getter(&group->offsetGetter);
        if (r_is_objc_ptr(group->scrollView))
            r_msg2(group->scrollView, "release", 0, 0, 0, 0);
        if (r_is_objc_ptr(group->scrollLayer))
            r_msg2(group->scrollLayer, "release", 0, 0, 0, 0);
    }
    r_settle_us(oldSettle);
    printf("[CYLINDER] stopped pages=%u layers=%u groups=%u ok=%d\n",
           gCylinder.pageCount, gCylinder.animatedLayerCount,
           gCylinder.groupCount, ok);
    memset(&gCylinder, 0, sizeof(gCylinder));
    __atomic_store_n(&gCRTransitionRepairCountdown, 0, __ATOMIC_RELEASE);
    return ok;
}

void cylinderremade_forget_remote_state(void)
{
    memset(&gCylinder, 0, sizeof(gCylinder));
    __atomic_store_n(&gCRTransitionRepairCountdown, 0, __ATOMIC_RELEASE);
}

void cylinderremade_request_icon_alpha_restore(void)
{
    __atomic_store_n(&gCRTransitionRepairCountdown,
                     CRTransitionRepairDelayTicks, __ATOMIC_RELEASE);
}

bool cylinderremade_apply_in_session(CNDCylinderRemadeConfig config)
{
    if (!remote_call_current_success()) return false;
    if (config.effect < 0 || config.effect >= CNDCylinderEffectCount)
        config.effect = CNDCylinderEffectCubeInside;
    if (config.keyframeCount < CRMinimumKeyframes)
        config.keyframeCount = CRMinimumKeyframes;
    if (config.keyframeCount > CRMaximumKeyframes)
        config.keyframeCount = CRMaximumKeyframes;
    if ((config.keyframeCount & 1U) == 0) config.keyframeCount++;
    if (config.keyframeCount > CRMaximumKeyframes)
        config.keyframeCount = CRMaximumKeyframes;

    (void)cylinderremade_stop_in_session();
    gCylinder.effect = config.effect;
    gCylinder.keyframeCount = config.keyframeCount;

    uint64_t listClass = r_class("SBIconListView");
    uint64_t iconClass = r_class("SBIconView");
    uint64_t scrollClass = r_class("UIScrollView");
    if (!r_is_objc_ptr(listClass) || !r_is_objc_ptr(iconClass) ||
        !r_is_objc_ptr(scrollClass)) {
        printf("[CYLINDER] required SpringBoard/UIKit classes missing\n");
        cylinderremade_forget_remote_state();
        return false;
    }

    uint64_t pool = r_autorelease_pool_push();
    uint64_t lists[CRMaxPages] = {0};
    int listCount = cr_collect_home_pages(listClass, lists, CRMaxPages);
    bool ok = listCount > 0;
    int32_t pageGroupIndices[CRMaxPages];
    bool pageGeometryValid[CRMaxPages] = {0};
    CRRect pageBounds[CRMaxPages] = {0};
    CRRect pageFrames[CRMaxPages] = {0};
    for (int i = 0; i < CRMaxPages; i++) {
        pageGroupIndices[i] = -1;
    }
    uint32_t oldSettle = r_settle_us(0);

    // Discover clocks from the pages that are attached right now. SpringBoard
    // commonly detaches the other home-screen pages, so treating a missing
    // scroll-view ancestor as a reason to skip the page makes page one the only
    // page with an installed effect.
    for (int i = 0; ok && i < listCount; i++) {
        uint64_t listView = lists[i];
        if (!cr_get_rect(listView, "bounds", &pageBounds[i]) ||
            !cr_rect_valid(pageBounds[i]) ||
            !cr_get_rect(listView, "frame", &pageFrames[i]) ||
            !cr_point_valid((CRPoint){pageFrames[i].x, pageFrames[i].y})) {
            continue;
        }
        pageGeometryValid[i] = true;
        uint64_t scrollView = cr_find_scroll_view(listView, scrollClass);
        if (!r_is_objc_ptr(scrollView)) continue;
        int groupIndex = cr_group_index(scrollView);
        if (groupIndex < 0) {
            groupIndex = cr_add_group(scrollView, pageBounds[i].width,
                                      scrollClass);
            if (groupIndex < 0) {
                ok = false;
                break;
            }
        }
        if (fabs(gCylinder.groups[groupIndex].pageWidth -
                 pageBounds[i].width) <= 2.0) {
            pageGroupIndices[i] = (int32_t)groupIndex;
        }
    }

    // Bind detached pages to the one compatible discovered clock. Register
    // their stock origins even when their icon hierarchy is not populated yet;
    // this lets the settled-page check request a rebuild as soon as such a page
    // is materialized instead of snapping forever to page one's origin.
    for (int i = 0; ok && i < listCount; i++) {
        if (!pageGeometryValid[i]) continue;
        int groupIndex = pageGroupIndices[i];
        if (groupIndex < 0)
            groupIndex = cr_compatible_group_for_width(pageBounds[i].width);
        if (groupIndex < 0) continue;
        pageGroupIndices[i] = (int32_t)groupIndex;
        if (!cr_register_page_origin(&gCylinder.groups[groupIndex],
                                     pageFrames[i].x)) {
            ok = false;
        }
    }

    for (int i = 0; ok && i < listCount; i++) {
        int groupIndex = pageGroupIndices[i];
        if (groupIndex < 0) continue;
        uint64_t listView = lists[i];
        uint32_t layersBefore = gCylinder.animatedLayerCount;
        if (!cr_install_page(listView,
                             &gCylinder.groups[groupIndex], iconClass,
                             config.effect, config.keyframeCount)) {
            printf("[CYLINDER] skipped page=0x%llx (not animation-ready)\n",
                   (unsigned long long)listView);
            if (gCylinder.animatedLayerCount != layersBefore) ok = false;
        }
    }

    for (uint32_t i = 0; ok && i < gCylinder.groupCount; i++) {
        CRScrollGroup *group = &gCylinder.groups[i];
        CRPoint offset = {0};
        ok = cr_group_content_offset(group, &offset);
        if (!ok) break;
        double rawTimeline = offset.x / group->pageWidth;
        double settledRawTimeline = rawTimeline;
        if (!cr_nearest_page_raw_timeline(group, rawTimeline,
                                          &settledRawTimeline)) {
            ok = false;
            break;
        }
        bool interacting = false;
        if (!cr_scroll_is_interacting(group, &interacting)) {
            ok = false;
            break;
        }
        double initialRawTimeline = interacting
            ? rawTimeline : settledRawTimeline;
        double timeline = kCRTimelineBias + initialRawTimeline;
        ok = cr_set_float(group->scrollLayer, "setSpeed:", 0.0f) &&
            cr_set_double(group->scrollLayer, "setBeginTime:", 0.0) &&
            cr_prepared_set_double(&group->clockSetter, timeline);
        group->lastTimeline = timeline;
        group->lastRawTimeline = rawTimeline;
        group->settledRawTimeline = settledRawTimeline;
        group->stableTickCount = 0;
        group->restSnapped = !interacting;
        group->gestureArmed = interacting;
    }
    r_settle_us(oldSettle);
    if (pool) (void)r_autorelease_pool_pop(pool);

    ok = ok && gCylinder.groupCount > 0 && gCylinder.pageCount > 0 &&
        gCylinder.animatedLayerCount > 0 && remote_call_current_success();
    if (!ok) {
        printf("[CYLINDER] installation failed groups=%u pages=%u layers=%u\n",
               gCylinder.groupCount, gCylinder.pageCount,
               gCylinder.animatedLayerCount);
        (void)cylinderremade_stop_in_session();
        return false;
    }
    gCylinder.active = true;
    printf("[CYLINDER] active effect=%s keyframes=%u groups=%u pages=%u layers=%u\n",
           cnd_cylinder_effect_identifier(config.effect), config.keyframeCount,
           gCylinder.groupCount, gCylinder.pageCount,
           gCylinder.animatedLayerCount);
    return true;
}

bool cylinderremade_tick_in_session(CNDCylinderRemadeTickReport *report)
{
    CNDCylinderRemadeTickReport local = {
        .scrollGroups = gCylinder.groupCount,
        .pages = gCylinder.pageCount,
        .animatedLayers = gCylinder.animatedLayerCount,
    };
    if (!gCylinder.active || !remote_call_current_success()) {
        if (report) *report = local;
        return false;
    }

    bool ok = true;
    bool restoredForGesture = false;
    bool restoredIconAlphaAtRest = false;
    uint32_t oldSettle = r_settle_us(0);
    for (uint32_t i = 0; i < gCylinder.groupCount; i++) {
        CRScrollGroup *group = &gCylinder.groups[i];
        CRPoint offset = {0};
        if (!cr_group_content_offset(group, &offset)) {
            ok = false;
            break;
        }
        double rawTimeline = offset.x / group->pageWidth;
        bool rawChanged = !isfinite(group->lastRawTimeline) ||
            fabs(rawTimeline - group->lastRawTimeline) > 0.00005;

        if (group->restSnapped && !rawChanged) {
            bool tracking = false;
            if (!cr_scroll_is_tracking(group, &tracking)) {
                ok = false;
                break;
            }
            if (tracking && !group->gestureArmed) {
                if (!restoredForGesture &&
                    !cr_reinstall_tracked_animations()) {
                    ok = false;
                    break;
                }
                restoredForGesture = true;
                group->gestureArmed = true;
            } else if (!tracking) {
                group->gestureArmed = false;
            }
        }
        if (rawChanged) {
            if (group->restSnapped && !group->gestureArmed &&
                !restoredForGesture) {
                if (!cr_reinstall_tracked_animations()) {
                    ok = false;
                    break;
                }
                restoredForGesture = true;
            }
            group->restSnapped = false;
            group->gestureArmed = false;
            group->stableTickCount = 0;
        } else if (group->stableTickCount < UINT32_MAX) {
            group->stableTickCount++;
        }

        double clockRawTimeline = rawTimeline;
        if (group->restSnapped) {
            clockRawTimeline = group->settledRawTimeline;
        } else if (group->stableTickCount >= 2) {
            bool interacting = true;
            double nearestRawTimeline = rawTimeline;
            if (!cr_scroll_is_interacting(group, &interacting)) {
                ok = false;
                break;
            }
            if (!interacting &&
                cr_nearest_page_raw_timeline(group, rawTimeline,
                                             &nearestRawTimeline)) {
                group->restSnapped = true;
                group->gestureArmed = false;
                group->settledRawTimeline = nearestRawTimeline;
                clockRawTimeline = nearestRawTimeline;
                if (!restoredIconAlphaAtRest) {
                    if (!cr_restore_installed_icon_alpha()) {
                        ok = false;
                        break;
                    }
                    restoredIconAlphaAtRest = true;
                }
            } else if (interacting) {
                // Recheck after another two stable display samples instead of
                // tripling RemoteCall traffic on every 120 Hz tick while a
                // finger is held still.
                group->stableTickCount = 0;
            }
        }

        double timeline = kCRTimelineBias + clockRawTimeline;
        double fractional = fabs(timeline - round(timeline));
        if (!group->restSnapped && fractional > 0.001) local.moving = true;
        if (!isfinite(group->lastTimeline) ||
            fabs(timeline - group->lastTimeline) > 0.00005) {
            if (!cr_prepared_set_double(&group->clockSetter, timeline)) {
                ok = false;
                break;
            }
            group->lastTimeline = timeline;
            local.updatedGroups++;
        }
        group->lastRawTimeline = rawTimeline;
    }

    // A foreground-app change may alter icon-image alpha and animation timing
    // without moving the page clock. Repair once after the transition, but
    // never while a swipe, deceleration, or touch is active so effect fades and
    // press feedback keep their normal ownership.
    uint32_t transitionRepairTicks = __atomic_load_n(
        &gCRTransitionRepairCountdown, __ATOMIC_ACQUIRE);
    if (ok && transitionRepairTicks > 1) {
        uint32_t expected = transitionRepairTicks;
        (void)__atomic_compare_exchange_n(
            &gCRTransitionRepairCountdown, &expected,
            transitionRepairTicks - 1, false,
            __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
    } else if (ok && transitionRepairTicks == 1) {
        bool allResting = true;
        for (uint32_t i = 0; i < gCylinder.groupCount; i++) {
            bool interacting = false;
            if (!gCylinder.groups[i].restSnapped ||
                !cr_scroll_is_interacting(&gCylinder.groups[i],
                                          &interacting)) {
                allResting = false;
                if (!remote_call_current_success()) ok = false;
                break;
            }
            if (interacting) {
                allResting = false;
                break;
            }
        }
        if (ok && allResting) {
            ok = cr_repair_after_frontmost_transition();
            if (ok) {
                uint32_t expected = 1;
                (void)__atomic_compare_exchange_n(
                    &gCRTransitionRepairCountdown, &expected, 0, false,
                    __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
            }
        }
    }
    r_settle_us(oldSettle);
    if (report) *report = local;
    return ok && remote_call_current_success();
}

bool cylinderremade_is_active(void)
{
    return gCylinder.active;
}

CNDCylinderEffect cylinderremade_active_effect(void)
{
    return gCylinder.active ? gCylinder.effect : CNDCylinderEffectCubeInside;
}
