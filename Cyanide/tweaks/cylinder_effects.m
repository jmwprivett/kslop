//
//  cylinder_effects.m
//  Cyanide
//
//  Data-oriented reimplementation of Cylinder Remade's animation formulas.
//  This file contains no process access, RemoteCall, hooks, or lifecycle code.
//

#import "cylinder_effects.h"

#import <math.h>
#import <string.h>

typedef struct {
    const char *identifier;
    const char *displayName;
} CNDCylinderEffectMetadata;

static const CNDCylinderEffectMetadata kCNDCylinderEffects[] = {
    { "horizontalAntLines", "Ant Lines (Horizontal)" },
    { "verticalAntLines",   "Ant Lines (Vertical)" },
    { "backwards",          "Backwards" },
    { "cardHorizontal",     "Card (Horizontal)" },
    { "cardVertical",       "Card (Vertical)" },
    { "scatter",            "Checkerboard Scatter" },
    { "chomp",              "Chomp" },
    { "cubeInside",         "Cube Inside" },
    { "cubeOutside",        "Cube Outside" },
    { "doubleDoor",         "Double Door" },
    { "doubleHelix",        "Helix" },
    { "hinge",              "Hinge" },
    { "hyperspace",         "Hyperspace" },
    { "iconCollection",     "Icon Collection" },
    { "leftStairs",         "Left Stairs" },
    { "rightStairs",        "Right Stairs" },
    { "pageFade",           "Page Fade" },
    { "pageFlip",           "Page Flip" },
    { "pageTwist",          "Page Twist" },
    { "psychospiral",       "Psychospiral" },
    { "shrink",             "Shrink" },
    { "spin",               "Spin" },
    { "suck",               "Suck" },
    { "verticalScrolling",  "Vertical Scrolling" },
    { "vortex",             "Vortex" },
    { "wave",               "Wave" },
    { "wheel",              "Wheel" },
};

_Static_assert(sizeof(kCNDCylinderEffects) / sizeof(kCNDCylinderEffects[0]) ==
               CNDCylinderEffectCount,
               "Cylinder effect metadata must cover every effect");

static double cnd_clamp(double value, double low, double high)
{
    return fmin(high, fmax(low, value));
}

static float cnd_opacity(double value)
{
    return (float)cnd_clamp(value, 0.0, 1.0);
}

static bool cnd_valid_page(const CNDCylinderPageGeometry *page)
{
    return page && isfinite(page->width) && page->width > 0.0 &&
        isfinite(page->height) && page->height > 0.0 &&
        isfinite(page->boundsWidth) && page->boundsWidth > 0.0 &&
        isfinite(page->screenWidth) && page->screenWidth > 0.0 &&
        isfinite(page->screenHeight) && page->screenHeight > 0.0 &&
        isfinite(page->basePositionX) && isfinite(page->baseOpacity);
}

static bool cnd_valid_icon(const CNDCylinderIconGeometry *icon)
{
    return icon && isfinite(icon->centerX) && isfinite(icon->centerY) &&
        isfinite(icon->originX) && isfinite(icon->originY) &&
        isfinite(icon->width) && icon->width >= 0.0 &&
        isfinite(icon->height) && icon->height >= 0.0 &&
        isfinite(icon->baseOpacity);
}

static void cnd_translate2(CATransform3D *transform, double x, double y)
{
    *transform = CATransform3DTranslate(*transform, x, y, 0.0);
}

static void cnd_translate3(CATransform3D *transform,
                           double x, double y, double z,
                           double perspectiveDistance)
{
    double oldM34 = transform->m34;
    transform->m34 = -1.0 / perspectiveDistance;
    *transform = CATransform3DTranslate(*transform, x, y, z);
    transform->m34 = oldM34;
}

static void cnd_rotate(CATransform3D *transform,
                       double angle, double x, double y, double z,
                       double perspectiveDistance)
{
    if (x != 0.0 || y != 0.0) transform->m34 = -1.0 / perspectiveDistance;
    *transform = CATransform3DRotate(*transform, angle, x, y, z);
}

static void cnd_scale(CATransform3D *transform,
                      double scale,
                      double perspectiveDistance)
{
    double oldM34 = transform->m34;
    transform->m34 = -1.0 / perspectiveDistance;
    *transform = CATransform3DScale(*transform, scale, scale, 1.0);
    transform->m34 = oldM34;
}

static void cnd_init_sample(CNDCylinderLayerSample *sample,
                            CATransform3D transform,
                            double positionX,
                            float opacity)
{
    *sample = (CNDCylinderLayerSample){
        .transform = transform,
        .positionX = positionX,
        .opacity = opacity,
    };
}

const char *cnd_cylinder_effect_identifier(CNDCylinderEffect effect)
{
    if (effect < 0 || effect >= CNDCylinderEffectCount) return "cubeInside";
    return kCNDCylinderEffects[effect].identifier;
}

const char *cnd_cylinder_effect_display_name(CNDCylinderEffect effect)
{
    if (effect < 0 || effect >= CNDCylinderEffectCount) return "Cube Inside";
    return kCNDCylinderEffects[effect].displayName;
}

CNDCylinderEffect cnd_cylinder_effect_from_identifier(const char *identifier)
{
    if (!identifier || !identifier[0]) return CNDCylinderEffectCubeInside;
    for (int i = 0; i < CNDCylinderEffectCount; i++) {
        if (strcmp(identifier, kCNDCylinderEffects[i].identifier) == 0) {
            return (CNDCylinderEffect)i;
        }
    }
    return CNDCylinderEffectCubeInside;
}

bool cnd_cylinder_effect_uses_icons(CNDCylinderEffect effect)
{
    switch (effect) {
        case CNDCylinderEffectHorizontalAntLines:
        case CNDCylinderEffectVerticalAntLines:
        case CNDCylinderEffectScatter:
        case CNDCylinderEffectChomp:
        case CNDCylinderEffectDoubleDoor:
        case CNDCylinderEffectDoubleHelix:
        case CNDCylinderEffectHyperspace:
        case CNDCylinderEffectIconCollection:
        case CNDCylinderEffectPageFade:
        case CNDCylinderEffectPsychospiral:
        case CNDCylinderEffectShrink:
        case CNDCylinderEffectSpin:
        case CNDCylinderEffectSuck:
        case CNDCylinderEffectVortex:
        case CNDCylinderEffectWave:
        case CNDCylinderEffectWheel:
            return true;
        default:
            return false;
    }
}

bool cnd_cylinder_effect_targets_direct_subviews(CNDCylinderEffect effect)
{
    switch (effect) {
        case CNDCylinderEffectHorizontalAntLines:
        case CNDCylinderEffectVerticalAntLines:
        case CNDCylinderEffectChomp:
        case CNDCylinderEffectDoubleDoor:
        case CNDCylinderEffectPageFade:
        case CNDCylinderEffectShrink:
        case CNDCylinderEffectSpin:
        case CNDCylinderEffectSuck:
        case CNDCylinderEffectVortex:
        case CNDCylinderEffectWave:
        case CNDCylinderEffectWheel:
            return true;
        default:
            return false;
    }
}

static void cnd_evaluate_page(CNDCylinderEffect effect,
                              const CNDCylinderPageGeometry *page,
                              double offset,
                              CNDCylinderLayerSample *sample)
{
    const double W = page->width;
    const double H = page->height;
    // Cylinder Remade evaluates the raw page-relative displacement. Runtime
    // viewport eligibility, not the effect formula, decides when it resets.
    const double p = offset / W;
    const double a = fabs(p);
    const double o = offset;
    const double D = (page->screenWidth + page->screenHeight) / 2.0;
    const double pi = M_PI;

    // Rest must be the captured model state byte-for-byte. In particular, a
    // zero-angle X/Y rotation still writes m34, which would otherwise leave a
    // latent perspective transform while the page is stationary.
    if (a <= 1e-12) return;

    switch (effect) {
        case CNDCylinderEffectHorizontalAntLines:
        case CNDCylinderEffectVerticalAntLines:
            sample->animatesTransform = true;
            sample->animatesOpacity = true;
            cnd_translate2(&sample->transform, o, 0.0);
            sample->opacity = cnd_opacity(1.0 - a);
            break;

        case CNDCylinderEffectBackwards:
            sample->animatesTransform = true;
            cnd_translate2(&sample->transform, 2.0 * o, 0.0);
            break;

        case CNDCylinderEffectCardHorizontal:
        case CNDCylinderEffectCardVertical:
            sample->animatesPositionX = true;
            sample->animatesTransform = true;
            sample->animatesOpacity = true;
            sample->positionX = page->basePositionX + o;
            sample->opacity = a >= 0.5 ? 0.0f : page->baseOpacity;
            if (a > 1e-12) {
                if (effect == CNDCylinderEffectCardHorizontal)
                    cnd_rotate(&sample->transform, -pi * p, 0.0, 1.0, 0.0, D);
                else
                    cnd_rotate(&sample->transform, pi * p, 1.0, 0.0, 0.0, D);
            }
            break;

        case CNDCylinderEffectCubeInside:
        case CNDCylinderEffectCubeOutside: {
            sample->animatesPositionX = true;
            sample->animatesTransform = true;
            sample->positionX = page->basePositionX + o;
            double angle = p * M_PI_2;
            if (effect == CNDCylinderEffectCubeOutside) angle = -angle;
            double half = W / 2.0;
            double x = half * cos(fabs(angle)) - half;
            if (p > 0.0) x = -x;
            x -= o;
            double z = half * sin(fabs(angle));
            if (effect == CNDCylinderEffectCubeOutside) z = -z;
            cnd_translate3(&sample->transform, x, 0.0, z, D);
            if (a > 1e-12)
                cnd_rotate(&sample->transform, angle, 0.0, 1.0, 0.0, D);

            if (effect == CNDCylinderEffectCubeOutside) {
                sample->animatesOpacity = true;
                // Stable complementary-angle form of the upstream visibility
                // threshold; avoids x==0 and near-pi/2 cancellation.
                double gap = atan2(fabs(x), fmax(1e-9, D - z));
                double remaining = M_PI_2 - fabs(angle);
                double multiplier = remaining >= gap || gap <= 1e-12
                    ? 1.0 : cnd_clamp(remaining / gap, 0.0, 1.0);
                sample->opacity = cnd_opacity(multiplier);
            }
            break;
        }

        case CNDCylinderEffectDoubleDoor:
        case CNDCylinderEffectHyperspace:
        case CNDCylinderEffectPsychospiral:
        case CNDCylinderEffectWave:
            sample->animatesTransform = true;
            cnd_translate2(&sample->transform, o, 0.0);
            break;

        case CNDCylinderEffectHinge: {
            sample->animatesPositionX = true;
            sample->animatesTransform = true;
            sample->positionX = page->basePositionX + o;
            double pivot = p > 0.0 ? -W / 2.0 : W / 2.0;
            cnd_translate2(&sample->transform, pivot, 0.0);
            if (a > 1e-12)
                cnd_rotate(&sample->transform, pi * p, 0.0, 1.0, 0.0, D);
            cnd_translate2(&sample->transform, -pivot, 0.0);
            break;
        }

        case CNDCylinderEffectLeftStairs:
        case CNDCylinderEffectRightStairs:
            sample->animatesTransform = true;
            cnd_translate3(&sample->transform,
                           -20.0 * p,
                           0.0,
                           (effect == CNDCylinderEffectLeftStairs ? -100.0 : 100.0) * p,
                           D);
            break;

        case CNDCylinderEffectPageFade:
            sample->animatesOpacity = true;
            sample->opacity = cnd_opacity(
                1.0 - fabs(o / page->boundsWidth));
            break;

        case CNDCylinderEffectPageFlip:
            sample->animatesTransform = true;
            sample->animatesOpacity = true;
            sample->opacity = cnd_opacity(1.0 - a);
            if (a > 1e-12)
                cnd_rotate(&sample->transform, pi * p, 0.0, 1.0, 0.0, D);
            break;

        case CNDCylinderEffectPageTwist:
            sample->animatesTransform = true;
            sample->animatesOpacity = true;
            sample->opacity = cnd_opacity(1.0 - a);
            if (a > 1e-12)
                cnd_rotate(&sample->transform, -(2.0 / 3.0) * pi * p,
                           1.0, 0.0, 0.0, D);
            break;

        case CNDCylinderEffectVerticalScrolling:
            sample->animatesTransform = true;
            sample->animatesOpacity = true;
            cnd_translate2(&sample->transform, o, p * H);
            sample->opacity = cnd_opacity(1.0 - a);
            break;

        case CNDCylinderEffectVortex: {
            double fade = cnd_clamp(3.0 * a - 1.0, 0.0, 1.0);
            sample->animatesTransform = true;
            sample->animatesOpacity = true;
            cnd_translate2(&sample->transform, o, 0.0);
            sample->opacity = cnd_opacity(1.0 - fade);
            break;
        }

        case CNDCylinderEffectWheel:
            sample->animatesPositionX = true;
            sample->positionX = page->basePositionX + o;
            break;

        default:
            break;
    }
}

static void cnd_evaluate_icons(CNDCylinderEffect effect,
                               const CNDCylinderPageGeometry *page,
                               const CNDCylinderIconGeometry *icons,
                               size_t count,
                               double offset,
                               CNDCylinderLayerSample *pageSample,
                               CNDCylinderLayerSample *samples)
{
    const double W = page->width;
    const double H = page->height;
    const double divisor = effect == CNDCylinderEffectPsychospiral
        ? page->boundsWidth : W;
    const double p = offset / divisor;
    const double a = fabs(p);
    const double o = offset;
    const double D = (page->screenWidth + page->screenHeight) / 2.0;
    const double centerX = W / 2.0;
    const double centerY = H / 2.0 + 7.0;
    const double sign = p > 0.0 ? 1.0 : -1.0;

    if (a <= 1e-12) return;

    double horizontalDirections[count > 0 ? count : 1];
    double verticalDirections[count > 0 ? count : 1];
    double direction = 1.0;
    double last = 0.0;
    for (size_t i = 0; i < count; i++) {
        if (icons[i].originY > last) {
            direction = -direction;
            last = icons[i].originY;
        }
        horizontalDirections[i] = direction;
    }
    direction = 1.0;
    last = W;
    for (size_t i = 0; i < count; i++) {
        direction = last > icons[i].originX ? -1.0 : -direction;
        last = icons[i].originX;
        verticalDirections[i] = direction;
    }

    for (size_t i = 0; i < count; i++) {
        const CNDCylinderIconGeometry *icon = &icons[i];
        CNDCylinderLayerSample *sample = &samples[i];
        if (!cnd_valid_icon(icon)) continue;

        const double x = icon->centerX;
        const double y = icon->centerY;

        switch (effect) {
            case CNDCylinderEffectHorizontalAntLines:
                sample->animatesTransform = true;
                cnd_translate2(&sample->transform,
                               horizontalDirections[i] * o, 0.0);
                break;

            case CNDCylinderEffectVerticalAntLines:
                sample->animatesTransform = true;
                cnd_translate2(&sample->transform,
                               0.0, verticalDirections[i] * p * H);
                break;

            case CNDCylinderEffectScatter:
                sample->animatesTransform = true;
                cnd_translate2(&sample->transform, 0.0,
                               (icon->sourceIndex & 1 ? 1.0 : -1.0) *
                               a * H / 2.0);
                break;

            case CNDCylinderEffectChomp:
                // Preserve the source literally: each direct subview appends
                // another translation to the page, using half the page width
                // as the vertical split. This is odd, but it is observable.
                pageSample->animatesTransform = true;
                cnd_translate2(&pageSample->transform, 0.0,
                               (y < W / 2.0 ? -1.0 : 1.0) *
                               a * page->screenHeight / 2.0);
                break;

            case CNDCylinderEffectDoubleDoor:
                sample->animatesTransform = true;
                cnd_translate2(&sample->transform,
                               (x > W / 2.0 ? 1.0 : -1.0) * a * W,
                               0.0);
                break;

            case CNDCylinderEffectDoubleHelix: {
                sample->animatesTransform = true;
                double columns = page->columns > 0 ? (double)page->columns : 4.0;
                double denominator = 7.5 - columns;
                if (fabs(denominator) < 1e-6) break;
                double q = p / (a + 0.0001);
                double ox = centerX - x;
                double oy = centerY - y;
                double phase = 4.0 * M_PI * p +
                    8.0 * (oy - ox / columns) / (1.33 * H);
                double full = fmin(5.0 * a, 1.0);
                double nudge = 0.1 * (double)(icon->sourceIndex + 1);
                double tx = full * (ox - q * (W / denominator) * sin(phase) + nudge);
                double ty = full * (ox / columns + nudge);
                double angle = full * (phase + 0.5 * M_PI * q);
                cnd_translate3(&sample->transform, tx, ty, 0.0, D);
                if (a > 1e-12)
                    cnd_rotate(&sample->transform, angle, 0.0, 1.0, 0.0, D);
                break;
            }

            case CNDCylinderEffectHyperspace: {
                sample->animatesTransform = true;
                sample->animatesOpacity = true;
                double full = fmin(5.0 * a, 1.0);
                double runaway = cnd_clamp((a - 0.2) / 0.7, 0.0, 1.0);
                double dx = centerX - x;
                double dy = centerY - y;
                double side = dx < 0.0 ? -1.0 : 1.0;
                double pitch = M_PI / 2.4;
                if (dx == 0.0 && dy != 0.0) {
                    // Preserve Cylinder Remade's unusual middleX/iconY
                    // comparison. Using dy here looks more natural, but sends
                    // center-column icons along a different path upstream.
                    double verticalSide = centerX - y > 0.0 ? -1.0 : 1.0;
                    cnd_rotate(&sample->transform,
                               full * pitch * verticalSide,
                               1.0, 0.0, 1.0, D);
                    cnd_translate2(&sample->transform,
                                   -500.0 * runaway * verticalSide * sign, 0.0);
                } else if (dx != 0.0) {
                    cnd_rotate(&sample->transform,
                               full * atan2(dy * side, fabs(dx)),
                               0.0, 0.0, 1.0, D);
                }
                cnd_rotate(&sample->transform,
                           full * pitch * side,
                           0.0, 1.0, 0.0, D);
                cnd_translate2(&sample->transform,
                               500.0 * runaway * side * sign, 0.0);
                sample->opacity = cnd_opacity(1.0 - runaway);
                break;
            }

            case CNDCylinderEffectIconCollection:
                sample->animatesTransform = true;
                cnd_translate2(&sample->transform,
                               a * (W / 2.0 - x),
                               a * (H / 2.0 - y));
                break;

            case CNDCylinderEffectPageFade:
                sample->animatesOpacity = true;
                sample->opacity = cnd_opacity(
                    1.0 - fabs(o / page->boundsWidth));
                break;

            case CNDCylinderEffectPsychospiral: {
                sample->animatesTransform = true;
                if (count == 0) break;
                double full = fmin(5.0 * a, 1.0);
                double runaway = cnd_clamp((a - 0.2) / 0.6, 0.0, 1.0);
                double denominator = page->subviewCount > 0
                    ? (double)page->subviewCount : (double)count;
                double fraction = (double)icon->sourceIndex / denominator;
                double limit = 3.5 * M_PI;
                double angle = limit * fraction +
                    runaway * (limit - limit * fraction);
                double radius = centerY * fraction +
                    runaway * (centerY - centerY * fraction) + 45.0;
                cnd_translate2(&sample->transform,
                               full * (centerX + sign * radius * cos(angle) - x),
                               full * (centerY + sign * radius * sin(angle) - y));
                cnd_rotate(&sample->transform, full * angle,
                           0.0, 0.0, 1.0, D);
                double scale = fmin(1.0,
                    1.0 - (1.0 - radius / (centerY + 50.0)) * full);
                cnd_scale(&sample->transform, scale * scale, D);
                break;
            }

            case CNDCylinderEffectShrink:
                sample->animatesTransform = true;
                cnd_scale(&sample->transform,
                          1.0 - fabs(offset / page->boundsWidth), D);
                break;

            case CNDCylinderEffectSpin:
                sample->animatesTransform = true;
                cnd_rotate(&sample->transform, p * M_PI * 2.0,
                           0.0, 0.0, 1.0, D);
                break;

            case CNDCylinderEffectSuck: {
                sample->animatesTransform = true;
                bool right = p > 0.0;
                double divisorX = right ? page->screenWidth - x : x;
                double targetX = right ? W : 0.0;
                double targetY = H + 7.0 + icon->height / 2.0;
                double ratio = y / divisorX;
                // Keep the source's atan quotient and its quadrants. Only the
                // exact 0/0 singularity gets a finite neutral fallback.
                double iconAngle = isnan(ratio) ? 0.0 : atan(ratio);
                cnd_translate2(&sample->transform,
                               (targetX - x) * a,
                               (targetY - y) * a);
                cnd_rotate(&sample->transform, p * iconAngle,
                           0.0, 0.0, 1.0, D);
                cnd_scale(&sample->transform, sqrt(1.0 - a), D);
                break;
            }

            case CNDCylinderEffectVortex: {
                sample->animatesTransform = true;
                size_t denominator = page->subviewCount > 0
                    ? page->subviewCount : count;
                if (denominator == 0) break;
                double radius = 0.60 * centerX;
                if (radius > H) radius = 0.30 * H;
                double stage1 = fmin(3.0 * a, 1.0);
                double stage2 = cnd_clamp(3.0 * a - 1.0, 0.0, 1.0);
                double angle = 2.0 * M_PI *
                    ((double)icon->sourceIndex / (double)denominator) -
                    M_PI / 6.0 + stage2 * M_PI / 3.0;
                cnd_translate2(&sample->transform,
                               stage1 * (centerX + radius * cos(angle) - x),
                               stage1 * (centerY - radius * sin(angle) - y));
                cnd_rotate(&sample->transform,
                           -stage1 * (M_PI_2 + angle),
                           0.0, 0.0, 1.0, D);
                break;
            }

            case CNDCylinderEffectWave: {
                sample->animatesTransform = true;
                size_t denominator = page->subviewCount > 0
                    ? page->subviewCount : count;
                if (denominator == 0) break;
                double stagger = p < 0.0
                    ? (double)denominator - (double)icon->sourceIndex
                    : (double)icon->sourceIndex - 1.0;
                double iconProgress = a -
                    (0.525 / (double)denominator) * stagger;
                if (iconProgress > 0.0) {
                    double waveDirection = p < 0.0 ? 1.0 : -1.0;
                    cnd_translate2(&sample->transform,
                                   waveDirection * iconProgress * 12.25 * W,
                                   0.0);
                }
                break;
            }

            case CNDCylinderEffectWheel: {
                sample->animatesTransform = true;
                double pivotX = W / 2.0 - x;
                double pivotY = page->screenHeight - y;
                double relativeX = (p < 0.0 ? x : W - x) / W;
                double angle = -p * (1.0 + 2.0 * relativeX) * M_PI_2;
                cnd_translate2(&sample->transform, pivotX, pivotY);
                cnd_rotate(&sample->transform, angle, 0.0, 0.0, 1.0, D);
                cnd_translate2(&sample->transform, -pivotX, -pivotY);
                break;
            }

            default:
                break;
        }
    }
}

bool cnd_cylinder_evaluate(CNDCylinderEffect effect,
                           const CNDCylinderPageGeometry *page,
                           const CNDCylinderIconGeometry *icons,
                           size_t iconCount,
                           double offset,
                           CNDCylinderLayerSample *pageSample,
                           CNDCylinderLayerSample *iconSamples)
{
    if (effect < 0 || effect >= CNDCylinderEffectCount ||
        !cnd_valid_page(page) || !isfinite(offset) || !pageSample ||
        (iconCount > 0 && (!icons || !iconSamples))) {
        return false;
    }

    cnd_init_sample(pageSample, page->baseTransform,
                    page->basePositionX, page->baseOpacity);
    for (size_t i = 0; i < iconCount; i++) {
        cnd_init_sample(&iconSamples[i], icons[i].baseTransform,
                        0.0, icons[i].baseOpacity);
    }

    cnd_evaluate_page(effect, page, offset, pageSample);
    if (cnd_cylinder_effect_uses_icons(effect) && iconCount > 0) {
        cnd_evaluate_icons(effect, page, icons, iconCount,
                           offset, pageSample, iconSamples);
    }
    return true;
}
