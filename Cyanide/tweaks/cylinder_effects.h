//
//  cylinder_effects.h
//  Cyanide
//
//  Pure animation math for the RemoteCall-only Cylinder Remade port.
//  The formulas are adapted from Ryan Nair's Cylinder Remade animator:
//  https://github.com/ryannair05/Cylinder-Remade
//

#ifndef cylinder_effects_h
#define cylinder_effects_h

#import <QuartzCore/QuartzCore.h>
#import <stdbool.h>
#import <stddef.h>
#import <stdint.h>

typedef enum {
    CNDCylinderEffectHorizontalAntLines = 0,
    CNDCylinderEffectVerticalAntLines,
    CNDCylinderEffectBackwards,
    CNDCylinderEffectCardHorizontal,
    CNDCylinderEffectCardVertical,
    CNDCylinderEffectScatter,
    CNDCylinderEffectChomp,
    CNDCylinderEffectCubeInside,
    CNDCylinderEffectCubeOutside,
    CNDCylinderEffectDoubleDoor,
    CNDCylinderEffectDoubleHelix,
    CNDCylinderEffectHinge,
    CNDCylinderEffectHyperspace,
    CNDCylinderEffectIconCollection,
    CNDCylinderEffectLeftStairs,
    CNDCylinderEffectRightStairs,
    CNDCylinderEffectPageFade,
    CNDCylinderEffectPageFlip,
    CNDCylinderEffectPageTwist,
    CNDCylinderEffectPsychospiral,
    CNDCylinderEffectShrink,
    CNDCylinderEffectSpin,
    CNDCylinderEffectSuck,
    CNDCylinderEffectVerticalScrolling,
    CNDCylinderEffectVortex,
    CNDCylinderEffectWave,
    CNDCylinderEffectWheel,
    CNDCylinderEffectCount,
} CNDCylinderEffect;

typedef struct {
    double width;
    double height;
    double boundsWidth;
    double screenWidth;
    double screenHeight;
    double basePositionX;
    float baseOpacity;
    uint32_t columns;
    uint32_t subviewCount;
    CATransform3D baseTransform;
} CNDCylinderPageGeometry;

typedef struct {
    double centerX;
    double centerY;
    double originX;
    double originY;
    double width;
    double height;
    float baseOpacity;
    uint32_t sourceIndex;
    CATransform3D baseTransform;
} CNDCylinderIconGeometry;

typedef struct {
    CATransform3D transform;
    double positionX;
    float opacity;
    bool animatesTransform;
    bool animatesPositionX;
    bool animatesOpacity;
} CNDCylinderLayerSample;

const char *cnd_cylinder_effect_identifier(CNDCylinderEffect effect);
const char *cnd_cylinder_effect_display_name(CNDCylinderEffect effect);
CNDCylinderEffect cnd_cylinder_effect_from_identifier(const char *identifier);
bool cnd_cylinder_effect_uses_icons(CNDCylinderEffect effect);
bool cnd_cylinder_effect_targets_direct_subviews(CNDCylinderEffect effect);

// Evaluates one raw signed page-relative offset. The caller supplies immutable,
// unanimated geometry captured before the gesture. Output matrices start from
// each layer's captured baseline, so removing the animation restores the exact
// prior model state. iconSamples may be NULL only when iconCount is zero.
bool cnd_cylinder_evaluate(CNDCylinderEffect effect,
                           const CNDCylinderPageGeometry *page,
                           const CNDCylinderIconGeometry *icons,
                           size_t iconCount,
                           double offset,
                           CNDCylinderLayerSample *pageSample,
                           CNDCylinderLayerSample *iconSamples);

#endif /* cylinder_effects_h */
