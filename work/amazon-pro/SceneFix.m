#import <UIKit/UIKit.h>
#import <objc/message.h>
#import <objc/runtime.h>

static UIWindowScene *WYForegroundWindowScene(void)
{
    UIWindowScene *fallback = nil;
    for (UIScene *scene in [[UIApplication sharedApplication] connectedScenes]) {
        if (![scene isKindOfClass:UIWindowScene.class]) {
            continue;
        }
        UIWindowScene *windowScene = (UIWindowScene *)scene;
        if (windowScene.activationState == UISceneActivationStateForegroundActive) {
            return windowScene;
        }
        if (!fallback && windowScene.activationState != UISceneActivationStateBackground) {
            fallback = windowScene;
        }
    }
    return fallback;
}

static void WYAttachGateWindowToScene(void)
{
    Class gateClass = NSClassFromString(@"CGate");
    if (!gateClass) {
        return;
    }

    id gate = ((id (*)(id, SEL))objc_msgSend)((id)gateClass, sel_registerName("shared"));
    if (!gate) {
        return;
    }

    Ivar windowIvar = class_getInstanceVariable(gateClass, "_win");
    Ivar controllerIvar = class_getInstanceVariable(gateClass, "_vc");
    if (!windowIvar || !controllerIvar) {
        return;
    }
    uint8_t *gateBytes = (uint8_t *)(__bridge void *)gate;
    id controller = (__bridge id)(
        *(void **)(gateBytes + ivar_getOffset(controllerIvar))
    );
    UIWindow *window = (__bridge UIWindow *)(
        *(void **)(gateBytes + ivar_getOffset(windowIvar))
    );
    // _vc is non-nil while CardGate is showing the login or checking screen.
    // When CardGate finishes authorization it clears _vc and hides its window.
    if (!controller || !window) {
        return;
    }

    if (window.windowScene == nil) {
        UIWindowScene *scene = WYForegroundWindowScene();
        if (!scene) {
            return;
        }
        window.windowScene = scene;
    }
    if (window.rootViewController != controller) {
        window.rootViewController = controller;
    }
    window.windowLevel = UIWindowLevelAlert + 1000;
    if (window.hidden || !window.isKeyWindow) {
        window.hidden = NO;
        [window makeKeyAndVisible];
    }
}

__attribute__((constructor))
static void WYSceneFixInitialize(void)
{
    dispatch_async(dispatch_get_main_queue(), ^{
        [NSTimer scheduledTimerWithTimeInterval:0.15
                                        repeats:YES
                                          block:^(NSTimer *timer) {
            WYAttachGateWindowToScene();
        }];
    });
}

