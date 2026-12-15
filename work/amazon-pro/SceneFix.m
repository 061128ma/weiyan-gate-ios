#import <UIKit/UIKit.h>
#import <objc/message.h>
#import <objc/runtime.h>

static IMP gOriginalSetRootViewController = NULL;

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

static void WYSetRootViewController(UIWindow *window, SEL command, UIViewController *controller)
{
    UIWindow *gateWindow = nil;
    id gateController = nil;

    Class gateClass = NSClassFromString(@"CGate");
    if (gateClass) {
        Ivar windowIvar = class_getInstanceVariable(gateClass, "_win");
        Ivar controllerIvar = class_getInstanceVariable(gateClass, "_vc");
        id gate = ((id (*)(id, SEL))objc_msgSend)((id)gateClass, sel_registerName("shared"));
        if (gate && windowIvar && controllerIvar) {
            uint8_t *gateBytes = (uint8_t *)(__bridge void *)gate;
            gateWindow = (__bridge UIWindow *)(
                *(void **)(gateBytes + ivar_getOffset(windowIvar))
            );
            gateController = (__bridge id)(
                *(void **)(gateBytes + ivar_getOffset(controllerIvar))
            );
        }
    }

    if (gateController && window == gateWindow && controller != gateController) {
        // T3Gate tries to replace the CardGate window's root controller during
        // launch. Redirect that controller to the real app window underneath.
        UIWindow *appWindow = nil;
        for (UIWindow *candidate in [UIApplication sharedApplication].windows) {
            if (candidate == gateWindow || candidate.hidden ||
                candidate.windowLevel >= UIWindowLevelAlert ||
                candidate.rootViewController == nil) {
                continue;
            }
            if (candidate.windowScene && window.windowScene &&
                candidate.windowScene != window.windowScene) {
                continue;
            }
            appWindow = candidate;
            break;
        }
        if (appWindow) {
            ((void (*)(id, SEL, id))gOriginalSetRootViewController)(
                appWindow, command, controller
            );
        }
        return;
    }

    ((void (*)(id, SEL, id))gOriginalSetRootViewController)(window, command, controller);
}

static void WYInstallRootViewControllerHook(void)
{
    Method method = class_getInstanceMethod(UIWindow.class, @selector(setRootViewController:));
    if (method && gOriginalSetRootViewController == NULL) {
        gOriginalSetRootViewController = method_setImplementation(method, (IMP)WYSetRootViewController);
    }
}

__attribute__((constructor))
static void WYSceneFixInitialize(void)
{
    WYInstallRootViewControllerHook();
    dispatch_async(dispatch_get_main_queue(), ^{
        [NSTimer scheduledTimerWithTimeInterval:0.15
                                        repeats:YES
                                          block:^(NSTimer *timer) {
            WYAttachGateWindowToScene();
        }];
    });
}

