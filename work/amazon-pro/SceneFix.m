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
    if (!windowIvar) {
        return;
    }
    uint8_t *gateBytes = (uint8_t *)(__bridge void *)gate;
    UIWindow *window = (__bridge UIWindow *)(
        *(void **)(gateBytes + ivar_getOffset(windowIvar))
    );
    if (!window || window.windowScene != nil) {
        return;
    }

    UIWindowScene *scene = WYForegroundWindowScene();
    if (!scene) {
        return;
    }
    window.windowScene = scene;
    window.hidden = NO;
    [window makeKeyAndVisible];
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

