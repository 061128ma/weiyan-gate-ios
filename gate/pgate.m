// 微验 v2 门禁 dylib（Pear 定制）—— 自定义卡密界面 + 对称管道
// 请求: hex( RC4( b64custom( RC4(plain, K1), ALPHABET ), K3 ) )
// 响应: RC4( b64custom_decode( RC4(hex_decode(body), K3), ALPHABET ), K1 ) -> JSON

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <CommonCrypto/CommonCrypto.h>
#include <stdio.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "config.h"

static NSString *const kCard = @"pear_card";
static NSString *const kVip = @"pear_vip";
static NSString *const kDev = @"pear_dev";

#pragma mark - utils

static void pg_log(NSString *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    NSString *msg = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);
    NSLog(@"[pgate] %@", msg);
    NSString *dir = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
    if (dir) {
        FILE *f = fopen([dir stringByAppendingPathComponent:@"kgate.log"].UTF8String, "a");
        if (f) { fprintf(f, "%ld %s\n", (long)time(NULL), msg.UTF8String); fclose(f); }
    }
}

static NSString *data2hex(NSData *d) {
    const uint8_t *p = d.bytes;
    NSMutableString *s = [NSMutableString stringWithCapacity:d.length * 2];
    for (NSUInteger i = 0; i < d.length; i++) [s appendFormat:@"%02x", p[i]];
    return s;
}

static NSData *hex2data(NSString *hex) {
    hex = [hex stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if (hex.length % 2) return nil;
    NSMutableData *d = [NSMutableData dataWithCapacity:hex.length / 2];
    for (NSUInteger i = 0; i < hex.length; i += 2) {
        unsigned v = 0;
        if (sscanf([[hex substringWithRange:NSMakeRange(i, 2)] UTF8String], "%2x", &v) != 1) return nil;
        uint8_t b = (uint8_t)v;
        [d appendBytes:&b length:1];
    }
    return d;
}

static NSString *md5hex(NSString *s) {
    unsigned char out[16];
    NSData *d = [s dataUsingEncoding:NSUTF8StringEncoding];
    CC_MD5(d.bytes, (CC_LONG)d.length, out);
    NSMutableString *r = [NSMutableString stringWithCapacity:32];
    for (int i = 0; i < 16; i++) [r appendFormat:@"%02x", out[i]];
    return r;
}

static NSData *rc4(NSData *in, NSString *key) {
    const uint8_t *k = (const uint8_t *)key.UTF8String;
    size_t klen = strlen((const char *)k);
    uint8_t s[256];
    for (int i = 0; i < 256; i++) s[i] = (uint8_t)i;
    int j = 0;
    for (int i = 0; i < 256; i++) {
        j = (j + s[i] + k[i % klen]) & 0xFF;
        uint8_t t = s[i]; s[i] = s[j]; s[j] = t;
    }
    NSMutableData *out = [NSMutableData dataWithLength:in.length];
    uint8_t *o = out.mutableBytes;
    const uint8_t *p = in.bytes;
    int a = 0; j = 0;
    for (NSUInteger i = 0; i < in.length; i++) {
        a = (a + 1) & 0xFF;
        j = (j + s[a]) & 0xFF;
        uint8_t t = s[a]; s[a] = s[j]; s[j] = t;
        o[i] = p[i] ^ s[(s[a] + s[j]) & 0xFF];
    }
    return out;
}

static NSString *b64e(NSData *data) {
    const char *alpha = WY_B64.UTF8String;
    if (strlen(alpha) != 64) return nil;
    const uint8_t *p = data.bytes;
    NSMutableString *out = [NSMutableString string];
    int val = 0, valb = -6;
    for (NSUInteger i = 0; i < data.length; i++) {
        val = ((val << 8) + p[i]) & 0xFFFFFFFF;
        valb += 8;
        while (valb >= 0) {
            [out appendFormat:@"%c", alpha[(val >> valb) & 0x3F]];
            valb -= 6;
        }
    }
    if (valb > -6) [out appendFormat:@"%c", alpha[((val << 8) >> (valb + 8)) & 0x3F]];
    while (out.length % 4) [out appendString:@"="];
    return out;
}

static NSData *b64d(NSString *s) {
    const char *alpha = WY_B64.UTF8String;
    if (strlen(alpha) != 64) return nil;
    int table[256];
    for (int i = 0; i < 256; i++) table[i] = -1;
    for (int i = 0; i < 64; i++) table[(unsigned char)alpha[i]] = i;
    NSMutableData *out = [NSMutableData data];
    int val = 0, valb = -8;
    const char *c = s.UTF8String;
    for (NSUInteger i = 0; c && c[i]; i++) {
        int d = table[(unsigned char)c[i]];
        if (d < 0) break;
        val = ((val << 6) + d) & 0xFFFFFFFF;
        valb += 6;
        if (valb >= 0) {
            uint8_t b = (uint8_t)((val >> valb) & 0xFF);
            [out appendBytes:&b length:1];
            valb -= 8;
        }
    }
    return out;
}

static NSString *seal(NSString *plain) {
    NSData *a = rc4([plain dataUsingEncoding:NSUTF8StringEncoding], WY_K1);
    NSString *b = b64e(a);
    if (!b) return nil;
    NSData *c = rc4([b dataUsingEncoding:NSUTF8StringEncoding], WY_K3);
    return data2hex(c);
}

static NSString *open_(NSString *hexBody) {
    NSData *raw = hex2data(hexBody);
    if (!raw) return nil;
    NSData *y = rc4(raw, WY_K3);
    NSString *yStr = [[NSString alloc] initWithData:y encoding:NSISOLatin1StringEncoding];
    if (!yStr) return nil;
    NSData *b = b64d(yStr);
    if (!b) return nil;
    NSData *x = rc4(b, WY_K1);
    return [[NSString alloc] initWithData:x encoding:NSUTF8StringEncoding];
}

#pragma mark - http

static NSData *post_sync(NSString *url, NSString *body) {
    __block NSData *out = nil;
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:url]];
    req.HTTPMethod = @"POST";
    [req setValue:@"text/plain" forHTTPHeaderField:@"Content-Type"];
    req.HTTPBody = [body dataUsingEncoding:NSUTF8StringEncoding];
    req.timeoutInterval = 12;
    NSURLSessionConfiguration *cfg = [NSURLSessionConfiguration ephemeralSessionConfiguration];
    NSURLSession *session = [NSURLSession sessionWithConfiguration:cfg];
    [[session dataTaskWithRequest:req completionHandler:^(NSData *d, NSURLResponse *r, NSError *e) {
        if (d) out = d;
        if (e) pg_log(@"http error %@", e.localizedDescription);
        dispatch_semaphore_signal(sem);
    }] resume];
    dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 14 * NSEC_PER_SEC));
    [session finishTasksAndInvalidate];
    return out;
}

static NSString *pg_device_id(void) {
    NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
    NSString *d = [ud stringForKey:kDev];
    if (!d.length) {
        d = [[[UIDevice currentDevice] identifierForVendor] UUIDString];
        if (!d.length) { uint8_t r[16]; arc4random_buf(r, 16); d = data2hex([NSData dataWithBytes:r length:16]); }
        [ud setObject:d forKey:kDev];
    }
    return d;
}

static NSDictionary *pg_login(NSString *card, NSString *dev, long long t, NSString *value) {
    NSString *sign = md5hex([NSString stringWithFormat:@"kami=%@&markcode=%@&t=%lld&%@", card, dev, t, WY_APPKEY]);
    NSString *plain = [NSString stringWithFormat:@"id=%@&kami=%@&markcode=%@&t=%lld&sign=%@&value=%@",
                       WY_LOGIN_ID, card, dev, t, sign, value];
    NSString *body = seal(plain);
    if (!body) { pg_log(@"seal failed"); return nil; }
    NSData *raw = post_sync([NSString stringWithFormat:@"https://%@/v2/%@", WY_HOST, WY_TOKEN], body);
    if (!raw) { pg_log(@"no http response"); return nil; }
    NSString *text = open_([[NSString alloc] initWithData:raw encoding:NSUTF8StringEncoding]);
    if (!text.length) { pg_log(@"decode failed"); return nil; }
    id obj = [NSJSONSerialization JSONObjectWithData:[text dataUsingEncoding:NSUTF8StringEncoding] options:0 error:nil];
    return [obj isKindOfClass:[NSDictionary class]] ? obj : nil;
}

#pragma mark - gate UI

@interface PGateController : UIViewController <UITextFieldDelegate>
@property (nonatomic, strong) UIImageView *bgView;
@property (nonatomic, strong) UIImage *imgPortrait;
@property (nonatomic, strong) UIImage *imgLandscape;
@property (nonatomic, strong) UIVisualEffectView *blurView;
@property (nonatomic, strong) CAGradientLayer *shade;
@property (nonatomic, strong) UIView *panel;
@property (nonatomic, strong) UILabel *titleLabel;
@property (nonatomic, strong) UILabel *subLabel;
@property (nonatomic, strong) UITextField *field;
@property (nonatomic, strong) UIButton *verifyButton;
@property (nonatomic, strong) UIButton *exitButton;
@property (nonatomic, strong) UILabel *statusLabel;
@property (nonatomic, assign) BOOL busy;
@end

@implementation PGateController

- (void)viewDidLoad {
    [super viewDidLoad];
    self.view.backgroundColor = [UIColor blackColor];

    self.bgView = [[UIImageView alloc] initWithFrame:self.view.bounds];
    self.bgView.contentMode = UIViewContentModeScaleAspectFill;
    self.bgView.clipsToBounds = YES;
    NSString *base = [[[NSBundle mainBundle] bundlePath] stringByAppendingPathComponent:@"Frameworks"];
    self.imgPortrait = [UIImage imageWithContentsOfFile:[base stringByAppendingPathComponent:@"pgate_bg.jpg"]];
    self.imgLandscape = [UIImage imageWithContentsOfFile:[base stringByAppendingPathComponent:@"pgate_bg_land.jpg"]];
    if (!self.imgLandscape) self.imgLandscape = self.imgPortrait;
    self.bgView.image = self.imgPortrait;
    [self.view addSubview:self.bgView];

    self.blurView = [[UIVisualEffectView alloc] initWithEffect:[UIBlurEffect effectWithStyle:UIBlurEffectStyleDark]];
    self.blurView.alpha = 0.55;
    [self.view addSubview:self.blurView];

    self.shade = [CAGradientLayer layer];
    self.shade.colors = @[(id)[UIColor colorWithWhite:0 alpha:0.25].CGColor,
                          (id)[UIColor colorWithWhite:0 alpha:0.72].CGColor];
    [self.view.layer addSublayer:self.shade];

    self.panel = [[UIView alloc] initWithFrame:CGRectZero];
    self.panel.backgroundColor = [UIColor colorWithWhite:0.05 alpha:0.72];
    self.panel.layer.cornerRadius = 18;
    self.panel.layer.borderWidth = 0.5;
    self.panel.layer.borderColor = [UIColor colorWithWhite:1 alpha:0.14].CGColor;
    [self.view addSubview:self.panel];

    self.titleLabel = [[UILabel alloc] initWithFrame:CGRectZero];
    self.titleLabel.text = @"Pear 授权";
    self.titleLabel.font = [UIFont boldSystemFontOfSize:24];
    self.titleLabel.textColor = [UIColor whiteColor];
    self.titleLabel.textAlignment = NSTextAlignmentCenter;
    [self.panel addSubview:self.titleLabel];

    self.subLabel = [[UILabel alloc] initWithFrame:CGRectZero];
    self.subLabel.text = @"请输入卡密后验证";
    self.subLabel.font = [UIFont systemFontOfSize:13];
    self.subLabel.textColor = [UIColor colorWithWhite:1 alpha:0.62];
    self.subLabel.textAlignment = NSTextAlignmentCenter;
    [self.panel addSubview:self.subLabel];

    self.field = [[UITextField alloc] initWithFrame:CGRectZero];
    self.field.backgroundColor = [UIColor colorWithWhite:1 alpha:0.08];
    self.field.layer.cornerRadius = 10;
    self.field.layer.borderWidth = 0.5;
    self.field.layer.borderColor = [UIColor colorWithWhite:1 alpha:0.16].CGColor;
    self.field.textColor = [UIColor whiteColor];
    self.field.tintColor = [UIColor colorWithRed:0.16 green:0.72 blue:0.52 alpha:1];
    self.field.font = [UIFont systemFontOfSize:16];
    self.field.autocapitalizationType = UITextAutocapitalizationTypeNone;
    self.field.autocorrectionType = UITextAutocorrectionTypeNo;
    self.field.keyboardType = UIKeyboardTypeASCIICapable;
    self.field.returnKeyType = UIReturnKeyGo;
    self.field.delegate = self;
    self.field.attributedPlaceholder = [[NSAttributedString alloc]
        initWithString:@"卡密" attributes:@{NSForegroundColorAttributeName: [UIColor colorWithWhite:1 alpha:0.35]}];
    NSString *stored = [[NSUserDefaults standardUserDefaults] stringForKey:kCard];
    if (stored.length) self.field.text = stored;
    UIView *pad = [[UIView alloc] initWithFrame:CGRectMake(0, 0, 12, 44)];
    self.field.leftView = pad;
    self.field.leftViewMode = UITextFieldViewModeAlways;
    [self.panel addSubview:self.field];

    self.verifyButton = [UIButton buttonWithType:UIButtonTypeSystem];
    [self.verifyButton setTitle:@"验证并进入" forState:UIControlStateNormal];
    [self.verifyButton setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    self.verifyButton.titleLabel.font = [UIFont boldSystemFontOfSize:16];
    self.verifyButton.backgroundColor = [UIColor colorWithRed:0.16 green:0.72 blue:0.52 alpha:1];
    self.verifyButton.layer.cornerRadius = 10;
    [self.verifyButton addTarget:self action:@selector(onVerify) forControlEvents:UIControlEventTouchUpInside];
    [self.panel addSubview:self.verifyButton];

    self.exitButton = [UIButton buttonWithType:UIButtonTypeSystem];
    [self.exitButton setTitle:@"退出" forState:UIControlStateNormal];
    [self.exitButton setTitleColor:[UIColor colorWithWhite:1 alpha:0.5] forState:UIControlStateNormal];
    self.exitButton.titleLabel.font = [UIFont systemFontOfSize:13];
    [self.exitButton addTarget:self action:@selector(onExit) forControlEvents:UIControlEventTouchUpInside];
    [self.panel addSubview:self.exitButton];

    self.statusLabel = [[UILabel alloc] initWithFrame:CGRectZero];
    self.statusLabel.font = [UIFont systemFontOfSize:12];
    self.statusLabel.textColor = [UIColor colorWithRed:1 green:0.45 blue:0.42 alpha:1];
    self.statusLabel.textAlignment = NSTextAlignmentCenter;
    self.statusLabel.numberOfLines = 2;
    [self.panel addSubview:self.statusLabel];
}

- (void)viewDidLayoutSubviews {
    [super viewDidLayoutSubviews];
    CGRect b = self.view.bounds;
    self.bgView.image = (b.size.width > b.size.height) ? self.imgLandscape : self.imgPortrait;
    self.bgView.frame = b;
    self.blurView.frame = b;
    self.shade.frame = b;

    CGFloat pw = MIN(340, b.size.width - 40);
    CGFloat ph = 292;
    CGFloat px = (b.size.width - pw) / 2;
    CGFloat py = (b.size.height - ph) / 2 - 30;
    self.panel.frame = CGRectMake(px, py, pw, ph);

    CGFloat inner = 24;
    self.titleLabel.frame = CGRectMake(0, 24, pw, 30);
    self.subLabel.frame = CGRectMake(0, 58, pw, 18);
    self.field.frame = CGRectMake(inner, 96, pw - inner * 2, 44);
    self.verifyButton.frame = CGRectMake(inner, 152, pw - inner * 2, 46);
    self.exitButton.frame = CGRectMake(0, 206, pw, 18);
    self.statusLabel.frame = CGRectMake(inner, 232, pw - inner * 2, 34);
}

- (void)viewDidAppear:(BOOL)animated {
    [super viewDidAppear:animated];
    [self.field becomeFirstResponder];
    // 每次启动都用已保存的卡密自动验证一次
    if (self.field.text.length) {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.35 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{ [self onVerify]; });
    }
}

- (BOOL)textFieldShouldReturn:(UITextField *)textField {
    [self onVerify];
    return YES;
}

- (void)onExit { exit(0); }

- (void)onVerify {
    if (self.busy) return;
    NSString *card = [self.field.text stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if (!card.length) {
        self.statusLabel.text = @"请输入卡密";
        return;
    }
    self.busy = YES;
    [self.field resignFirstResponder];
    self.verifyButton.enabled = NO;
    self.verifyButton.alpha = 0.6;
    self.statusLabel.textColor = [UIColor colorWithWhite:1 alpha:0.6];
    self.statusLabel.text = @"正在验证…";

    __weak typeof(self) weakSelf = self;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        long long t = (long long)time(NULL);
        NSString *value = [NSString stringWithFormat:@"%lld%06u", t, arc4random_uniform(900000) + 100000];
        NSString *dev = pg_device_id();
        NSDictionary *obj = pg_login(card, dev, t, value);
        if (obj && [obj[WY_F_CODE] intValue] == 105) {
            long long srv = [obj[WY_F_TIME] longLongValue];
            if (srv > 0) {
                t = srv + 1;
                value = [NSString stringWithFormat:@"%lld%06u", t, arc4random_uniform(900000) + 100000];
                obj = pg_login(card, dev, t, value);
            }
        }
        dispatch_async(dispatch_get_main_queue(), ^{
            [weakSelf handleResult:obj card:card dev:dev t:t value:value];
        });
    });
}

- (void)handleResult:(NSDictionary *)obj card:(NSString *)card dev:(NSString *)dev
           t:(long long)t value:(NSString *)value {
    self.busy = NO;
    self.verifyButton.enabled = YES;
    self.verifyButton.alpha = 1;
    self.statusLabel.textColor = [UIColor colorWithRed:1 green:0.45 blue:0.42 alpha:1];

    if (!obj) { self.statusLabel.text = @"网络或解析失败，请重试"; return; }
    int code = [obj[WY_F_CODE] intValue];
    if (code != WY_LOGIN_CODE) {
        id m = obj[WY_F_MSG];
        self.statusLabel.text = [m isKindOfClass:[NSString class]] ? m : @"卡密无效或已过期";
        return;
    }
    NSDictionary *msg = [obj[WY_F_MSG] isKindOfClass:[NSDictionary class]] ? obj[WY_F_MSG] : nil;
    if (!msg || ![msg[WY_F_WKEY] isEqual:WY_W_VAL]) {
        self.statusLabel.text = @"响应校验失败";
        return;
    }
    long long srvTime = [obj[WY_F_TIME] longLongValue];
    if (llabs(srvTime - t) > 30) { self.statusLabel.text = @"设备时间不准，请校准后重试"; return; }
    NSString *sign = md5hex([NSString stringWithFormat:@"kami=%@&markcode=%@&t=%lld&%@", card, dev, t, WY_APPKEY]);
    NSString *c1 = md5hex([NSString stringWithFormat:@"%d%@%@", code, sign, value]);
    NSString *c2 = md5hex([NSString stringWithFormat:@"%d%@%lld", [msg[WY_F_C7] intValue], WY_APPKEY, srvTime]);
    NSString *c3 = md5hex([NSString stringWithFormat:@"%lld%@%lld", srvTime, sign, t]);
    if (![msg[@"5pab0v"] isEqual:c1] || ![msg[@"ciwekj"] isEqual:c2] || ![msg[@"itarkr"] isEqual:c3]) {
        self.statusLabel.text = @"响应校验失败";
        return;
    }
    long long vip = 0;
    if ([msg[WY_F_MODE] isEqual:@"single"]) {
        vip = (long long)time(NULL) + 3600;
    } else {
        id v = msg[WY_F_VIP];
        vip = [v respondsToSelector:@selector(longLongValue)] ? [v longLongValue] : 0;
    }
    if (vip <= (long long)time(NULL)) { self.statusLabel.text = @"卡密已过期"; return; }

    [[NSUserDefaults standardUserDefaults] setObject:card forKey:kCard];
    [[NSUserDefaults standardUserDefaults] setObject:@(vip) forKey:kVip];
    [[NSUserDefaults standardUserDefaults] synchronize];
    pg_log(@"activated vip=%lld", vip);

    self.statusLabel.textColor = [UIColor colorWithRed:0.3 green:0.9 blue:0.6 alpha:1];
    self.statusLabel.text = @"验证成功，正在进入…";
    extern void pg_close_gate(void);
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.6 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{ pg_close_gate(); });
}

@end

#pragma mark - entry

static UIWindow *gGateWindow = nil;
static UIWindow *gPrevKeyWindow = nil;

void pg_close_gate(void) {
    if (!gGateWindow) return;
    gGateWindow.hidden = YES;
    gGateWindow = nil;
    if (gPrevKeyWindow) { [gPrevKeyWindow makeKeyWindow]; gPrevKeyWindow = nil; }
}

static void pg_show_gate(void) {
    if (gGateWindow) return;
    UIWindow *w = [[UIWindow alloc] initWithFrame:[UIScreen mainScreen].bounds];
    w.windowLevel = UIWindowLevelAlert + 1;
    w.backgroundColor = [UIColor blackColor];
    PGateController *vc = [PGateController new];
    w.rootViewController = vc;
    gGateWindow = w;
    gPrevKeyWindow = [UIApplication sharedApplication].keyWindow;
    [w makeKeyAndVisible];
}

__attribute__((constructor)) static void pgate_init(void) {
    pg_log(@"pgate loaded");
    [[NSNotificationCenter defaultCenter] addObserverForName:UIApplicationDidFinishLaunchingNotification
                                                      object:nil queue:[NSOperationQueue mainQueue]
                                                  usingBlock:^(NSNotification *note) {
        // 每次启动都要求验证：独立窗口直接盖住 App
        pg_show_gate();
    }];
}
