// 微验 v2 门禁 dylib（Pear 定制）—— 对称管道版
// 请求: hex( RC4( b64custom( RC4(plain, K1), ALPHABET ), K3 ) )
// 响应: RC4( b64custom_decode( RC4(hex_decode(body), K3), ALPHABET ), K1 ) -> JSON

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <CommonCrypto/CommonCrypto.h>
#include <stdio.h>
#include <stdarg.h>
#include <time.h>
#include <stdlib.h>
#include <string.h>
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

// custom base64 (alphabet = WY_B64, 64 chars)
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

#pragma mark - gate

@interface PearGate : NSObject
+ (instancetype)shared;
- (void)appLaunched:(NSNotification *)note;
@end

@implementation PearGate

+ (instancetype)shared {
    static PearGate *g;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ g = [PearGate new]; });
    return g;
}

- (NSString *)deviceID {
    NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
    NSString *d = [ud stringForKey:kDev];
    if (!d.length) {
        d = [[[UIDevice currentDevice] identifierForVendor] UUIDString];
        if (!d.length) { uint8_t r[16]; arc4random_buf(r, 16); d = data2hex([NSData dataWithBytes:r length:16]); }
        [ud setObject:d forKey:kDev];
    }
    return d;
}

- (BOOL)licenseValid {
    long long vip = [[[NSUserDefaults standardUserDefaults] objectForKey:kVip] longLongValue];
    return vip > (long long)time(NULL);
}

- (UIViewController *)topVC {
    UIWindow *key = nil;
    for (UIWindow *w in [UIApplication sharedApplication].windows) if (w.isKeyWindow) { key = w; break; }
    if (!key) key = [UIApplication sharedApplication].windows.firstObject;
    UIViewController *vc = key.rootViewController;
    while (vc.presentedViewController) vc = vc.presentedViewController;
    return vc;
}

- (void)appLaunched:(NSNotification *)note {
    if ([self licenseValid]) { pg_log(@"local license ok"); return; }
    dispatch_async(dispatch_get_main_queue(), ^{ [self prompt]; });
}

- (void)prompt {
    UIAlertController *ac = [UIAlertController alertControllerWithTitle:@"Pear 授权" message:@"请输入卡密"
                                                        preferredStyle:UIAlertControllerStyleAlert];
    [ac addTextFieldWithConfigurationHandler:^(UITextField *tf) {
        tf.placeholder = @"卡密";
        tf.autocapitalizationType = UITextAutocapitalizationTypeNone;
        tf.autocorrectionType = UITextAutocorrectionTypeNo;
    }];
    __weak typeof(self) weakSelf = self;
    [ac addAction:[UIAlertAction actionWithTitle:@"验证并进入" style:UIAlertActionStyleDefault handler:^(UIAlertAction *a) {
        NSString *card = [ac.textFields.firstObject.text stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
        if (!card.length) { [weakSelf prompt]; return; }
        [weakSelf verify:card];
    }]];
#if GATE_MODE_OBSERVE
    [ac addAction:[UIAlertAction actionWithTitle:@"跳过（观察模式）" style:UIAlertActionStyleCancel handler:nil]];
#else
    [ac addAction:[UIAlertAction actionWithTitle:@"退出" style:UIAlertActionStyleCancel handler:^(UIAlertAction *a) { exit(0); }]];
#endif
    [[self topVC] presentViewController:ac animated:YES completion:nil];
}

- (NSDictionary *)loginWithCard:(NSString *)card device:(NSString *)dev timestamp:(long long)t value:(NSString *)value {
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

- (void)verify:(NSString *)card {
    NSString *dev = [self deviceID];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        long long t = (long long)time(NULL);
        NSString *value = [NSString stringWithFormat:@"%lld%06u", t, arc4random_uniform(900000) + 100000];
        NSDictionary *obj = [self loginWithCard:card device:dev timestamp:t value:value];
        if (!obj) { dispatch_async(dispatch_get_main_queue(), ^{ [self failed:@"网络或解析失败，请重试"]; }); return; }

        int code = [obj[WY_F_CODE] intValue];
        if (code == 105) {  // 系统时间出错 -> 用服务端时间重试一次
            long long srv = [obj[WY_F_TIME] longLongValue];
            if (srv > 0) {
                t = srv + 1;
                value = [NSString stringWithFormat:@"%lld%06u", t, arc4random_uniform(900000) + 100000];
                obj = [self loginWithCard:card device:dev timestamp:t value:value];
                if (!obj) { dispatch_async(dispatch_get_main_queue(), ^{ [self failed:@"网络或解析失败，请重试"]; }); return; }
                code = [obj[WY_F_CODE] intValue];
            }
        }

        if (code != WY_LOGIN_CODE) {
            NSString *msg = [obj[WY_F_MSG] isKindOfClass:[NSString class]] ? obj[WY_F_MSG] : @"卡密无效或已过期";
            dispatch_async(dispatch_get_main_queue(), ^{ [self failed:msg]; });
            return;
        }
        NSDictionary *msg = [obj[WY_F_MSG] isKindOfClass:[NSDictionary class]] ? obj[WY_F_MSG] : nil;
        if (!msg) { dispatch_async(dispatch_get_main_queue(), ^{ [self failed:@"响应格式异常"]; }); return; }
        if (![msg[WY_F_WKEY] isEqual:WY_W_VAL]) {
            dispatch_async(dispatch_get_main_queue(), ^{ [self failed:@"响应校验失败"]; });
            return;
        }
        long long srvTime = [obj[WY_F_TIME] longLongValue];
        if (llabs(srvTime - t) > 30) {
            dispatch_async(dispatch_get_main_queue(), ^{ [self failed:@"设备时间不准，请校准后重试"]; });
            return;
        }
        NSString *sign = md5hex([NSString stringWithFormat:@"kami=%@&markcode=%@&t=%lld&%@", card, dev, t, WY_APPKEY]);
        NSString *c1 = md5hex([NSString stringWithFormat:@"%d%@%@", code, sign, value]);
        NSString *c2 = md5hex([NSString stringWithFormat:@"%d%@%lld", [msg[WY_F_C7] intValue], WY_APPKEY, srvTime]);
        NSString *c3 = md5hex([NSString stringWithFormat:@"%lld%@%lld", srvTime, sign, t]);
        if (![msg[@"5pab0v"] isEqual:c1] || ![msg[@"ciwekj"] isEqual:c2] || ![msg[@"itarkr"] isEqual:c3]) {
            dispatch_async(dispatch_get_main_queue(), ^{ [self failed:@"响应校验失败"]; });
            return;
        }

        long long vip = 0;
        if ([msg[WY_F_MODE] isEqual:@"single"]) {
            vip = (long long)time(NULL) + 3600;  // 次数卡：本地给 1 小时窗口，实际以服务端为准
        } else {
            id v = msg[WY_F_VIP];
            vip = [v respondsToSelector:@selector(longLongValue)] ? [v longLongValue] : 0;
        }
        if (vip <= (long long)time(NULL)) {
            dispatch_async(dispatch_get_main_queue(), ^{ [self failed:@"卡密已过期"]; });
            return;
        }
        [[NSUserDefaults standardUserDefaults] setObject:card forKey:kCard];
        [[NSUserDefaults standardUserDefaults] setObject:@(vip) forKey:kVip];
        [[NSUserDefaults standardUserDefaults] synchronize];
        pg_log(@"activated vip=%lld", vip);
        dispatch_async(dispatch_get_main_queue(), ^{
            UIAlertController *ok = [UIAlertController alertControllerWithTitle:@"验证成功"
                                                                        message:[NSString stringWithFormat:@"到期时间：%@", [self dateString:vip]]
                                                                 preferredStyle:UIAlertControllerStyleAlert];
            [ok addAction:[UIAlertAction actionWithTitle:@"进入" style:UIAlertActionStyleDefault handler:nil]];
            [[self topVC] presentViewController:ok animated:YES completion:nil];
        });
    });
}

- (NSString *)dateString:(long long)vip {
    NSDateFormatter *f = [NSDateFormatter new];
    f.dateFormat = @"yyyy-MM-dd HH:mm";
    return [f stringFromDate:[NSDate dateWithTimeIntervalSince1970:(NSTimeInterval)vip]];
}

- (void)failed:(NSString *)msg {
    pg_log(@"verify failed: %@", msg);
    UIAlertController *ac = [UIAlertController alertControllerWithTitle:@"验证失败" message:msg
                                                        preferredStyle:UIAlertControllerStyleAlert];
    __weak typeof(self) weakSelf = self;
    [ac addAction:[UIAlertAction actionWithTitle:@"重试" style:UIAlertActionStyleDefault handler:^(UIAlertAction *a) {
        [weakSelf prompt];
    }]];
#if !GATE_MODE_OBSERVE
    [ac addAction:[UIAlertAction actionWithTitle:@"退出" style:UIAlertActionStyleCancel handler:^(UIAlertAction *a) { exit(0); }]];
#endif
    [[self topVC] presentViewController:ac animated:YES completion:nil];
}

@end

__attribute__((constructor)) static void pgate_init(void) {
    pg_log(@"pgate loaded");
    [[NSNotificationCenter defaultCenter] addObserver:[PearGate shared]
                                             selector:@selector(appLaunched:)
                                                 name:UIApplicationDidFinishLaunchingNotification
                                               object:nil];
}
