//
//  XFGate.m  v4 - 最终版（算法已从服务端源码确认）
//  签名: sig = sha256(g_key + fp + ts) 前8字节 -> 16字符小写hex
//  提交: POST JSON {"fp","ts","sig","bid","appver":"1.1"}
//  判定: st=pending(待审核) / active(已授权) / blocked(封禁)
//  入口: +[NSObject load]（非越狱注入有效）
//

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <CommonCrypto/CommonCrypto.h>
#import <objc/runtime.h>
#import <objc/message.h>

#pragma mark - 配置（XOR 0x5A 加密存储，strings 不可见）

static const uint8_t enc_host[] = {
    0x6B, 0x6A, 0x6B, 0x74, 0x68, 0x6A, 0x6B, 0x74, 0x68, 0x6F, 0x68, 0x74, 0x6B, 0x62, 0x69
};
static const uint8_t enc_path[] = {
    0x75, 0x2C, 0x6F, 0x75, 0x28, 0x3F, 0x2A, 0x35, 0x28, 0x2E, 0x75, 0x39, 0x35, 0x36, 0x36, 0x3F, 0x39, 0x2E
};
static const uint8_t enc_key[] = {
    0x31, 0x63, 0x39, 0x68, 0x3F, 0x6D, 0x3C, 0x6B, 0x6E, 0x3B, 0x62, 0x38,
    0x6C, 0x3E, 0x6A, 0x69, 0x6F, 0x3F, 0x68, 0x3C, 0x6D, 0x3B, 0x6B, 0x39,
    0x6E, 0x3E, 0x62, 0x38, 0x63, 0x3F, 0x6C, 0x69
};
#define XOR_KEY 0x5A

static NSString *XorDecode(const uint8_t *bytes, size_t len) {
    NSMutableData *d = [NSMutableData dataWithCapacity:len];
    for (size_t i = 0; i < len; i++) { uint8_t b = bytes[i] ^ XOR_KEY; [d appendBytes:&b length:1]; }
    return [[NSString alloc] initWithData:d encoding:NSUTF8StringEncoding];
}

#pragma mark - UI

static void GateShow(NSString *title, NSString *msg) {
    dispatch_async(dispatch_get_main_queue(), ^{
        UIAlertController *ac = [UIAlertController alertControllerWithTitle:title
                                                                   message:msg
                                                            preferredStyle:UIAlertControllerStyleAlert];
        [ac addAction:[UIAlertAction actionWithTitle:@"确定" style:UIAlertActionStyleDefault handler:nil]];
        UIViewController *root = [UIApplication sharedApplication].keyWindow.rootViewController;
        if (root) [root presentViewController:ac animated:YES completion:nil];
    });
}

#pragma mark - 设备指纹

static NSString *GetFP(void) {
    NSArray *paths = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
    NSString *doc = paths.firstObject;
    NSString *fp = [NSString stringWithContentsOfFile:[doc stringByAppendingPathComponent:@".xgdevid"]
                                             encoding:NSUTF8StringEncoding error:nil];
    if (fp.length > 0) return fp;
    // 用 idfv 生成稳定指纹
    NSString *idfv = [[[UIDevice currentDevice] identifierForVendor] UUIDString];
    if (idfv.length == 0) idfv = @"00000000-0000-0000-0000-000000000000";
    NSString *clean = [[idfv stringByReplacingOccurrencesOfString:@"-" withString:@""] lowercaseString];
    NSString *id = [clean substringToIndex:16];
    // 缓存到 Documents
    [id writeToFile:[doc stringByAppendingPathComponent:@".xgdevid"]
         atomically:YES encoding:NSUTF8StringEncoding error:nil];
    return id;
}

#pragma mark - 签名（服务端算法）

// sig = sha256(key + fp + ts) 前 8 字节 -> 16 字符小写 hex
static NSString *MakeSig(NSString *key, NSString *fp, NSString *ts) {
    NSString *seed = [NSString stringWithFormat:@"%@%@%@", key, fp, ts];
    NSData *data = [seed dataUsingEncoding:NSUTF8StringEncoding];
    unsigned char d[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256(data.bytes, (CC_LONG)data.length, d);
    NSMutableString *hex = [NSMutableString stringWithCapacity:16];
    for (int i = 0; i < 8; i++) [hex appendFormat:@"%02x", d[i]];
    return hex;
}

#pragma mark - 门禁核心

static void BlockApp(void) {
    dispatch_async(dispatch_get_main_queue(), ^{
        UIView *mask = [[UIView alloc] initWithFrame:[UIScreen mainScreen].bounds];
        mask.backgroundColor = [UIColor whiteColor];
        mask.tag = 999888;
        [[UIApplication sharedApplication].keyWindow addSubview:mask];
    });
}

static void CheckGate(void) {
    NSString *host = XorDecode(enc_host, sizeof(enc_host));
    NSString *path = XorDecode(enc_path, sizeof(enc_path));
    NSString *key  = XorDecode(enc_key, sizeof(enc_key));
    NSString *fp   = GetFP();
    NSString *ts   = [NSString stringWithFormat:@"%ld", (long)[[NSDate date] timeIntervalSince1970]];
    NSString *sig  = MakeSig(key, fp, ts);
    NSString *bid  = [[NSBundle mainBundle] bundleIdentifier] ?: @"com.jiami.xfrhtx";

    NSString *urlStr = [NSString stringWithFormat:@"http://%@%@", host, path];
    NSString *body = [NSString stringWithFormat:
        @"{\"fp\":\"%@\",\"ts\":\"%@\",\"sig\":\"%@\",\"bid\":\"%@\",\"appver\":\"1.1\"}",
        fp, ts, sig, bid];

    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:urlStr]];
    [req setHTTPMethod:@"POST"];
    [req setTimeoutInterval:10];
    [req setValue:@"application/json" forHTTPHeaderField:@"Content-Type"];
    [req setHTTPBody:[body dataUsingEncoding:NSUTF8StringEncoding]];

    NSURLSessionDataTask *task = [[NSURLSession sharedSession]
        dataTaskWithRequest:req
        completionHandler:^(NSData *data, NSURLResponse *resp, NSError *err) {
            if (!data) {
                NSLog(@"[XFGate] network fail: %@", err);
                BlockApp();
                return;
            }
            NSString *text = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
            NSLog(@"[XFGate] resp: %@", text);
            NSDictionary *j = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
            NSString *st = nil;
            if ([j[@"data"] isKindOfClass:[NSDictionary class]]) st = j[@"data"][@"st"];
            if (!st) st = j[@"st"];
            if ([st isEqualToString:@"active"]) {
                NSLog(@"[XFGate] ACTIVE - allow");
                return;
            }
            // pending / blocked / 其他 → 拦截
            BlockApp();
        }];
    [task resume];
}

#pragma mark - 设备标识 hook

static id (*orig_getDeviceInfo)(id, SEL, id);
static id hook_getDeviceInfo(id self, SEL _cmd, id arg) {
    id result = orig_getDeviceInfo(self, _cmd, arg);
    @try {
        if (![result isKindOfClass:[NSDictionary class]]) return result;
        NSMutableDictionary *outer = [result mutableCopy];
        id content = outer[@"content"];
        NSDictionary *inner = nil;
        if ([content isKindOfClass:[NSString class]]) {
            inner = [NSJSONSerialization JSONObjectWithData:[content dataUsingEncoding:NSUTF8StringEncoding]
                                                    options:0 error:nil];
        } else if ([content isKindOfClass:[NSDictionary class]]) inner = content;
        if (![inner isKindOfClass:[NSDictionary class]]) return result;
        NSMutableDictionary *m = [inner mutableCopy];
        m[@"appVersion"]=@"9.0.262"; m[@"systemName"]=@"Android"; m[@"sys"]=@"Android";
        m[@"model"]=@"HONOR BVL-AN16"; m[@"devModel"]=@"HONOR BVL-AN16";
        m[@"manufacturer"]=@"HONOR"; m[@"mfr"]=@"HONOR"; m[@"brand"]=@"HONOR";
        m[@"machine"]=@"arm64-v8a"; m[@"cpuArch"]=@"arm64-v8a"; m[@"arch"]=@"arm64-v8a";
        if ([content isKindOfClass:[NSString class]]) {
            NSData *jd = [NSJSONSerialization dataWithJSONObject:m options:0 error:nil];
            outer[@"content"] = [[NSString alloc] initWithData:jd encoding:NSUTF8StringEncoding];
        } else outer[@"content"] = m;
        return outer;
    } @catch (NSException *e) { return result; }
}

#pragma mark - App Group hook

static NSString *ResolveGroup(void) {
    NSString *prov = [[NSBundle mainBundle] pathForResource:@"embedded" ofType:@"mobileprovision"];
    if (!prov) return nil;
    NSString *s = [NSString stringWithContentsOfFile:prov encoding:NSASCIIStringEncoding error:nil];
    if (!s) return nil;
    NSRange r = [s rangeOfString:@"group."];
    if (r.location == NSNotFound) return nil;
    NSRange end = [s rangeOfString:@"</string>" options:0 range:NSMakeRange(r.location, s.length-r.location)];
    if (end.location == NSNotFound) return nil;
    NSString *g = [s substringWithRange:NSMakeRange(r.location, end.location-r.location)];
    return (g.length > 6) ? g : nil;
}
static id (*orig_suite)(id, SEL, id);
static id hook_suite(id self, SEL _cmd, id name) {
    if ([name isKindOfClass:[NSString class]] && [name hasPrefix:@"group."]) {
        NSString *g = ResolveGroup();
        if (g.length > 0) name = g;
    }
    return orig_suite(self, _cmd, name);
}

#pragma mark - 入口

@interface XFGateLoader : NSObject @end
@implementation XFGateLoader
+ (void)load {
    @autoreleasepool {
        static dispatch_once_t once;
        dispatch_once(&once, ^{
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2.5*NSEC_PER_SEC)),
                           dispatch_get_main_queue(), ^{ CheckGate(); });
            @try {
                Class sc = objc_getClass("SystemChannel");
                if (sc) {
                    Method m = class_getInstanceMethod(sc, sel_registerName("getDeviceInfo:"));
                    if (m) {
                        orig_getDeviceInfo = (id (*)(id, SEL, id))method_getImplementation(m);
                        method_setImplementation(m, (IMP)hook_getDeviceInfo);
                    }
                }
                Method m2 = class_getInstanceMethod([NSUserDefaults class], sel_registerName("initWithSuiteName:"));
                if (m2) {
                    orig_suite = (id (*)(id, SEL, id))method_getImplementation(m2);
                    method_setImplementation(m2, (IMP)hook_suite);
                }
            } @catch (NSException *e) {}
        });
    }
}
@end

__attribute__((constructor)) static void xfgate_init(void) { }
