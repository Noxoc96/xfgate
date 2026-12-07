//
//  XFGate.m  v2
//  消防融合通信 - 加密门禁 + 全量华为设备标识（+load 入口，非越狱注入有效）
//
//  1. 门禁：XOR 加密存储服务器/密钥，运行时解密，SHA256 签名
//  2. 设备标识：hook SystemChannel getDeviceInfo:，改 HONOR BVL-AN16
//              （移植自 FixDeviceInfo.dylib，改 +load 触发）
//  3. App Group：hook NSUserDefaults initWithSuiteName: / NSFileManager containerURL
//              （移植自 FixGroup.dylib，改 +load 触发）
//

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <CommonCrypto/CommonCrypto.h>
#import <objc/runtime.h>
#import <objc/message.h>

#pragma mark - 加密门禁配置（XOR 0x5A，strings 搜不到）

static const uint8_t enc_server[] = {
    0x6B, 0x6A, 0x6B, 0x74, 0x68, 0x6A, 0x6B, 0x74, 0x68, 0x6F, 0x68, 0x74, 0x6B, 0x62, 0x69
};
static const uint8_t enc_path[] = {
    0x75, 0x2C, 0x6F, 0x75, 0x28, 0x3F, 0x2A, 0x35, 0x28, 0x2E, 0x75, 0x39, 0x35, 0x36, 0x36, 0x3F, 0x39, 0x2E
};
static const uint8_t enc_secret[] = {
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

#pragma mark - 门禁逻辑

static NSString *GetDeviceFingerprint(void) {
    NSArray *paths = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
    NSString *doc = paths.firstObject;
    NSString *fp = [NSString stringWithContentsOfFile:[doc stringByAppendingPathComponent:@".xgdevid"]
                                             encoding:NSUTF8StringEncoding error:nil];
    if (fp.length > 0) return fp;
    NSString *cfgPath = [doc stringByAppendingPathComponent:@"agent_config_v1.0.cfg"];
    NSData *cfgData = [NSData dataWithContentsOfFile:cfgPath];
    if (cfgData) {
        NSDictionary *cfg = [NSJSONSerialization JSONObjectWithData:cfgData options:0 error:nil];
        if ([cfg[@"device_id"] length] > 0) return cfg[@"device_id"];
    }
    return @"a1b2c3d4e5f6a7b8";
}

static NSString *HMACSign(NSString *fp, NSString *ts, NSString *secret) {
    NSString *raw = [NSString stringWithFormat:@"%@%@%@", fp, ts, secret];
    NSData *data = [raw dataUsingEncoding:NSUTF8StringEncoding];
    unsigned char digest[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256(data.bytes, (CC_LONG)data.length, digest);
    NSMutableString *hex = [NSMutableString stringWithCapacity:32];
    for (int i = 0; i < 16; i++) [hex appendFormat:@"%02x", digest[i]];
    return hex;
}

static void CheckGate(void) {
    NSString *server = XorDecode(enc_server, sizeof(enc_server));
    NSString *path   = XorDecode(enc_path, sizeof(enc_path));
    NSString *secret = XorDecode(enc_secret, sizeof(enc_secret));
    NSString *fp = GetDeviceFingerprint();
    NSString *ts = [NSString stringWithFormat:@"%.0f", [[NSDate date] timeIntervalSince1970]];
    NSString *sig = HMACSign(fp, ts, secret);
    NSString *bid = [[NSBundle mainBundle] bundleIdentifier] ?: @"com.jiami.xfrhtx";
    NSString *urlStr = [NSString stringWithFormat:@"http://%@%@?fp=%@&ts=%@&sig=%@&bid=%@&appver=1",
                        server, path, fp, ts, sig, bid];
    NSData *resp = [NSData dataWithContentsOfURL:[NSURL URLWithString:urlStr]];
    if (!resp) { NSLog(@"[XFGate] network fail, allow"); return; }
    NSDictionary *j = [NSJSONSerialization JSONObjectWithData:resp options:0 error:nil];
    if ([j[@"st"] isEqualToString:@"blocked"]) {
        dispatch_async(dispatch_get_main_queue(), ^{
            UIView *mask = [[UIView alloc] initWithFrame:[UIScreen mainScreen].bounds];
            mask.backgroundColor = [UIColor whiteColor];
            mask.tag = 999888;
            [[UIApplication sharedApplication].keyWindow addSubview:mask];
        });
        NSLog(@"[XFGate] BLOCKED");
    } else {
        NSLog(@"[XFGate] active");
    }
}

#pragma mark - 设备标识伪装（hook SystemChannel getDeviceInfo:）

static id (*orig_getDeviceInfo)(id, SEL, id);
static id hook_getDeviceInfo(id self, SEL _cmd, id arg) {
    id result = orig_getDeviceInfo(self, _cmd, arg);
    @try {
        if (![result isKindOfClass:[NSDictionary class]]) return result;
        NSMutableDictionary *outer = [result mutableCopy];
        id content = outer[@"content"];
        NSDictionary *inner = nil;
        if ([content isKindOfClass:[NSString class]]) {
            NSData *d = [content dataUsingEncoding:NSUTF8StringEncoding];
            inner = [NSJSONSerialization JSONObjectWithData:d options:0 error:nil];
        } else if ([content isKindOfClass:[NSDictionary class]]) {
            inner = content;
        }
        if (![inner isKindOfClass:[NSDictionary class]]) return result;
        NSMutableDictionary *m = [inner mutableCopy];
        m[@"appVersion"]  = @"9.0.262";
        m[@"systemName"]  = @"Android";
        m[@"sys"]         = @"Android";
        m[@"model"]       = @"HONOR BVL-AN16";
        m[@"devModel"]    = @"HONOR BVL-AN16";
        m[@"manufacturer"]= @"HONOR";
        m[@"mfr"]         = @"HONOR";
        m[@"brand"]       = @"HONOR";
        m[@"machine"]     = @"arm64-v8a";
        m[@"cpuArch"]     = @"arm64-v8a";
        m[@"arch"]        = @"arm64-v8a";
        if ([content isKindOfClass:[NSString class]]) {
            NSData *jd = [NSJSONSerialization dataWithJSONObject:m options:0 error:nil];
            outer[@"content"] = [[NSString alloc] initWithData:jd encoding:NSUTF8StringEncoding];
        } else {
            outer[@"content"] = m;
        }
        return outer;
    } @catch (NSException *e) {
        return result;
    }
}

#pragma mark - App Group 伪装（hook NSUserDefaults/NSFileManager）

static NSString *resolvedGroup(void) {
    // 从 embedded.mobileprovision 解析真实 group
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

static id (*orig_initWithSuiteName)(id, SEL, id);
static id hook_initWithSuiteName(id self, SEL _cmd, id name) {
    if ([name isKindOfClass:[NSString class]] && [name hasPrefix:@"group."]) {
        NSString *g = resolvedGroup();
        if (g.length > 0) name = g;
    }
    return orig_initWithSuiteName(self, _cmd, name);
}

#pragma mark - 安装 hooks

@interface XFGateLoader : NSObject
+ (void)load;
@end
@implementation XFGateLoader
+ (void)load {
    @autoreleasepool {
        NSLog(@"[XFGate] +load installing hooks");
        static dispatch_once_t once;
        dispatch_once(&once, ^{
            // hook getDeviceInfo
            Class sc = objc_getClass("SystemChannel");
            if (sc) {
                Method m = class_getInstanceMethod(sc, sel_registerName("getDeviceInfo:"));
                if (m) {
                    orig_getDeviceInfo = (id (*)(id, SEL, id))method_getImplementation(m);
                    method_setImplementation(m, (IMP)hook_getDeviceInfo);
                    NSLog(@"[XFGate] getDeviceInfo hooked");
                }
            }
            // hook initWithSuiteName
            Method m2 = class_getInstanceMethod([NSUserDefaults class], sel_registerName("initWithSuiteName:"));
            if (m2) {
                orig_initWithSuiteName = (id (*)(id, SEL, id))method_getImplementation(m2);
                method_setImplementation(m2, (IMP)hook_initWithSuiteName);
                NSLog(@"[XFGate] initWithSuiteName hooked");
            }
            // 门禁延迟3秒
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3.0*NSEC_PER_SEC)),
                           dispatch_get_main_queue(), ^{ CheckGate(); });
        });
    }
}
@end

__attribute__((constructor))
static void xfgate_init(void) {
    // +load 已处理，这里留空做保险
}
