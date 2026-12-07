//
//  XFGate.m
//  消防融合通信 - 服务器授权门禁模块（加密版）
//
//  特点：
//  1. 所有敏感信息（服务器/路径/密钥）用 XOR 0x5A 加密存储，strings 搜不到明文
//  2. 运行时解密，内存中组装
//  3. 设备指纹 fp + 时间戳 ts + 签名 sig + bundleId bid
//  4. 服务器返回 st=active 放行，st=blocked 拦截
//
//  编译（Mac + theos）:
//    make package  → 生成 .deb
//    用 Sileo/Filza 安装后注入目标 App
//

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <CommonCrypto/CommonCrypto.h>
#import <objc/runtime.h>
#import <objc/message.h>

#pragma mark - 加密配置（XOR 0x5A，strings 不可见）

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
    for (size_t i = 0; i < len; i++) {
        uint8_t b = bytes[i] ^ XOR_KEY;
        [d appendBytes:&b length:1];
    }
    return [[NSString alloc] initWithData:d encoding:NSUTF8StringEncoding];
}

#pragma mark - 设备指纹（伪装）

static NSString *GetDeviceFingerprint(void) {
    // 尝试沙盒 .xgdevid
    NSArray *paths = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
    NSString *doc = paths.firstObject;
    NSString *fpPath = [doc stringByAppendingPathComponent:@".xgdevid"];

    NSString *fp = [NSString stringWithContentsOfFile:fpPath encoding:NSUTF8StringEncoding error:nil];
    if (fp.length > 0) return fp;

    // 备用：从 agent_config 读 device_id
    NSString *cfgPath = [doc stringByAppendingPathComponent:@"agent_config_v1.0.cfg"];
    NSData *cfgData = [NSData dataWithContentsOfFile:cfgPath];
    if (cfgData) {
        NSDictionary *cfg = [NSJSONSerialization JSONObjectWithData:cfgData options:0 error:nil];
        NSString *did = cfg[@"device_id"];
        if (did.length > 0) return did;
    }

    // 最终备用（加密存储）
    static const uint8_t fallback[] = {
        0x1C, 0x1B, 0x16, 0x16, 0x18, 0x1B, 0x19, 0x11, 0x1E, 0x1F, 0x0C, 0x13,
        0x19, 0x1F, 0x13, 0x1E, 0x6A, 0x6A, 0x6A, 0x6A, 0x6A, 0x6A, 0x6A, 0x6A,
        0x6A, 0x6A, 0x6A, 0x6A, 0x6A, 0x6A, 0x6A, 0x6A, 0x6A, 0x6A, 0x6A, 0x6B
    };
    return XorDecode(fallback, sizeof(fallback));
}

#pragma mark - 签名算法：SHA256(fp + ts + secret) 前16位

static NSString *HMACSign(NSString *fp, NSString *ts, NSString *secret) {
    NSString *raw = [NSString stringWithFormat:@"%@%@%@", fp, ts, secret];
    NSData *data = [raw dataUsingEncoding:NSUTF8StringEncoding];
    unsigned char digest[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256(data.bytes, (CC_LONG)data.length, digest);
    // 取前16字节转hex
    NSMutableString *hex = [NSMutableString stringWithCapacity:32];
    for (int i = 0; i < 16; i++) [hex appendFormat:@"%02x", digest[i]];
    return hex;
}

#pragma mark - 门禁请求

static void CheckGate(void) {
    NSString *server = XorDecode(enc_server, sizeof(enc_server));
    NSString *path   = XorDecode(enc_path, sizeof(enc_path));
    NSString *secret = XorDecode(enc_secret, sizeof(enc_secret));

    NSString *fp = GetDeviceFingerprint();
    NSString *ts = [NSString stringWithFormat:@"%.0f", [[NSDate date] timeIntervalSince1970]];
    NSString *sig = HMACSign(fp, ts, secret);
    NSString *bid = [[NSBundle mainBundle] bundleIdentifier] ?: @"com.jiami.xfrhtx";

    NSString *urlStr = [NSString stringWithFormat:@"http://%@%@?fp=%@&ts=%@&sig=%@&bid=%@&appver=1",
                        server, path, fp, ts, sig, bid, nil];
    NSURL *url = [NSURL URLWithString:urlStr];

    NSData *respData = [NSData dataWithContentsOfURL:url];
    if (!respData) {
        // 网络失败：保守放行（避免断网无法用）
        NSLog(@"[XFGate] network fail, allow");
        return;
    }

    NSDictionary *resp = [NSJSONSerialization JSONObjectWithData:respData options:0 error:nil];
    NSString *st = resp[@"st"];

    if ([st isEqualToString:@"blocked"]) {
        // 封禁：盖白屏遮罩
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

#pragma mark - 入口（+load + constructor 双保险，非越狱注入均会执行）

@interface XFGateLoader : NSObject
+ (void)load;
@end

@implementation XFGateLoader
+ (void)load {
    @autoreleasepool {
        NSLog(@"[XFGate] +load triggered");
        static dispatch_once_t once;
        dispatch_once(&once, ^{
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3.0 * NSEC_PER_SEC)),
                           dispatch_get_main_queue(), ^{
                CheckGate();
            });
        });
    }
}
@end

__attribute__((constructor))
static void xfgate_init(void) {
    @autoreleasepool {
        NSLog(@"[XFGate] constructor triggered");
        static dispatch_once_t once;
        dispatch_once(&once, ^{
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3.5 * NSEC_PER_SEC)),
                           dispatch_get_main_queue(), ^{
                CheckGate();
            });
        });
    }
}
