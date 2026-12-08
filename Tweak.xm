//
//  XFGate.m  v5 - 最终修复版
//  修复1: fp 用完整 32 位 hex（不再截断 16 位），解决"激活码后 8 位相同"
//  修复2: UI 补上黑色文字（设备未授权 / 激活码 / 提示语），解决白屏无文字
//  算法: sig = sha256(key+fp+ts)[0:16]  POST JSON  st=active 放行
//

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <CommonCrypto/CommonCrypto.h>
#import <objc/runtime.h>
#import <objc/message.h>

#pragma mark - 配置（XOR 0x5A）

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

static NSString *XorDecode(const uint8_t *b, size_t n) {
    NSMutableData *d = [NSMutableData dataWithCapacity:n];
    for (size_t i = 0; i < n; i++) { uint8_t c = b[i] ^ XOR_KEY; [d appendBytes:&c length:1]; }
    return [[NSString alloc] initWithData:d encoding:NSUTF8StringEncoding];
}

#pragma mark - 设备指纹（32 位 hex，与服务端 dev_code 对齐）

static NSString *GetFP(void) {
    NSArray *paths = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
    NSString *doc = paths.firstObject;
    NSString *cachePath = [doc stringByAppendingPathComponent:@".xgdevid"];

    // 读缓存（校验必须是 32 位 hex）
    NSString *cached = [NSString stringWithContentsOfFile:cachePath
                                                 encoding:NSUTF8StringEncoding error:nil];
    cached = [cached stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if (cached.length == 32) {
        BOOL ok = YES;
        NSCharacterSet *nonHex = [[NSCharacterSet characterSetWithCharactersInString:
            @"0123456789abcdef"] invertedSet];
        if ([cached rangeOfCharacterFromSet:nonHex].location != NSNotFound) ok = NO;
        if (ok) return cached;
    }

    // 生成：idfv 是 UUID(32 hex)，去横线正好 32 位
    NSString *idfv = [[[UIDevice currentDevice] identifierForVendor] UUIDString];
    NSString *fp = nil;
    if (idfv.length > 0) {
        fp = [[idfv stringByReplacingOccurrencesOfString:@"-" withString:@""] lowercaseString];
    }
    if (fp.length != 32) {
        // 兜底：sha256(某个稳定串) 取前 16 字节 -> 32 hex
        NSString *seed = [NSString stringWithFormat:@"%@-%@", idfv ?: @"",
                          [[NSBundle mainBundle] bundleIdentifier] ?: @"com.jiami.xfrhtx"];
        unsigned char dg[CC_SHA256_DIGEST_LENGTH];
        NSData *sd = [seed dataUsingEncoding:NSUTF8StringEncoding];
        CC_SHA256(sd.bytes, (CC_LONG)sd.length, dg);
        NSMutableString *h = [NSMutableString stringWithCapacity:32];
        for (int i = 0; i < 16; i++) [h appendFormat:@"%02x", dg[i]];
        fp = h;
    }
    [fp writeToFile:cachePath atomically:YES encoding:NSUTF8StringEncoding error:nil];
    return fp;
}

#pragma mark - 激活码（服务端同名算法）

static const char ALPHA31[] = "ABCDEFGHJKMNPQRSTUVWXYZ23456789";

// fp32hex -> XXXX-XXXX-XXXX-XXXX
static NSString *DevCode(NSString *fp32hex) {
    if (fp32hex.length < 32) return @"";
    NSMutableString *out = [NSMutableString stringWithCapacity:19];
    for (int i = 0; i < 16; i++) {
        unichar hi = [fp32hex characterAtIndex:i*2];
        unichar lo = [fp32hex characterAtIndex:i*2+1];
        int vh = (hi <= '9') ? (hi - '0') : (hi - 'A' + 10);
        int vl = (lo <= '9') ? (lo - '0') : (lo - 'A' + 10);
        if (vh < 0 || vh > 15) vh = 0;
        if (vl < 0 || vl > 15) vl = 0;
        int byte = (vh << 4) | vl;
        if (i && (i % 4 == 0)) [out appendString:@"-"];
        [out appendFormat:@"%c", ALPHA31[byte % 31]];
    }
    return out;
}

#pragma mark - 签名

static NSString *MakeSig(NSString *key, NSString *fp, NSString *ts) {
    NSString *seed = [NSString stringWithFormat:@"%@%@%@", key, fp, ts];
    NSData *d = [seed dataUsingEncoding:NSUTF8StringEncoding];
    unsigned char g[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256(d.bytes, (CC_LONG)d.length, g);
    NSMutableString *h = [NSMutableString stringWithCapacity:16];
    for (int i = 0; i < 8; i++) [h appendFormat:@"%02x", g[i]];
    return h;
}

#pragma mark - 拦截界面（白底黑字）

static NSString *gDiagFp = @"";
static NSString *gDiagResp = @"";

static void ShowBlockUI(NSString *code, NSString *hint) {
    dispatch_async(dispatch_get_main_queue(), ^{
        UIWindow *win = [UIApplication sharedApplication].keyWindow;
        if (!win) {
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.0*NSEC_PER_SEC)),
                           dispatch_get_main_queue(), ^{ ShowBlockUI(code, hint); });
            return;
        }
        UIView *old = [win viewWithTag:999888];
        if (old) [old removeFromSuperview];

        UIView *cover = [[UIView alloc] initWithFrame:win.bounds];
        cover.backgroundColor = [UIColor whiteColor];
        cover.tag = 999888;

        UILabel *lbl = [[UILabel alloc] initWithFrame:CGRectMake(20, 0, win.bounds.size.width - 40, 0)];
        lbl.backgroundColor = [UIColor clearColor];
        lbl.textColor = [UIColor blackColor];
        lbl.textAlignment = NSTextAlignmentCenter;
        lbl.numberOfLines = 0;
        lbl.font = [UIFont systemFontOfSize:17 weight:UIFontWeightRegular];
        NSMutableString *txt = [NSMutableString string];
        [txt appendString:@"设备未授权\n"];
        if (code.length > 0) {
            [txt appendFormat:@"激活码 %@\n", code];
        }
        // 诊断信息（定位激活码不一致）
        [txt appendFormat:@"FP:%@\n", gDiagFp];
        if (gDiagResp.length > 0) {
            NSString *r = gDiagResp.length > 120 ? [gDiagResp substringToIndex:120] : gDiagResp;
            [txt appendFormat:@"SVR:%@\n", r];
        }
        [txt appendString:hint.length > 0 ? hint : @"发送给管理员审核通过后自动进入"];
        lbl.text = txt;
        lbl.font = [UIFont systemFontOfSize:13];
        [lbl sizeToFit];
        CGRect r = lbl.frame;
        r.size.width = win.bounds.size.width - 40;
        r.origin.x = 20;
        r.origin.y = win.bounds.size.height / 2 - r.size.height / 2;
        lbl.frame = r;
        lbl.center = CGPointMake(win.bounds.size.width/2, win.bounds.size.height/2);

        [cover addSubview:lbl];
        [win addSubview:cover];
        NSLog(@"[XFGate] blocked UI shown, code=%@", code);
    });
}

#pragma mark - 门禁

static void CheckGateWithRetry(int attempt) {
    NSString *host = XorDecode(enc_host, sizeof(enc_host));
    NSString *path = XorDecode(enc_path, sizeof(enc_path));
    NSString *key  = XorDecode(enc_key, sizeof(enc_key));
    NSString *fp   = GetFP();
    NSString *ts   = [NSString stringWithFormat:@"%ld", (long)[[NSDate date] timeIntervalSince1970]];
    NSString *sig  = MakeSig(key, fp, ts);
    NSString *bid  = [[NSBundle mainBundle] bundleIdentifier] ?: @"com.jiami.xfrhtx";
    NSString *code = DevCode(fp);
    gDiagFp = fp;

    NSLog(@"[XFGate] fp=%@ code=%@ attempt=%d", fp, code, attempt);

    NSString *urlStr = [NSString stringWithFormat:@"http://%@%@", host, path];
    NSString *body = [NSString stringWithFormat:
        @"{\"fp\":\"%@\",\"ts\":\"%@\",\"sig\":\"%@\",\"bid\":\"%@\",\"appver\":\"1.1\"}",
        fp, ts, sig, bid];

    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:urlStr]];
    [req setHTTPMethod:@"POST"];
    [req setTimeoutInterval:12];
    [req setValue:@"application/json" forHTTPHeaderField:@"Content-Type"];
    [req setHTTPBody:[body dataUsingEncoding:NSUTF8StringEncoding]];

    [[[NSURLSession sharedSession] dataTaskWithRequest:req
        completionHandler:^(NSData *data, NSURLResponse *resp, NSError *err) {
            NSString *text = data ? [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding] : nil;
            gDiagResp = text ?: @"(nil)";
            NSLog(@"[XFGate] resp: %@ err=%@", text, err);
            if (!data || text.length == 0) {
                // 网络失败：自动重试最多 4 次，每次延迟 3 秒（等网络栈就绪）
                if (attempt < 4) {
                    NSLog(@"[XFGate] network fail, retry %d", attempt+1);
                    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3.0*NSEC_PER_SEC)),
                                   dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
                        CheckGateWithRetry(attempt+1);
                    });
                } else {
                    ShowBlockUI(code, @"网络连接失败，请检查网络后重启应用");
                }
                return;
            }
            NSDictionary *j = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
            NSString *st = nil;
            if ([j[@"data"] isKindOfClass:[NSDictionary class]]) st = j[@"data"][@"st"];
            if (!st) st = j[@"st"];
            if ([st isEqualToString:@"active"]) {
                NSLog(@"[XFGate] ACTIVE - allow");
                return;
            }
            NSString *hint = @"发送给管理员审核通过后自动进入";
            if ([st isEqualToString:@"blocked"]) hint = @"设备已被封禁";
            ShowBlockUI(code, hint);
        }] resume];
}

static void CheckGate(void) {
    CheckGateWithRetry(1);
}

#pragma mark - 设备标识 hook

static id (*orig_gdi)(id, SEL, id);
static id hook_gdi(id self, SEL _cmd, id arg) {
    id result = orig_gdi(self, _cmd, arg);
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
    NSRange e = [s rangeOfString:@"</string>" options:0 range:NSMakeRange(r.location, s.length-r.location)];
    if (e.location == NSNotFound) return nil;
    NSString *g = [s substringWithRange:NSMakeRange(r.location, e.location-r.location)];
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
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(4.0*NSEC_PER_SEC)),
                           dispatch_get_main_queue(), ^{ CheckGate(); });
            @try {
                Class sc = objc_getClass("SystemChannel");
                if (sc) {
                    Method m = class_getInstanceMethod(sc, sel_registerName("getDeviceInfo:"));
                    if (m) {
                        orig_gdi = (id (*)(id, SEL, id))method_getImplementation(m);
                        method_setImplementation(m, (IMP)hook_gdi);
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
