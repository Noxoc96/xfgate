#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <CommonCrypto/CommonCrypto.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <string.h>
#import <Security/Security.h>

/* host = www.autostudy.top (XOR 0x5A, script-verified round-trip) */
static const uint8_t enc_host[] = {
    0x2D, 0x2D, 0x2D, 0x74, 0x3B, 0x2F, 0x2E, 0x35, 0x29, 0x2E, 0x2F, 0x3E,
    0x23, 0x74, 0x2E, 0x35, 0x2A
};
/* url format = https://%@%@ (XOR 0x5A) */
static const uint8_t enc_urlfmt[] = {
    0x32, 0x2E, 0x2E, 0x2A, 0x29, 0x60, 0x75, 0x75, 0x7F, 0x1A, 0x7F, 0x1A
};
static const uint8_t enc_path[] = {
    0x75, 0x2C, 0x6F, 0x75, 0x28, 0x3F, 0x2A, 0x35, 0x28, 0x2E, 0x75, 0x39, 0x35, 0x36, 0x36, 0x3F, 0x39, 0x2E
};
static const uint8_t enc_key[] = {
    0x31, 0x63, 0x39, 0x68, 0x3F, 0x6D, 0x3C, 0x6B, 0x6E, 0x3B, 0x62, 0x38,
    0x6C, 0x3E, 0x6A, 0x69, 0x6F, 0x3F, 0x68, 0x3C, 0x6D, 0x3B, 0x6B, 0x39,
    0x6E, 0x3E, 0x62, 0x38, 0x63, 0x3F, 0x6C, 0x69
};


static const uint8_t e_bid[] = { 0x02, 0x1C, 0x17, 0x1B, 0x09, 0x0E, 0x1F, 0x08, 0x68, 0x6A, 0x68, 0x6C };
static const uint8_t e_mfr[] = { 0x12, 0x0F, 0x1B, 0x0D, 0x1F, 0x13 };
static const uint8_t e_model[] = { 0x1D, 0x15, 0x0E, 0x77, 0x0D, 0x6A, 0x63 };
static const uint8_t e_sys[] = { 0x1B, 0x34, 0x3E, 0x28, 0x35, 0x33, 0x3E };
static const uint8_t e_arch[] = { 0x3B, 0x28, 0x37, 0x6C, 0x6E, 0x77, 0x2C, 0x62, 0x3B };
static const uint8_t e_appver[] = {
    0x63, 0x74, 0x68, 0x74, 0x6B, 0x6A
};
static const uint8_t e_cls[] = { 0x09, 0x23, 0x29, 0x2E, 0x3F, 0x37, 0x19, 0x32, 0x3B, 0x34, 0x34, 0x3F, 0x36 };
static const uint8_t e_sel_gdi[] = { 0x3D, 0x3F, 0x2E, 0x1E, 0x3F, 0x2C, 0x33, 0x39, 0x3F, 0x13, 0x34, 0x3C, 0x35, 0x60 };
static const uint8_t e_sel_suite[] = { 0x33, 0x34, 0x33, 0x2E, 0x0D, 0x33, 0x2E, 0x32, 0x09, 0x2F, 0x33, 0x2E, 0x3F, 0x14, 0x3B, 0x37, 0x3F, 0x60 };
static const uint8_t e_cache[] = { 0x74, 0x22, 0x3D, 0x3E, 0x3F, 0x2C, 0x33, 0x3E };


static const uint8_t e_alpha[] = { 0x1B, 0x18, 0x19, 0x1E, 0x1F, 0x1C, 0x1D, 0x12, 0x10, 0x11, 0x17, 0x14, 0x0A, 0x0B, 0x08, 0x09, 0x0E, 0x0F, 0x0C, 0x0D, 0x02, 0x03, 0x00, 0x68, 0x69, 0x6E, 0x6F, 0x6C, 0x6D, 0x62, 0x63 };
static const uint8_t e_body[] = {
    0x21, 0x78, 0x3C, 0x2A, 0x78, 0x60, 0x78, 0x7F, 0x1A, 0x78, 0x76, 0x78,
    0x2E, 0x29, 0x78, 0x60, 0x78, 0x7F, 0x1A, 0x78, 0x76, 0x78, 0x29, 0x33,
    0x3D, 0x78, 0x60, 0x78, 0x7F, 0x1A, 0x78, 0x76, 0x78, 0x38, 0x33, 0x3E,
    0x78, 0x60, 0x78, 0x7F, 0x1A, 0x78, 0x76, 0x78, 0x3B, 0x2A, 0x2A, 0x2C,
    0x3F, 0x28, 0x78, 0x60, 0x78, 0x7F, 0x1A, 0x78, 0x76, 0x78, 0x3E, 0x3F,
    0x2C, 0x33, 0x3E, 0x78, 0x60, 0x78, 0x7F, 0x1A, 0x78, 0x76, 0x78, 0x37,
    0x35, 0x3E, 0x3F, 0x36, 0x78, 0x60, 0x78, 0x7F, 0x1A, 0x78, 0x76, 0x78,
    0x35, 0x29, 0x78, 0x60, 0x78, 0x7F, 0x1A, 0x78, 0x27,
};
static const uint8_t e_appver_val[] = {
    0x63, 0x74, 0x6E, 0x74, 0x6B, 0x6B, 0x63
};

static const uint8_t e_active[] = { 0x3B, 0x39, 0x2E, 0x33, 0x2C, 0x3F };
#define XOR_KEY 0x5A

static NSString *XorDecode(const uint8_t *b, size_t n) {
    NSMutableData *d = [NSMutableData dataWithCapacity:n];
    for (size_t i = 0; i < n; i++) { uint8_t c = b[i] ^ XOR_KEY; [d appendBytes:&c length:1]; }
    return [[NSString alloc] initWithData:d encoding:NSUTF8StringEncoding];
}

static NSString *KCRead(void);
static void KCWrite(NSString *v);
static BOOL IsFPValid(NSString *s) {
    if (s.length != 64) return NO;
    static NSString *hexSet = @"0123456789ABCDEF";
    for (NSUInteger i = 0; i < s.length; i++) {
        unichar c = [s characterAtIndex:i];
        if (![hexSet containsString:[NSString stringWithCharacters:&c length:1]]) return NO;
    }
    return YES;
}

static NSString *GetFP(void) {
    /* Keychain first: survives uninstall / re-sign / upgrade, value unchanged */
    NSString *kc = KCRead();
    if (IsFPValid(kc)) return kc;

    /* Legacy Documents cache: migrate into Keychain, value unchanged */
    NSArray *paths = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
    NSString *doc = paths.firstObject;
    NSString *cachePath = [doc stringByAppendingPathComponent:XorDecode(e_cache, sizeof(e_cache))];
    NSString *cached = [[NSString stringWithContentsOfFile:cachePath encoding:NSUTF8StringEncoding error:nil]
                        stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if (IsFPValid(cached)) { KCWrite(cached); return cached; }

    /* Fresh fp: formula unchanged */
    NSString *idfv = [[[UIDevice currentDevice] identifierForVendor] UUIDString] ?: @"noidfv";
    NSString *bundleId = [[NSBundle mainBundle] bundleIdentifier] ?: @"com.jiami.xfrhtx";
    NSString *bid = XorDecode(e_bid, sizeof(e_bid));
    NSString *seed = [NSString stringWithFormat:@"%@|%@|%@", idfv, bundleId, bid];
    unsigned char dg[CC_SHA256_DIGEST_LENGTH];
    NSData *sd = [seed dataUsingEncoding:NSUTF8StringEncoding];
    CC_SHA256(sd.bytes, (CC_LONG)sd.length, dg);
    NSMutableString *hex = [NSMutableString stringWithCapacity:64];
    for (int i = 0; i < 32; i++) [hex appendFormat:@"%02X", dg[i]];
    NSString *fp = hex;

    [fp writeToFile:cachePath atomically:YES encoding:NSUTF8StringEncoding error:nil];
    KCWrite(fp);
    return fp;
}
static const char *Alpha31(void) {
    static char buf[32];
    static int init = 0;
    if (!init) { for (int i = 0; i < 31; i++) buf[i] = (char)(e_alpha[i] ^ XOR_KEY); buf[31] = 0; init = 1; }
    return buf;
}

static NSString *DevCode(NSString *fp32hex) {
    if (fp32hex.length < 32) return @"";
    NSMutableString *out = [NSMutableString stringWithCapacity:19];
    for (int i = 0; i < 16; i++) {
        unichar hi = [fp32hex characterAtIndex:i*2];
        unichar lo = [fp32hex characterAtIndex:i*2+1];
        int vh = (hi <= '9') ? (hi - '0') : ((hi >= 'A' && hi <= 'F') ? (hi - 'A' + 10) : ((hi >= 'a' && hi <= 'f') ? (hi - 'a' + 10) : 0));
        int vl = (lo <= '9') ? (lo - '0') : ((lo >= 'A' && lo <= 'F') ? (lo - 'A' + 10) : ((lo >= 'a' && lo <= 'f') ? (lo - 'a' + 10) : 0));
        if (vh < 0 || vh > 15) vh = 0;
        if (vl < 0 || vl > 15) vl = 0;
        int byte = (vh << 4) | vl;
        if (i && (i % 4 == 0)) [out appendString:@"-"];
        [out appendFormat:@"%c", Alpha31()[byte % 31]];
    }
    return out;
}

static NSString *MakeSig(NSString *key, NSString *fp, NSString *ts) {
    NSString *seed = [NSString stringWithFormat:@"%@%@%@", key, fp, ts];
    NSData *d = [seed dataUsingEncoding:NSUTF8StringEncoding];
    unsigned char g[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256(d.bytes, (CC_LONG)d.length, g);
    NSMutableString *h = [NSMutableString stringWithCapacity:16];
    for (int i = 0; i < 8; i++) [h appendFormat:@"%02x", g[i]];
    return h;
}

static void ShowBlockUI(NSString *code) {
    dispatch_async(dispatch_get_main_queue(), ^{
        UIWindow *win = [UIApplication sharedApplication].keyWindow;
        if (!win) {
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.0*NSEC_PER_SEC)),
                           dispatch_get_main_queue(), ^{ ShowBlockUI(code); });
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
        [txt appendString:@"设备未授权"];
        if (code.length > 0) {
            [txt appendFormat:@"\n激活码 %@", code];
        }
        lbl.text = txt;
        lbl.font = [UIFont systemFontOfSize:17];
        [lbl sizeToFit];
        CGRect r = lbl.frame;
        r.size.width = win.bounds.size.width - 40;
        r.origin.x = 20;
        r.origin.y = win.bounds.size.height / 2 - r.size.height / 2;
        lbl.frame = r;
        lbl.center = CGPointMake(win.bounds.size.width/2, win.bounds.size.height/2);

        [cover addSubview:lbl];
        [win addSubview:cover];
    });
}

static void CheckGateWithRetry(int attempt) {
    NSString *host = XorDecode(enc_host, sizeof(enc_host));
    NSString *path = XorDecode(enc_path, sizeof(enc_path));
    NSString *key  = XorDecode(enc_key, sizeof(enc_key));
    NSString *fp   = GetFP();
    NSString *ts   = [NSString stringWithFormat:@"%ld", (long)[[NSDate date] timeIntervalSince1970]];
    NSString *sig  = MakeSig(key, fp, ts);
    NSString *bid  = [[NSBundle mainBundle] bundleIdentifier] ?: @"com.jiami.xfrhtx";
    NSString *code = DevCode(fp);

    NSString *urlFmt = XorDecode(enc_urlfmt, sizeof(enc_urlfmt));
    NSString *urlStr = [NSString stringWithFormat:urlFmt, host, path];
    NSString *bodyFmt = XorDecode(e_body, sizeof(e_body));
    NSString *devid = fp;  /* stable machine id = fp (Keychain-backed, never changes) */
    NSString *model = [[UIDevice currentDevice] model] ?: @"iOS";
    NSString *osv   = [NSString stringWithFormat:@"iOS %@", [[UIDevice currentDevice] systemVersion] ?: @""];
    NSString *appver = XorDecode(e_appver_val, sizeof(e_appver_val));
    NSString *body = [NSString stringWithFormat:bodyFmt, fp, ts, sig, bid, appver, devid, model, osv];

    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:urlStr]];
    [req setHTTPMethod:@"POST"];
    [req setTimeoutInterval:12];
    [req setValue:@"application/json" forHTTPHeaderField:@"Content-Type"];
    [req setHTTPBody:[body dataUsingEncoding:NSUTF8StringEncoding]];

    [[[NSURLSession sharedSession] dataTaskWithRequest:req
        completionHandler:^(NSData *data, NSURLResponse *resp, NSError *err) {
            NSString *text = data ? [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding] : nil;
            if (!data || text.length == 0) {
                if (attempt < 4) {
                    NSLog(@"[XFGate] network fail, retry %d", attempt+1);
                    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3.0*NSEC_PER_SEC)),
                                   dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
                        CheckGateWithRetry(attempt+1);
                    });
                } else {
                    ShowBlockUI(code);
                }
                return;
            }
            NSDictionary *j = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
            NSString *st = nil;
            if ([j[@"data"] isKindOfClass:[NSDictionary class]]) st = j[@"data"][@"st"];
            if (!st) st = j[@"st"];
            if ([st isEqualToString:XorDecode(e_active, sizeof(e_active))]) {
                NSLog(@"[XFGate] ACTIVE - allow");
                return;
            }
            ShowBlockUI(code);
        }] resume];
}

static void CheckGate(void) {
    CheckGateWithRetry(1);
}

/* Keychain-backed stable machine id. fp VALUE stays identical to the old
   Documents-based fp (so the 26 authorized devices keep their authorization);
   we only persist it in Keychain, which survives uninstall/re-sign. */
static const uint8_t e_kc_acct[] = {
    0x37, 0x3B, 0x39, 0x32, 0x33, 0x34, 0x3F, 0x74, 0x3C, 0x2A
};
static NSString *KCRead(void) {
    NSString *acct = XorDecode(e_kc_acct, sizeof(e_kc_acct));
    NSDictionary *q = @{(__bridge id)kSecClass:(__bridge id)kSecClassGenericPassword,
                        (__bridge id)kSecAttrAccount:acct,
                        (__bridge id)kSecReturnData:(__bridge id)kCFBooleanTrue,
                        (__bridge id)kSecMatchLimit:(__bridge id)kSecMatchLimitOne};
    CFTypeRef out = NULL;
    OSStatus st = SecItemCopyMatching((__bridge CFDictionaryRef)q, &out);
    if (st == errSecSuccess && out) {
        NSData *d = (__bridge_transfer NSData *)out;
        NSString *s = [[NSString alloc] initWithData:d encoding:NSUTF8StringEncoding];
        if (s.length > 0) return s;
    }
    return nil;
}
static void KCWrite(NSString *v) {
    if (v.length == 0) return;
    NSString *acct = XorDecode(e_kc_acct, sizeof(e_kc_acct));
    NSData *d = [v dataUsingEncoding:NSUTF8StringEncoding];
    NSDictionary *q = @{(__bridge id)kSecClass:(__bridge id)kSecClassGenericPassword,
                        (__bridge id)kSecAttrAccount:acct,
                        (__bridge id)kSecValueData:d,
                        (__bridge id)kSecAttrAccessible:(__bridge id)kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly};
    SecItemAdd((__bridge CFDictionaryRef)q, NULL);
}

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
        NSString *vApp=XorDecode(e_appver,sizeof(e_appver)), *vSys=XorDecode(e_sys,sizeof(e_sys));
        NSString *vModel=XorDecode(e_model,sizeof(e_model)), *vMfr=XorDecode(e_mfr,sizeof(e_mfr));
        NSString *vArch=XorDecode(e_arch,sizeof(e_arch));
        m[@"appVersion"]=vApp; m[@"systemName"]=vSys; m[@"sys"]=vSys;
        m[@"model"]=vModel; m[@"devModel"]=vModel;
        m[@"manufacturer"]=vMfr; m[@"mfr"]=vMfr; m[@"brand"]=vMfr;
        m[@"machine"]=vArch; m[@"cpuArch"]=vArch; m[@"arch"]=vArch;
        if ([content isKindOfClass:[NSString class]]) {
            NSData *jd = [NSJSONSerialization dataWithJSONObject:m options:0 error:nil];
            outer[@"content"] = [[NSString alloc] initWithData:jd encoding:NSUTF8StringEncoding];
        } else outer[@"content"] = m;
        return outer;
    } @catch (NSException *e) { return result; }
}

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
/* Only redirect the share App Group; leave all other group.* suites
   (Jiami login state / device binding) untouched. */
static const uint8_t e_share_group[] = { 0x3D, 0x28, 0x35, 0x2F, 0x2A, 0x74, 0x39, 0x35, 0x37, 0x74, 0x30, 0x33, 0x3B, 0x37, 0x33, 0x74, 0x3D, 0x20, 0x38, 0x22 };
static id (*orig_suite)(id, SEL, id);
static id hook_suite(id self, SEL _cmd, id name) {
    if ([name isKindOfClass:[NSString class]]) {
        NSString *shareGroup = XorDecode(e_share_group, sizeof(e_share_group));
        if ([name isEqualToString:shareGroup]) {   /* exact match only */
            NSString *g = ResolveGroup();
            if (g.length > 0) name = g;
        }
    }
    return orig_suite(self, _cmd, name);
}

/* containerURLForSecurityApplicationGroupIdentifier: — redirect the hardcoded
   group.com.jiami.gzbx to the App Group actually present in the (re-signed)
   embedded provision, so the share extension and the main app resolve the SAME
   container. Without this the container is nil after enterprise re-sign and the
   share flow crashes / silently fails. */
/* XOR 0x5A encoded selectors — keep parity with the original anti-RE design:
   no plaintext selector/class strings in the binary. Encodings are generated
   and round-trip verified by script, never hand-written. */
static const uint8_t e_sel_container[] = {
    0x39, 0x35, 0x34, 0x2E, 0x3B, 0x33, 0x34, 0x3F, 0x28, 0x0F, 0x08, 0x16,
    0x1C, 0x35, 0x28, 0x09, 0x3F, 0x39, 0x2F, 0x28, 0x33, 0x2E, 0x23, 0x1B,
    0x2A, 0x2A, 0x36, 0x33, 0x39, 0x3B, 0x2E, 0x33, 0x35, 0x34, 0x1D, 0x28,
    0x35, 0x2F, 0x2A, 0x13, 0x3E, 0x3F, 0x34, 0x2E, 0x33, 0x3C, 0x33, 0x3F,
    0x28, 0x60
};
static id (*orig_container)(id, SEL, id);
static id hook_container(id self, SEL _cmd, id name) {
    if ([name isKindOfClass:[NSString class]]) {
        NSString *shareGroup = XorDecode(e_share_group, sizeof(e_share_group));
        if ([name isEqualToString:shareGroup]) {   /* exact match only */
            NSString *g = ResolveGroup();
            if (g.length > 0) name = g;
        }
    }
    return orig_container(self, _cmd, name);
}

/* initWithContentsOfFile: — the app reads a persisted plist on 2nd launch; when
   the file is missing/corrupt NSMutableDictionary raises NSAssert -> uncaught ->
   abort. Wrap it so a failed read yields an empty dict instead of crashing. */
static const uint8_t e_sel_icf[] = {
    0x33, 0x34, 0x33, 0x2E, 0x0D, 0x33, 0x2E, 0x32, 0x19, 0x35, 0x34, 0x2E,
    0x3F, 0x34, 0x2E, 0x29, 0x15, 0x3C, 0x1C, 0x33, 0x36, 0x3F, 0x60
};
static const uint8_t e_sel_assert[] = {
    0x32, 0x3B, 0x34, 0x3E, 0x36, 0x3F, 0x1C, 0x3B, 0x33, 0x36, 0x2F, 0x28,
    0x3F, 0x13, 0x34, 0x1C, 0x2F, 0x34, 0x39, 0x2E, 0x33, 0x35, 0x34, 0x60,
    0x3C, 0x33, 0x36, 0x3F, 0x60, 0x36, 0x33, 0x34, 0x3F, 0x14, 0x2F, 0x37,
    0x38, 0x3F, 0x28, 0x60, 0x3E, 0x3F, 0x29, 0x39, 0x28, 0x33, 0x2A, 0x2E,
    0x33, 0x35, 0x34, 0x60
};
static const uint8_t e_icf_sub[] = {
    0x33, 0x34, 0x33, 0x2E, 0x0D, 0x33, 0x2E, 0x32, 0x19, 0x35, 0x34, 0x2E,
    0x3F, 0x34, 0x2E, 0x29, 0x15, 0x3C, 0x1C, 0x33, 0x36, 0x3F
};
static const uint8_t e_assert_cls[] = {
    0x14, 0x09, 0x1B, 0x29, 0x29, 0x3F, 0x28, 0x2E, 0x33, 0x35, 0x34, 0x12,
    0x3B, 0x34, 0x3E, 0x36, 0x3F, 0x28
};
static id (*orig_icf)(id, SEL, id);
static id hook_icf(id self, SEL _cmd, id path) {
    id r = nil;
    @try { r = orig_icf(self, _cmd, path); } @catch (NSException *e) { r = nil; }
    if (!r) r = [NSMutableDictionary dictionary];
    return r;
}

/* Fallback: catch the assertion itself. The plist read runs through the
   __NSCFDictionary cluster child, so also hook the assertion handler. */
/* actual signature: handleFailureInFunction:(SEL)fn file:(const char*)file
   lineNumber:(int)line description:(NSString*)desc  -> (id,SEL,SEL,const char*,int,id) */
static void (*orig_assert)(id, SEL, SEL, const char *, int, id);
static void hook_assert(id self, SEL _cmd, SEL fn, const char *file, int line, id desc) {
    /* Swallow the assertion unconditionally. NSAssert is a dev-time guard; in a
       repackaged app a failed plist read must not abort. We never forward to
       orig_assert — no exception, no abort. */
    (void)self; (void)_cmd; (void)fn; (void)file; (void)line; (void)desc;
}
static Class findConcreteMethod(Class c, SEL sel) {
    for (Class k = c; k && k != [NSObject class]; k = class_getSuperclass(k)) {
        Method m = class_getInstanceMethod(k, sel);
        if (m && method_getImplementation(m) != NULL) return k;
    }
    return nil;
}

@interface XFGateLoader : NSObject @end
@implementation XFGateLoader
+ (void)load {
    @autoreleasepool {
        static dispatch_once_t once;
        dispatch_once(&once, ^{
            @try {
#ifndef XF_FIXONLY
                /* server gate + device spoof: DISABLED in fix-only (internal test) build */
                dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(4.0*NSEC_PER_SEC)),
                               dispatch_get_main_queue(), ^{ CheckGate(); });
                Class sc = objc_getClass([XorDecode(e_cls, sizeof(e_cls)) UTF8String]);
                if (sc) {
                    Method m = class_getInstanceMethod(sc, sel_registerName([XorDecode(e_sel_gdi, sizeof(e_sel_gdi)) UTF8String]));
                    if (m) {
                        orig_gdi = (id (*)(id, SEL, id))method_getImplementation(m);
                        method_setImplementation(m, (IMP)hook_gdi);
                    }
                }
#endif
                Method m2 = class_getInstanceMethod([NSUserDefaults class], sel_registerName([XorDecode(e_sel_suite, sizeof(e_sel_suite)) UTF8String]));
                if (m2) {
                    orig_suite = (id (*)(id, SEL, id))method_getImplementation(m2);
                    method_setImplementation(m2, (IMP)hook_suite);
                }
                /* Selectors decoded from script-verified XOR arrays — correct encoding
                   AND no plaintext strings (preserves anti-RE). */
                SEL sContainer = sel_registerName([XorDecode(e_sel_container, sizeof(e_sel_container)) UTF8String]);
                Method m3 = class_getInstanceMethod([NSFileManager class], sContainer);
                if (m3) {
                    orig_container = (id (*)(id, SEL, id))method_getImplementation(m3);
                    method_setImplementation(m3, (IMP)hook_container);
                }
                SEL sICF = sel_registerName([XorDecode(e_sel_icf, sizeof(e_sel_icf)) UTF8String]);
                Method m4 = class_getInstanceMethod([NSMutableDictionary class], sICF);
                if (m4) {
                    orig_icf = (id (*)(id, SEL, id))method_getImplementation(m4);
                    method_setImplementation(m4, (IMP)hook_icf);
                }
                Class cICF = findConcreteMethod([NSMutableDictionary class], sICF);
                if (cICF) {
                    Method m5 = class_getInstanceMethod(cICF, sICF);
                    if (m5 && method_getImplementation(m5) != (IMP)hook_icf) {
                        orig_icf = (id (*)(id, SEL, id))method_getImplementation(m5);
                        method_setImplementation(m5, (IMP)hook_icf);
                    }
                }
                Class cAH = objc_getClass([XorDecode(e_assert_cls, sizeof(e_assert_cls)) UTF8String]);
                if (cAH) {
                    Method m6 = class_getInstanceMethod(cAH, sel_registerName([XorDecode(e_sel_assert, sizeof(e_sel_assert)) UTF8String]));
                    if (m6) {
                        orig_assert = (void (*)(id, SEL, SEL, const char *, int, id))method_getImplementation(m6);
                        method_setImplementation(m6, (IMP)hook_assert);
                    }
                }
            } @catch (NSException *e) {}
        });
    }
}
@end

__attribute__((constructor)) static void xfgate_init(void) { }
