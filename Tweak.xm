#import <UIKit/UIKit.h>
#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import <objc/message.h>

// ==================== 配置区 ====================
static NSString *const kQSTargetBundleA = @"com.ss.iphone.ugc.Audio";
static NSString *const kQSTargetBundleB = @"com.ss.iphone.audio";

// 类名兜底拦截开关
static const BOOL kQSClassFallbackEnabled = YES;

static BOOL QSIsTarget(void) {
    NSString *bid = [NSBundle mainBundle].bundleIdentifier ?: @"";
    return [bid isEqualToString:kQSTargetBundleA] ||
           [bid isEqualToString:kQSTargetBundleB];
}

// 安全调用 delegate，避免编译期协议依赖
static void QSCall(id target, NSString *selName, id arg) {
    if (!target) return;
    SEL sel = NSSelectorFromString(selName);
    if ([target respondsToSelector:sel]) {
        ((void (*)(id, SEL, id))objc_msgSend)(target, sel, arg);
    }
}

// 安全调用 delegate 双参数
static void QSCall2(id target, NSString *selName, id a1, id a2) {
    if (!target) return;
    SEL sel = NSSelectorFromString(selName);
    if ([target respondsToSelector:sel]) {
        ((void (*)(id, SEL, id, id))objc_msgSend)(target, sel, a1, a2);
    }
}

#pragma mark - 开屏广告：穿山甲 / Pangle

%hook BUSplashAdView

- (void)showInView:(UIView *)view {
    if (!QSIsTarget()) { %orig; return; }
    QSCall([self valueForKey:@"delegate"], @"splashAdDidClose:", self);
}

%end

%hook BUSplashAd

- (void)showAdInWindow:(UIWindow *)window {
    if (!QSIsTarget()) { %orig; return; }
    QSCall([self valueForKey:@"delegate"], @"splashAdDidClose:", self);
}

%end

#pragma mark - 激励视频广告

%hook BUNativeExpressRewardedVideoAd

- (void)showAdFromRootViewController:(UIViewController *)vc {
    if (!QSIsTarget()) { %orig; return; }
    id del = [self valueForKey:@"delegate"];
    QSCall2(del, @"rewardedVideoAdDidPlayFinish:didFailWithError:", nil, nil);
    QSCall(del, @"rewardedVideoAdDidClose:", self);
}

%end

%hook BURewardedVideoAd

- (void)showAdFromRootViewController:(UIViewController *)vc {
    if (!QSIsTarget()) { %orig; return; }
    id del = [self valueForKey:@"delegate"];
    QSCall2(del, @"rewardedVideoAdDidPlayFinish:didFailWithError:", nil, nil);
    QSCall(del, @"rewardedVideoAdDidClose:", self);
}

%end

#pragma mark - 信息流 / 插屏广告

%hook BUNativeExpressAdView

- (void)render {
    if (!QSIsTarget()) { %orig; return; }
    // 不渲染
}

%end

%hook BUInterstitialAd

- (void)showAdFromRootViewController:(UIViewController *)vc {
    if (!QSIsTarget()) { %orig; return; }
    QSCall([self valueForKey:@"delegate"], @"interstitialAdDidClose:", self);
}

%end

#pragma mark - 通用兜底：拦截广告视图添加

%hook UIView

- (void)addSubview:(UIView *)view {
    if (QSIsTarget() && kQSClassFallbackEnabled && view) {
        NSString *cls = NSStringFromClass([view class]);
        if ([cls containsString:@"Splash"] ||
            [cls containsString:@"Rewarded"] ||
            [cls containsString:@"Interstitial"] ||
            [cls containsString:@"NativeExpressAd"]) {
            return;
        }
    }
    %orig;
}

%end

#pragma mark - 屏蔽广告 SDK 日志

%hook BUAdSDKManager

+ (void)setLoglevel:(NSInteger)level {
    %orig(0);
}

%end
