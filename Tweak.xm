#import <UIKit/UIKit.h>
#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import <objc/message.h>

// ============================================================
// 穿山甲 / Pangle 广告类桩声明
// 工程不带 SDK 头文件，必须自己声明完整类型，
// 否则 Logos 只生成 @class 前向声明，ARC 下无法发消息。
// ============================================================
@interface BUSplashAdView : UIView
@end

@interface BUSplashAd : NSObject
@end

@interface BUNativeExpressRewardedVideoAd : NSObject
@end

@interface BURewardedVideoAd : NSObject
@end

@interface BUNativeExpressAdView : UIView
@end

@interface BUInterstitialAd : NSObject
@end

@interface BUAdSDKManager : NSObject
@end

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
    id self_ = (id)self;
    if (!QSIsTarget()) { %orig; return; }
    QSCall([self_ valueForKey:@"delegate"], @"splashAdDidClose:", self_);
}

- (void)showSplashAdInView:(UIView *)view rootViewController:(UIViewController *)vc {
    id self_ = (id)self;
    if (!QSIsTarget()) { %orig; return; }
    QSCall([self_ valueForKey:@"delegate"], @"splashAdDidClose:", self_);
}

%end

%hook BUSplashAd

- (void)showAdInWindow:(UIWindow *)window {
    id self_ = (id)self;
    if (!QSIsTarget()) { %orig; return; }
    QSCall([self_ valueForKey:@"delegate"], @"splashAdDidClose:", self_);
}

%end

#pragma mark - 激励视频广告

%hook BUNativeExpressRewardedVideoAd

- (void)showAdFromRootViewController:(UIViewController *)vc {
    id self_ = (id)self;
    if (!QSIsTarget()) { %orig; return; }
    id del = [self_ valueForKey:@"delegate"];
    QSCall2(del, @"rewardedVideoAdDidPlayFinish:didFailWithError:", nil, nil);
    QSCall(del, @"rewardedVideoAdDidClose:", self_);
}

%end

%hook BURewardedVideoAd

- (void)showAdFromRootViewController:(UIViewController *)vc {
    id self_ = (id)self;
    if (!QSIsTarget()) { %orig; return; }
    id del = [self_ valueForKey:@"delegate"];
    QSCall2(del, @"rewardedVideoAdDidPlayFinish:didFailWithError:", nil, nil);
    QSCall(del, @"rewardedVideoAdDidClose:", self_);
}

%end

#pragma mark - 信息流 / 插屏广告

%hook BUNativeExpressAdView

- (void)render {
    if (!QSIsTarget()) { %orig; return; }
    // 不渲染广告视图
}

%end

%hook BUInterstitialAd

- (void)showAdFromRootViewController:(UIViewController *)vc {
    id self_ = (id)self;
    if (!QSIsTarget()) { %orig; return; }
    QSCall([self_ valueForKey:@"delegate"], @"interstitialAdDidClose:", self_);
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
