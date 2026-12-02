#import <UIKit/UIKit.h>
#import <Foundation/Foundation.h>
#import <objc/runtime.h>

// ==================== 配置区 ====================
// 汽水音乐 bundle id（两个常见包民，按实际调整）
static NSString *const kQSTargetBundleA = @"com.ss.iphone.ugc.Audio";
static NSString *const kQSTargetBundleB = @"com.ss.iphone.audio";

// 是否启用"类名兜底拦截"（拦截含 Ad/Splash 关键词的视图）
static const BOOL kQSClassFallbackEnabled = YES;

static BOOL QSIsTarget(void) {
    NSString *bid = [NSBundle mainBundle].bundleIdentifier ?: @"";
    return [bid isEqualToString:kQSTargetBundleA] ||
           [bid isEqualToString:kQSTargetBundleB];
}

// 安全调用 delegate 方法，避免编译期协议依赖
static void QSCall(id target, NSString *selName, id arg) {
    if (!target) return;
    SEL sel = NSSelectorFromString(selName);
    if ([target respondsToSelector:sel]) {
        ((void (*)(id, SEL, id))objc_msgSend)(target, sel, arg);
    }
}

#pragma mark - 开屏广告：穿山甲 / Pangle

%hook BUSplashAdView

- (void)showInView:(UIView *)view {
    if (!QSIsTarget()) { %orig; return; }
    // 不展示广告，直接通知代理"已关闭"，让 App 进入主界面
    id del = [self valueForKey:@"delegate"];
    QSCall(del, @"splashAdDidClose:", self);
}

- (void)showSplashAdInView:(UIView *)view rootViewController:(UIViewController *)vc {
    if (!QSIsTarget()) { %orig; return; }
    id del = [self valueForKey:@"delegate"];
    QSCall(del, @"splashAdDidClose:", self);
}

%end

#pragma mark - 激励视频广告

%hook BUNativeExpressRewardedVideoAd

- (void)showAdFromRootViewController:(UIViewController *)vc {
    if (!QSIsTarget()) { %orig; return; }
    id del = [self valueForKey:@"delegate"];
    // 直接回调"播放完成"，发放奖励
    QSCall(del, @"rewardedVideoAdDidPlayFinish:didFailWithError:", nil);
    QSCall(del, @"rewardedVideoAdDidClose:", self);
}

%end

%hook BURewardedVideoAd

- (void)showAdFromRootViewController:(UIViewController *)vc {
    if (!QSIsTarget()) { %orig; return; }
    id del = [self valueForKey:@"delegate"];
    QSCall(del, @"rewardedVideoAdDidPlayFinish:didFailWithError:", nil);
    QSCall(del, @"rewardedVideoAdDidClose:", self);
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
    if (!QSIsTarget()) { %orig; return; }
    id del = [self valueForKey:@"delegate"];
    QSCall(del, @"interstitialAdDidClose:", self);
}
%end

#pragma mark - 字节自研广告 SDK（部分版本）

%hook AWAdSplashView
- (void)show {
    if (!QSIsTarget()) { %orig; return; }
    id del = [self valueForKey:@"delegate"];
    QSCall(del, @"adSplashViewDidClose:", self);
}
%end

#pragma mark - 通用兜底：拦截广告视图添加到界面

%hook UIView

- (void)addSubview:(UIView *)view {
    if (QSIsTarget() && kQSClassFallbackEnabled && view) {
        NSString *cls = NSStringFromClass([view class]);
        if ([cls containsString:@"Splash"] ||
            [cls containsString:@"Rewarded"] ||
            [cls containsString:@"Interstitial"] ||
            [cls containsString:@"NativeExpressAd"] ||
            ([cls containsString:@"Ad"] && [cls containsString:@"View"])) {
            return; // 广告视图不加入视图树
        }
    }
    %orig;
}

%end

#pragma mark - 启动时机：广告 SDK 初始化阶段禁用个性化广告

%hook BUAdSDKManager

+ (void)setLoglevel:(NSInteger)level {
    // 屏蔽广告 SDK 日志，减少可观测痕迹
    %orig(0);
}

%end
