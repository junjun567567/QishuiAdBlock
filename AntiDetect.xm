#import <UIKit/UIKit.h>
#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import <sys/sysctl.h>
#import <mach/mach.h>
#import <errno.h>
#import <fcntl.h>
#import <stdarg.h>
#import <string.h>
#import <stdlib.h>
#import "FishHook.h"

// ============================================================
// 反检测模块 —— 规避汽水/字节风控对越狱注入环境的识别
// 所有 hook 仅在目标 App 进程内生效
// ============================================================

static BOOL QSIsTarget(void) {
    NSString *bid = [NSBundle mainBundle].bundleIdentifier ?: @"";
    return [bid hasPrefix:@"com.ss."] && ([bid rangeOfString:@"Audio"].location != NSNotFound ||
                                          [bid rangeOfString:@"audio"].location != NSNotFound);
}

static BOOL QSPathIsSuspicious(NSString *path) {
    if (!path) return NO;
    return [path hasPrefix:@"/Applications/Cydia.app"] ||
           [path hasPrefix:@"/Library/MobileSubstrate"] ||
           [path hasPrefix:@"/private/var/lib/apt"] ||
           [path hasPrefix:@"/private/var/lib/cydia"] ||
           [path hasPrefix:@"/bin/bash"] ||
           [path hasPrefix:@"/usr/sbin/sshd"] ||
           [path hasPrefix:@"/etc/apt"] ||
           [path hasPrefix:@"/.jbroot"] ||
           [path hasPrefix:@"/var/jb"] ||
           [path hasPrefix:@"/usr/lib/libsubstrate"];
}

#pragma mark - 1. 隐藏越狱文件痕迹

%hook NSFileManager

- (BOOL)fileExistsAtPath:(NSString *)path {
    if (QSIsTarget() && QSPathIsSuspicious(path)) return NO;
    return %orig;
}

- (BOOL)fileExistsAtPath:(NSString *)path isDirectory:(BOOL *)isDirectory {
    if (QSIsTarget() && QSPathIsSuspicious(path)) {
        if (isDirectory) *isDirectory = NO;
        return NO;
    }
    return %orig;
}

- (NSArray *)subpathsOfDirectoryAtPath:(NSString *)path error:(NSError **)error {
    if (QSIsTarget() && [path hasPrefix:@"/Library/MobileSubstrate"]) return @[];
    return %orig;
}

- (NSArray *)contentsOfDirectoryAtPath:(NSString *)path error:(NSError **)error {
    if (QSIsTarget() && ([path hasPrefix:@"/Library/MobileSubstrate"] ||
                         [path hasPrefix:@"/var/jb/Library/MobileSubstrate"])) return @[];
    return %orig;
}

%end

#pragma mark - 2. fishhook 重绑定的 C 函数

// _dyld_get_image_name：隐藏注入库
static const char *(*QS_orig_dyld_get_image_name)(uint32_t) = NULL;
static const char *QS_hooked_dyld_get_image_name(uint32_t index) {
    const char *name = QS_orig_dyld_get_image_name ? QS_orig_dyld_get_image_name(index) : NULL;
    if (name && QSIsTarget()) {
        if (strstr(name, "MobileSubstrate") || strstr(name, ".jbroot") ||
            strstr(name, "TweakInject") || strstr(name, "CydiaSubstrate") ||
            strstr(name, "libSubstrate") || strstr(name, "QishuiAdBlock") ||
            strstr(name, "SubstrateLoader")) {
            return "/usr/lib/libSystem.B.dylib";
        }
    }
    return name;
}

// system()：拦截越狱探测命令
static int (*QS_orig_system)(const char *) = NULL;
static int QS_hooked_system(const char *cmd) {
    if (cmd && QSIsTarget()) {
        if (strstr(cmd, "apt") || strstr(cmd, "ssh") || strstr(cmd, "Cydia") ||
            strstr(cmd, "/bin/sh") || strstr(cmd, "su ") || strstr(cmd, "dpkg")) {
            return 32512; // 127 << 8，模拟 command not found
        }
    }
    return QS_orig_system ? QS_orig_system(cmd) : -1;
}

// open()：拦截越狱路径访问
static int (*QS_orig_open)(const char *, int, ...) = NULL;
static int QS_hooked_open(const char *path, int flags, ...) {
    mode_t mode = 0;
    if (flags & O_CREAT) {
        va_list ap; va_start(ap, flags); mode = (mode_t)va_arg(ap, int); va_end(ap);
    }
    if (path && QSIsTarget()) {
        if (strstr(path, "MobileSubstrate") || strstr(path, ".jbroot") ||
            strstr(path, "/bin/bash") || strstr(path, "/etc/apt") ||
            strstr(path, "Cydia") || strstr(path, "libsubstrate")) {
            errno = ENOENT;
            return -1;
        }
    }
    if (!QS_orig_open) { errno = ENOENT; return -1; }
    return (flags & O_CREAT) ? QS_orig_open(path, flags, mode) : QS_orig_open(path, flags);
}

// ptrace()：反调试静默通过
static int (*QS_orig_ptrace)(int, pid_t, void *, void *) = NULL;
static int QS_hooked_ptrace(int request, pid_t pid, void *addr, void *data) {
    if (request == 31 /* PT_DENY_ATTACH */ && QSIsTarget()) return 0;
    return QS_orig_ptrace ? QS_orig_ptrace(request, pid, addr, data) : 0;
}

// sysctl()：伪装非调试状态
static int (*QS_orig_sysctl)(int *, u_int, void *, size_t *, void *, size_t) = NULL;
static int QS_hooked_sysctl(int *name, u_int namelen, void *oldp, size_t *oldlenp, void *newp, size_t newlen) {
    int r = QS_orig_sysctl ? QS_orig_sysctl(name, namelen, oldp, oldlenp, newp, newlen) : -1;
    if (r == 0 && oldp && name && namelen >= 2) {
        // CTL_KERN/KERN_PROC 查询调试标志时清零 P_TRACED
        if (name[0] == 1 && name[1] == 14 && oldlenp && *oldlenp >= sizeof(struct kinfo_proc)) {
            struct kinfo_proc *kp = (struct kinfo_proc *)oldp;
            kp->kp_proc.p_flag &= ~0x00000800; // P_TRACED
        }
    }
    return r;
}

// dlsym()：隐藏 tweak 符号查询
static void *(*QS_orig_dlsym)(void *, const char *) = NULL;
static void *QS_hooked_dlsym(void *handle, const char *symbol) {
    if (symbol && QSIsTarget()) {
        if (strstr(symbol, "MSHook") || strstr(symbol, "Substrate") ||
            strstr(symbol, "QishuiAdBlock") || strstr(symbol, "rebind_symbols")) {
            return NULL;
        }
    }
    return QS_orig_dlsym ? QS_orig_dlsym(handle, symbol) : NULL;
}

#pragma mark - 3. 初始化

%ctor {
    @autoreleasepool {
        if (!QSIsTarget()) return;

        struct rebinding bindings[] = {
            {"_dyld_get_image_name", (void *)QS_hooked_dyld_get_image_name, (void **)&QS_orig_dyld_get_image_name},
            {"system",               (void *)QS_hooked_system,             (void **)&QS_orig_system},
            {"open",                 (void *)QS_hooked_open,               (void **)&QS_orig_open},
            {"ptrace",               (void *)QS_hooked_ptrace,             (void **)&QS_orig_ptrace},
            {"sysctl",               (void *)QS_hooked_sysctl,             (void **)&QS_orig_sysctl},
            {"dlsym",                (void *)QS_hooked_dlsym,              (void **)&QS_orig_dlsym},
        };
        rebind_symbols(bindings, sizeof(bindings) / sizeof(bindings[0]));
    }
}
