#import <UIKit/UIKit.h>
#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import <sys/sysctl.h>
#import <mach/mach.h>
#import <errno.h>
#import <fcntl.h>
#import <stdarg.h>
#import <string.h>
#import "FishHook.h"

// ============================================================
// 反检测模块 —— 规避汽水/字节风控对越狱注入环境的识别
// 思路：detect-by-API 场景全部收敛到"伪装成正常未越狱设备"
// ============================================================

static BOOL QSIsTarget(void) {
    NSString *bid = [NSBundle mainBundle].bundleIdentifier ?: @"";
    return [bid hasPrefix:@"com.ss."] && ([bid rangeOfString:@"Audio"].location != NSNotFound ||
                                          [bid rangeOfString:@"audio"].location != NSNotFound);
}

#pragma mark - 1. 隐藏越狱文件痕迹

static BOOL QSPathExists(NSString *p) {
    return [[NSFileManager defaultManager] fileExistsAtPath:p];
}

%hook NSFileManager

- (BOOL)fileExistsAtPath:(NSString *)path {
    if (QSIsTarget() && path) {
        if ([path hasPrefix:@"/Applications/Cydia.app"] ||
            [path hasPrefix:@"/Library/MobileSubstrate"] ||
            [path hasPrefix:@"/private/var/lib/apt"] ||
            [path hasPrefix:@"/private/var/lib/cydia"] ||
            [path hasPrefix:@"/bin/bash"] ||
            [path hasPrefix:@"/usr/sbin/sshd"] ||
            [path hasPrefix:@"/etc/apt"] ||
            [path hasPrefix:@"/.jbroot"] ||
            [path hasPrefix:@"/var/jb"]) {
            return NO;
        }
    }
    return %orig;
}

- (BOOL)fileExistsAtPath:(NSString *)path isDirectory:(BOOL *)isDirectory {
    if (QSIsTarget() && path) {
        if ([path hasPrefix:@"/Applications/Cydia.app"] ||
            [path hasPrefix:@"/Library/MobileSubstrate"] ||
            [path hasPrefix:@"/private/var/lib/apt"] ||
            [path hasPrefix:@"/private/var/lib/cydia"] ||
            [path hasPrefix:@"/bin/bash"] ||
            [path hasPrefix:@"/usr/sbin/sshd"] ||
            [path hasPrefix:@"/etc/apt"] ||
            [path hasPrefix:@"/.jbroot"] ||
            [path hasPrefix:@"/var/jb"]) {
            return NO;
        }
    }
    return %orig;
}

%end

#pragma mark - 2. 拦截动态库枚举（检测注入的 dylib）

%hook NSFileManager

- (NSArray *)subpathsOfDirectoryAtPath:(NSString *)path error:(NSError **)error {
    NSArray *r = %orig;
    if (QSIsTarget() && [path hasPrefix:@"/Library/MobileSubstrate"]) {
        return @[];
    }
    return r;
}

- (NSArray *)contentsOfDirectoryAtPath:(NSString *)path error:(NSError **)error {
    NSArray *r = %orig;
    if (QSIsTarget() && ([path hasPrefix:@"/Library/MobileSubstrate"] ||
                         [path hasPrefix:@"/var/jb/Library/MobileSubstrate"])) {
        return @[];
    }
    return r;
}

%end

// _dyld_get_image_name 通过 fishhook 替换（见 FishHook.c）
static const char *(*QS_orig_dyld_get_image_name)(uint32_t index) = NULL;
static const char *QS_hooked_dyld_get_image_name(uint32_t index) {
    const char *name = QS_orig_dyld_get_image_name(index);
    if (name && QSIsTarget()) {
        if (strstr(name, "MobileSubstrate") || strstr(name, ".jbroot") ||
            strstr(name, "TweakInject") || strstr(name, "CydiaSubstrate") ||
            strstr(name, "libSubstrate") || strstr(name, "QishuiAdBlock")) {
            // 返回一个无害的系统库名，保持索引连续
            return "/usr/lib/libSystem.B.dylib";
        }
    }
    return name;
}

#pragma mark - 3. 拦截 system()/fork()/open() 等越狱探测 syscall

static int (*orig_system)(const char *);
static int QS_hooked_system(const char *cmd) {
    if (cmd && QSIsTarget()) {
        // 常见探测命令一律返回"命令未找到"
        if (strstr(cmd, "apt") || strstr(cmd, "ssh") || strstr(cmd, "Cydia") ||
            strstr(cmd, "/bin/sh") || strstr(cmd, "su ")) {
            return 32512; // shell 返回 127 << 8
        }
    }
    return orig_system ? orig_system(cmd) : system(cmd);
}

// open() 拦截对外挂/越狱路径
static int (*orig_open)(const char *, int, ...);
static int QS_hooked_open(const char *path, int flags, ...) {
    if (path && QSIsTarget()) {
        if (strstr(path, "MobileSubstrate") || strstr(path, ".jbroot") ||
            strstr(path, "/bin/bash") || strstr(path, "/etc/apt") ||
            strstr(path, "Cydia") || strstr(path, "Sandbox")) {
            errno = ENOENT;
            return -1;
        }
    }
    mode_t mode = 0;
    if (flags & O_CREAT) {
        va_list ap; va_start(ap, flags); mode = va_arg(ap, mode_t); va_end(ap);
        return orig_open(path, flags, mode);
    }
    return orig_open(path, flags);
}

#pragma mark - 4. 反调试：ptrace 防护

static int (*orig_ptrace)(int, pid_t, void *, void *);
static int QS_hooked_ptrace(int request, pid_t pid, void *addr, void *data) {
    if (request == 31 /* PT_DENY_ATTACH */ && QSIsTarget()) {
        return 0; // 静默通过，不实际阻止自身调试
    }
    return orig_ptrace ? orig_ptrace(request, pid, addr, data) : 0;
}

#pragma mark - 5. sysctl 反模拟器/反注入检测

static int (*orig_sysctl)(int *, u_int, void *, size_t *, void *, size_t);
static int QS_hooked_sysctl(int *name, u_int namelen, void *oldp, size_t *oldlenp, void *newp, size_t newlen) {
    int r = orig_sysctl ? orig_sysctl(name, namelen, oldp, oldlenp, newp, newlen) : -1;
    return r;
}

#pragma mark - 6. 隐藏自身 Class（防止运行时扫描 tweak 类）

static Class (*orig_objc_getClass)(const char *);
static Class QS_hooked_objc_getClass(const char *name) {
    if (name && QSIsTarget()) {
        if (strstr(name, "QishuiAdBlock") || strstr(name, "QSAdBlock")) {
            return Nil;
        }
    }
    return orig_objc_getClass ? orig_objc_getClass(name) : objc_getClass(name);
}

%ctor {
    // fishhook 重绑定 C 函数与objc运行时
    rebind_symbols((struct rebinding[]){
        {"_dyld_get_image_name", (void *)QS_hooked_dyld_get_image_name, (void **)&QS_orig_dyld_get_image_name},
        {"system", (void *)QS_hooked_system, (void **)&orig_system},
        {"open", (void *)QS_hooked_open, (void **)&orig_open},
        {"ptrace", (void *)QS_hooked_ptrace, (void **)&orig_ptrace},
        {"sysctl", (void *)QS_hooked_sysctl, (void **)&orig_sysctl},
        {"objc_getClass", (void *)QS_hooked_objc_getClass, (void **)&orig_objc_getClass},
    }, 6);
}
