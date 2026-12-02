#ifndef QS_FISHHOOK_H
#define QS_FISHHOOK_H

#include <stddef.h>

struct rebinding {
    const char *name;
    void *replacement;
    void **replaced;
};

/*
 * rebind_symbols: 用 replacement 替换 name 对应的符号指针，
 * 原指针保存到 *replaced，便于 hook 内回调原实现。
 * 返回 0 成功，-1 失败。
 */
int rebind_symbols(struct rebinding rebindings[], size_t rebindings_nel);

#endif
