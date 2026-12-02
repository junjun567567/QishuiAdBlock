#include "FishHook.h"
#include <dlfcn.h>
#include <mach/mach.h>
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <mach-o/nlist.h>
#include <string.h>
#include <stdlib.h>

#ifdef __LP64__
typedef struct mach_header_64               mach_header_t;
typedef struct segment_command_64           segment_command_t;
typedef struct section_64                   section_t;
typedef struct nlist_64                     nlist_t;
#define LC_SEGMENT_ARCH_DEPENDENT           LC_SEGMENT_64
#else
typedef struct mach_header                  mach_header_t;
typedef struct segment_command              segment_command_t;
typedef struct section                      section_t;
typedef struct nlist                        nlist_t;
#define LC_SEGMENT_ARCH_DEPENDENT           LC_SEGMENT
#endif

struct rebindings_entry {
    struct rebinding *rebindings;
    size_t rebindings_nel;
    struct rebindings_entry *next;
};

static struct rebindings_entry *_rebindings_head;

static int prepend_rebindings(struct rebindings_entry **head,
                              struct rebinding rebindings[], size_t nel) {
    struct rebindings_entry *e = malloc(sizeof(struct rebindings_entry));
    if (!e) return -1;
    e->rebindings = malloc(sizeof(struct rebinding) * nel);
    if (!e->rebindings) { free(e); return -1; }
    memcpy(e->rebindings, rebindings, sizeof(struct rebinding) * nel);
    e->rebindings_nel = nel;
    e->next = *head;
    *head = e;
    return 0;
}

static void perform_rebinding_with_section(struct rebindings_entry *rebindings,
                                           section_t *section, intptr_t slide,
                                           nlist_t *symtab, char *strtab,
                                           uint32_t *indirect_symtab) {
    uint32_t *indices = indirect_symtab + section->reserved1;
    void **bindings = (void **)((uintptr_t)slide + section->addr);
    for (uint32_t i = 0; i < section->size / sizeof(void *); i++) {
        uint32_t sym_index = indices[i];
        if (sym_index == INDIRECT_SYMBOL_ABS || sym_index == INDIRECT_SYMBOL_LOCAL ||
            sym_index == (INDIRECT_SYMBOL_LOCAL | INDIRECT_SYMBOL_ABS)) continue;
        char *symbol_name = strtab + symtab[sym_index].n_un.n_strx;
        if (!symbol_name[0] || !symbol_name[1]) continue;
        struct rebindings_entry *cur = rebindings;
        int matched = 0;
        while (cur && !matched) {
            for (size_t j = 0; j < cur->rebindings_nel; j++) {
                if (strcmp(&symbol_name[1], cur->rebindings[j].name) == 0) {
                    if (cur->rebindings[j].replaced &&
                        bindings[i] != cur->rebindings[j].replacement) {
                        *(cur->rebindings[j].replaced) = bindings[i];
                    }
                    bindings[i] = cur->rebindings[j].replacement;
                    matched = 1;
                    break;
                }
            }
            cur = cur->next;
        }
    }
}

static void rebind_symbols_for_image(struct rebindings_entry *rebindings,
                                     const struct mach_header *header, intptr_t slide) {
    Dl_info info;
    if (dladdr(header, &info) == 0) return;

    segment_command_t *linkedit_seg = NULL;
    struct symtab_command *symtab_cmd = NULL;
    struct dysymtab_command *dysymtab_cmd = NULL;

    uintptr_t cur = (uintptr_t)header + sizeof(mach_header_t);
    for (uint i = 0; i < header->ncmds; i++, cur += ((segment_command_t *)cur)->cmdsize) {
        segment_command_t *sc = (segment_command_t *)cur;
        if (sc->cmd == LC_SEGMENT_ARCH_DEPENDENT) {
            if (strcmp(sc->segname, SEG_LINKEDIT) == 0) linkedit_seg = sc;
        } else if (sc->cmd == LC_SYMTAB) {
            symtab_cmd = (struct symtab_command *)sc;
        } else if (sc->cmd == LC_DYSYMTAB) {
            dysymtab_cmd = (struct dysymtab_command *)sc;
        }
    }
    if (!symtab_cmd || !dysymtab_cmd || !linkedit_seg || !dysymtab_cmd->nindirectsyms) return;

    uintptr_t base = (uintptr_t)slide + linkedit_seg->vmaddr - linkedit_seg->fileoff;
    nlist_t *symtab = (nlist_t *)(base + symtab_cmd->symoff);
    char *strtab = (char *)(base + symtab_cmd->stroff);
    uint32_t *indirect_symtab = (uint32_t *)(base + dysymtab_cmd->indirectsymoff);

    cur = (uintptr_t)header + sizeof(mach_header_t);
    for (uint i = 0; i < header->ncmds; i++, cur += ((segment_command_t *)cur)->cmdsize) {
        segment_command_t *sc = (segment_command_t *)cur;
        if (sc->cmd != LC_SEGMENT_ARCH_DEPENDENT) continue;
        if (strcmp(sc->segname, SEG_DATA) != 0 && strcmp(sc->segname, SEG_DATA_CONST) != 0) continue;
        section_t *sects = (section_t *)(cur + sizeof(segment_command_t));
        for (uint j = 0; j < sc->nsects; j++) {
            section_t *sect = sects + j;
            uint32_t type = sect->flags & SECTION_TYPE;
            if (type == S_LAZY_SYMBOL_POINTERS || type == S_NON_LAZY_SYMBOL_POINTERS) {
                perform_rebinding_with_section(rebindings, sect, slide, symtab, strtab, indirect_symtab);
            }
        }
    }
}

static void _rebind_symbols_for_image(const struct mach_header *header, intptr_t slide) {
    rebind_symbols_for_image(_rebindings_head, header, slide);
}

int rebind_symbols(struct rebinding rebindings[], size_t rebindings_nel) {
    int retval = prepend_rebindings(&_rebindings_head, rebindings, rebindings_nel);
    if (retval < 0) return retval;
    if (_rebindings_head->next == NULL) {
        _dyld_register_func_for_add_image(_rebind_symbols_for_image);
    } else {
        uint32_t count = _dyld_image_count();
        for (uint32_t i = 0; i < count; i++) {
            _rebind_symbols_for_image(_dyld_get_image_header(i), _dyld_get_image_vmaddr_slide(i));
        }
    }
    return retval;
}
