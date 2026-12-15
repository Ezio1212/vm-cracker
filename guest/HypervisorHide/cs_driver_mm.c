/*
 * Capstone 5.x kernel-mode support.
 * Provides memory allocators and printf stubs for kernel drivers.
 */

#include <ntddk.h>

#define CS_POOL_TAG 'cshv'

/* Allocation header: stores requested size so realloc can copy min(old,new).
 * The original implementation copied "new size" bytes from the old (smaller)
 * block -> out-of-bounds read -> 0x50 PAGE_FAULT_IN_NONPAGED_AREA. */
#define CS_ALLOC_MAGIC 0x43534856ULL /* 'CSHV' */
typedef struct _CS_ALLOC_HEADER {
    size_t size;
    ULONG64 magic;
} CS_ALLOC_HEADER;

/* Capstone 5.x expects these specific function names for kernel mode */
void *cs_winkernel_malloc(size_t size)
{
    CS_ALLOC_HEADER *h;
    if (size > (size_t)-1 - sizeof(CS_ALLOC_HEADER)) return NULL;
    h = ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(CS_ALLOC_HEADER) + size, CS_POOL_TAG);
    if (!h) return NULL;
    h->size = size;
    h->magic = CS_ALLOC_MAGIC;
    return (void *)(h + 1);
}

void *cs_winkernel_calloc(size_t count, size_t size)
{
    size_t total;
    if (size && count > ((size_t)-1 - sizeof(CS_ALLOC_HEADER)) / size) return NULL;
    total = count * size;
    /* ExAllocatePool2 already zeroes memory */
    return cs_winkernel_malloc(total);
}

void *cs_winkernel_realloc(void *ptr, size_t size)
{
    CS_ALLOC_HEADER *h;
    void *newData;
    size_t oldSize, copySize;
    if (ptr == NULL) return cs_winkernel_malloc(size);
    h = ((CS_ALLOC_HEADER *)ptr) - 1;
    if (h->magic != CS_ALLOC_MAGIC) return NULL; /* foreign pointer */
    oldSize = h->size;
    newData = cs_winkernel_malloc(size);   /* returns data pointer (header offset applied) */
    if (!newData) return NULL;
    copySize = oldSize < size ? oldSize : size;
    RtlCopyMemory(newData, ptr, copySize);
    ExFreePoolWithTag(h, CS_POOL_TAG);
    return newData;
}

void cs_winkernel_free(void *ptr)
{
    CS_ALLOC_HEADER *h;
    if (!ptr) return;
    h = ((CS_ALLOC_HEADER *)ptr) - 1;
    if (h->magic == CS_ALLOC_MAGIC) {
        h->magic = 0;
        ExFreePoolWithTag(h, CS_POOL_TAG);
    }
}

int cs_winkernel_vsnprintf(char *buffer, size_t count,
                            const char *format, va_list argptr)
{
    /* Use ntoskrnl's _vsnprintf */
    return _vsnprintf(buffer, count, format, argptr);
}

/* Stub for __stdio_common_vsprintf (used by UCRT _vsnprintf) */
int __cdecl __stdio_common_vsprintf(
    unsigned __int64 options, char *buffer, size_t count,
    const char *format, void *locale, va_list argptr)
{
    (void)options;
    (void)locale;
    return _vsnprintf(buffer, count, format, argptr);
}

/* Stubs for printf/fprintf (Capstone Mapping.c references these even in DIET mode) */
void *__cdecl __acrt_iob_func(unsigned int index) { (void)index; return (void*)0; }
int __cdecl __stdio_common_vfprintf(unsigned __int64 o, void *s, const char *f, void *l, va_list a)
    { (void)o; (void)s; (void)f; (void)l; (void)a; return 0; }
/* printf is defined in Capstone's Mapping.c — don't duplicate */

void cs_driver_mm_init(void)
{
    /* Capstone 5.x auto-detects kernel mode and uses cs_winkernel_* functions.
     * No explicit cs_option(CS_OPT_MEM) call needed. */
}
