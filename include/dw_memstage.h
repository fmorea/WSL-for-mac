#ifndef DW_MEMSTAGE_H
#define DW_MEMSTAGE_H
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>
static inline bool dw_memstage_enabled(void) {
    const char *v=getenv("DARWIN_WSL_SHARED_MEMORY_EXPERIMENTAL");
    return v && !strcmp(v,"1");
}
#endif
