#pragma once
#include <stdlib.h>
#include <string.h>
static inline int dw_threadstage_enabled(void){const char *v=getenv("DARWIN_WSL_THREAD_ABI_EXPERIMENTAL");return v&&!strcmp(v,"1");}
void dw_robust_exit(void);
