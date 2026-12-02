#include <stdint.h>
#include "../config.h"
#include "../types.h"

extern u8* __afl_area_ptr;
extern __thread u32 __afl_prev_loc;

void __sanitizer_cov_trace_pc(void) {
  uintptr_t pc = (uintptr_t)__builtin_return_address(0);
  u32 cur_loc = (u32)(((pc >> 2) ^ (pc >> 14) ^ ((pc * 2654435761ULL) >> 16)) & (MAP_SIZE - 1));
  __afl_area_ptr[cur_loc ^ __afl_prev_loc]++;
  __afl_prev_loc = cur_loc >> 1;
}
