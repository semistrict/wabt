/*
 * Copyright 2018 WebAssembly Community Group participants
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include "wasm-rt-impl.h"

#include "wasm-rt-exceptions.h"

#include <stdlib.h>
#include <string.h>

#define MAX_EXCEPTION_SIZE 256

struct exception_state {
  wasm_rt_tag_t tag;
  uint32_t size;
  WASM_RT_UNWIND_TARGET* unwind_target;
  uint8_t values[MAX_EXCEPTION_SIZE];
};

#ifdef WASM_RT_STACK_ALIGN_LOG2
/* Each stack has its own, at its highest addresses. The code on a stack may go
 * on in another thread at any instruction, where the address of a thread-local
 * variable would be that of the thread before. */
static inline struct exception_state* exception_state(void) {
  const uintptr_t last = ((uintptr_t)1 << WASM_RT_STACK_ALIGN_LOG2) - 1;
  const uintptr_t end = ((uintptr_t)__builtin_frame_address(0) | last) + 1;
  return (struct exception_state*)end - 1;
}
_Static_assert(sizeof(struct exception_state) <= WASM_RT_STACK_STATE_SIZE,
               "the end of a stack has no room for the state of its exceptions");
#else
static WASM_RT_THREAD_LOCAL struct exception_state g_exception_state;
static inline struct exception_state* exception_state(void) {
  return &g_exception_state;
}
#endif

#if defined(WASM_RT_SINGLE_THREAD_UNWIND) && WASM_RT_SINGLE_THREAD_UNWIND
WASM_RT_UNWIND_TARGET* wasm_rt_global_unwind_target = NULL;
#endif

void wasm_rt_load_exception(const wasm_rt_tag_t tag,
                            uint32_t size,
                            const void* values) {
  if (size > MAX_EXCEPTION_SIZE) {
    wasm_rt_trap(WASM_RT_TRAP_EXHAUSTION);
  }

  struct exception_state* const state = exception_state();
  state->tag = tag;
  state->size = size;

  if (size) {
    memcpy(state->values, values, size);
  }
}

WASM_RT_NO_RETURN void wasm_rt_throw(void) {
  WASM_RT_UNWIND_TARGET* const target = wasm_rt_get_unwind_target();
  if (!target) {
    wasm_rt_trap(WASM_RT_TRAP_UNCAUGHT_EXCEPTION);
  }
#ifndef WASM_RT_TRAP_HANDLER
  if (target == &g_wasm_rt_jmp_buf) {
    /* wasm_rt_impl_try() of the embedder, which is good for once. */
    WASM_RT_LONGJMP(*target, WASM_RT_TRAP_UNCAUGHT_EXCEPTION);
  }
#endif
  /* The target of a try stays initialized until the code there takes it back:
   * a signal can interrupt this at any instruction, and also when it is there
   * already, and its handler can run code that throws to the same place. */
  if (!target->initialized) {
    abort();
  }
  WASM_RT_LONGJMP_UNCHECKED(target->buffer, WASM_RT_TRAP_UNCAUGHT_EXCEPTION);
}

#if !(defined(WASM_RT_SINGLE_THREAD_UNWIND) && WASM_RT_SINGLE_THREAD_UNWIND)
WASM_RT_UNWIND_TARGET* wasm_rt_get_unwind_target(void) {
  return exception_state()->unwind_target;
}

void wasm_rt_set_unwind_target(WASM_RT_UNWIND_TARGET* target) {
  exception_state()->unwind_target = target;
}
#endif

wasm_rt_tag_t wasm_rt_exception_tag(void) {
  return exception_state()->tag;
}

uint32_t wasm_rt_exception_size(void) {
  return exception_state()->size;
}

void* wasm_rt_exception(void) {
  return exception_state()->values;
}

// Include table operations for exnref
#define WASM_RT_TABLE_OPS_EXNREF
#include "wasm-rt-impl-tableops.inc"
#undef WASM_RT_TABLE_OPS_EXNREF
