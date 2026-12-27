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

#include <assert.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
#else
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>
#if defined(__APPLE__)
#include <mach/mach_time.h>
#include <os/os_sync_wait_on_address.h>
#elif defined(__linux__)
#include <linux/futex.h>
#include <sys/syscall.h>
#endif
#endif

#ifdef WASM_RT_GROW_FAILED_HANDLER
extern void WASM_RT_GROW_FAILED_HANDLER();
#endif

#define PTHREAD_MEMORY_LOCK_VAR_INIT(name)      \
  if (pthread_mutex_init(&(name), NULL) != 0) { \
    fprintf(stderr, "Lock init failed\n");      \
    abort();                                    \
  }
#define PTHREAD_MEMORY_LOCK_AQUIRE(name)      \
  if (pthread_mutex_lock(&(name)) != 0) {     \
    fprintf(stderr, "Lock acquire failed\n"); \
    abort();                                  \
  }
#define PTHREAD_MEMORY_LOCK_RELEASE(name)     \
  if (pthread_mutex_unlock(&(name)) != 0) {   \
    fprintf(stderr, "Lock release failed\n"); \
    abort();                                  \
  }

#define WIN_MEMORY_LOCK_VAR_INIT(name) InitializeCriticalSection(&(name))
#define WIN_MEMORY_LOCK_AQUIRE(name) EnterCriticalSection(&(name))
#define WIN_MEMORY_LOCK_RELEASE(name) LeaveCriticalSection(&(name))

static bool u64_mult_overflow(uint64_t a, uint64_t b, uint64_t* result) {
  uint64_t x = a * b;
  *result = x;
  if (a != 0 && x / a != b) {
    // overflow
    return true;
  }
  return false;
}

#if WASM_RT_USE_MMAP

#ifdef _WIN32
static void* os_mmap(size_t size) {
  void* ret = VirtualAlloc(NULL, size, MEM_RESERVE, PAGE_NOACCESS);
  return ret;
}

static void* os_mmap_shared(size_t size) {
  return os_mmap(size);
}

static int os_munmap(void* addr, size_t size) {
  // Windows can only unmap the whole mapping
  (void)size; /* unused */
  BOOL succeeded = VirtualFree(addr, 0, MEM_RELEASE);
  return succeeded ? 0 : -1;
}

static int os_mprotect(void* addr, size_t size) {
  if (size == 0) {
    return 0;
  }
  void* ret = VirtualAlloc(addr, size, MEM_COMMIT, PAGE_READWRITE);
  if (ret == addr) {
    return 0;
  }
  VirtualFree(addr, 0, MEM_RELEASE);
  return -1;
}

static void os_print_last_error(const char* msg) {
  DWORD errorMessageID = GetLastError();
  if (errorMessageID != 0) {
    LPSTR messageBuffer = 0;
    // The api creates the buffer that holds the message
    size_t size = FormatMessageA(
        FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM |
            FORMAT_MESSAGE_IGNORE_INSERTS,
        NULL, errorMessageID, MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT),
        (LPSTR)&messageBuffer, 0, NULL);
    (void)size;
    printf("%s. %s\n", msg, messageBuffer);
    LocalFree(messageBuffer);
  } else {
    printf("%s. No error code.\n", msg);
  }
}

#else /* !_WIN32 */

static void* os_mmap(size_t size) {
  int map_prot = PROT_NONE;
  int map_flags = MAP_ANONYMOUS | MAP_PRIVATE;
  uint8_t* addr = mmap(NULL, size, map_prot, map_flags, -1, 0);
  if (addr == MAP_FAILED)
    return NULL;
  return addr;
}

// At a multiple of 2 MiB, so that the OS can put the memory on large pages.
static void* os_mmap_shared(size_t size) {
  const size_t alignment = (size_t)2 << 20;
  int map_prot = PROT_NONE;
  int map_flags = MAP_ANONYMOUS | MAP_SHARED;
  if (size > SIZE_MAX - alignment)
    return NULL;
  uint8_t* got = mmap(NULL, size + alignment, map_prot, map_flags, -1, 0);
  if (got == MAP_FAILED)
    return NULL;
  size_t before = -(uintptr_t)got & (alignment - 1);
  if (before)
    munmap(got, before);
  munmap(got + before + size, alignment - before);
  return got + before;
}

static int os_munmap(void* addr, size_t size) {
  return munmap(addr, size);
}

static int os_mprotect(void* addr, size_t size) {
  if (size == 0) {
    return 0;
  }
  return mprotect(addr, size, PROT_READ | PROT_WRITE);
}

static void os_print_last_error(const char* msg) {
  perror(msg);
}

#endif /* _WIN32 */

static uint64_t round_up_to_os_page_size(uint64_t size) {
  // page size should be initialized
  assert(g_native_page_size);
  // Keep an explicit check that isn't removed from the release builds
  if (!g_native_page_size) {
    return 0;
  }
  uint64_t remainder = size % g_native_page_size;
  if (remainder != 0) {
    uint64_t increment = g_native_page_size - remainder;
    uint64_t new_size = size + increment;
    if (new_size < size) {
      // overflow. Return 0 on error
      return 0;
    }
    size = new_size;
  }
  return size;
}

// Only used for memory32. Returns the virtual memory reservation size including
// guard pages.
static uint64_t get_mmap_size_for_memory32(uint64_t max_pages,
                                           uint32_t page_size) {
  bool is_default32 = page_size == WASM_DEFAULT_PAGE_SIZE;
#if WASM_RT_MEMCHECK_GUARD_PAGES
  if (is_default32) {
    /* Reserve 8GiB. */
    const uint64_t max_size = 0x200000000ul;
    return max_size;
  }
#endif

  uint64_t max_size = page_size;
  if (max_pages != 0) {
    if (u64_mult_overflow(max_pages, page_size, &max_size)) {
      return 0;
    }
  } else if (is_default32) {
    /* Reserve 4GiB. */
    max_size = 0x100000000ul;
  }
  return round_up_to_os_page_size(max_size);
}

uint8_t* wasm_rt_global_memory_base = NULL;

#ifndef WASM_RT_MEM64_VIRTUAL_SIZE
#define WASM_RT_MEM64_VIRTUAL_SIZE (16ULL * 1024ULL * 1024ULL * 1024ULL)
#endif

static uint64_t get_mmap_size_for_shared_memory64(uint64_t initial_bytes,
                                                  uint64_t max_pages,
                                                  uint32_t page_size) {
  const uint64_t kMaxReserve = WASM_RT_MEM64_VIRTUAL_SIZE;
  // Always reserve >=64 MiB of trailing PROT_NONE guard space so memory64
  // constant-offset bounds checks can collapse to a single check
  // with hardware guard-page enforcement for [size, reserve + 64 MiB).
  const uint64_t kGuardBytes = 64ULL * 1024ULL * 1024ULL;
#if defined(WASM_RT_MEM64_VIRTUAL_GUARD) && WASM_RT_MEM64_VIRTUAL_GUARD && \
    WASM_RT_MEMCHECK_GUARD_PAGES
  if (initial_bytes > kMaxReserve) {
    return 0;
  }
  (void)max_pages;
  (void)page_size;
  return round_up_to_os_page_size(kMaxReserve + kGuardBytes);
#else
  uint64_t reserve = initial_bytes;
  if (max_pages != 0) {
    uint64_t max_bytes = 0;
    if (!u64_mult_overflow(max_pages, page_size, &max_bytes)) {
      reserve = max_bytes;
    } else {
      reserve = kMaxReserve;
    }
  }
  if (reserve > kMaxReserve) {
    reserve = (initial_bytes > kMaxReserve) ? initial_bytes : kMaxReserve;
  }
  if (reserve < page_size) {
    reserve = page_size;
  }
  if (reserve < initial_bytes) {
    reserve = initial_bytes;
  }
  return round_up_to_os_page_size(reserve + kGuardBytes);
#endif
}

#endif /* WASM_RT_USE_MMAP */

// On 32-bit hosts a byte length can exceed SIZE_MAX, which calloc and realloc
// would silently truncate.
static bool u64_fits_size_t(uint64_t size) {
  return size <= SIZE_MAX;
}

// Include operations for memory
#define WASM_RT_MEM_OPS
#include "wasm-rt-mem-impl-helper.inc"
#undef WASM_RT_MEM_OPS

// Include operations for shared memory
#define WASM_RT_MEM_OPS_SHARED
#include "wasm-rt-mem-impl-helper.inc"
#undef WASM_RT_MEM_OPS_SHARED

#undef C11_MEMORY_LOCK_VAR_INIT
#undef C11_MEMORY_LOCK_AQUIRE
#undef C11_MEMORY_LOCK_RELEASE
#undef PTHREAD_MEMORY_LOCK_VAR_INIT
#undef PTHREAD_MEMORY_LOCK_AQUIRE
#undef PTHREAD_MEMORY_LOCK_RELEASE
#undef WIN_MEMORY_LOCK_VAR_INIT
#undef WIN_MEMORY_LOCK_AQUIRE
#undef WIN_MEMORY_LOCK_RELEASE

#ifdef WASM_RT_C11_AVAILABLE
#include <stdatomic.h>

static uint64_t wasm_rt_now_ns(void) {
#if defined(__APPLE__)
  static mach_timebase_info_data_t tb = {0, 0};
  if (tb.denom == 0) {
    mach_timebase_info(&tb);
  }
  return (uint64_t)((__uint128_t)mach_absolute_time() * tb.numer / tb.denom);
#elif !defined(_WIN32)
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
#else
  return 0;
#endif
}

static inline void wasm_rt_cpu_relax(void) {
#if defined(__aarch64__) || defined(__arm64__)
  __asm__ __volatile__("yield" ::: "memory");
#elif defined(__x86_64__) || defined(__i386__)
  __asm__ __volatile__("pause" ::: "memory");
#endif
}

static wasm_rt_det_atomic_wait32_fn s_det_atomic_wait32 = NULL;
static wasm_rt_det_atomic_wait64_fn s_det_atomic_wait64 = NULL;
static wasm_rt_det_atomic_notify_fn s_det_atomic_notify = NULL;

void wasm_rt_set_det_atomic_hooks(wasm_rt_det_atomic_wait32_fn wait32_fn,
                                  wasm_rt_det_atomic_wait64_fn wait64_fn,
                                  wasm_rt_det_atomic_notify_fn notify_fn) {
  s_det_atomic_wait32 = wait32_fn;
  s_det_atomic_wait64 = wait64_fn;
  s_det_atomic_notify = notify_fn;
}

uint32_t wasm_rt_atomic_wait32(wasm_rt_shared_memory_t* memory,
                               uint64_t addr,
                               uint32_t expected,
                               int64_t timeout_ns) {
  if (!memory || !memory->data || addr > memory->size ||
      memory->size - addr < sizeof(uint32_t)) {
    wasm_rt_trap(WASM_RT_TRAP_OOB);
  }
  if ((addr & 3ULL) != 0) {
    wasm_rt_trap(WASM_RT_TRAP_UNALIGNED);
  }
  if (__builtin_expect(s_det_atomic_wait32 != NULL, 0)) {
    return s_det_atomic_wait32(memory, addr, expected, timeout_ns);
  }
  _Atomic uint32_t* ptr = (_Atomic uint32_t*)((uint8_t*)memory->data + addr);
  if (atomic_load_explicit(ptr, memory_order_acquire) != expected) {
    return 1; /* not-equal */
  }
  if (timeout_ns == 0) {
    return 2; /* timed-out */
  }
#if defined(__APPLE__) || defined(__linux__)
  // Adaptive short spin before entering OS kernel sleep so fast cross-vCPU
  // handoffs (IPIs, uncontended futexes, latches) complete in ~100 ns instead
  // of a ~10 us OS sleep/wake, without burning cores on long contended waits
  // (e.g. Postgres LWLock / WAL fsync sleeps). Cap default spin to ~2 us
  // (~64 pause loops before checking clock); overrideable via REKERNEL_WAIT_SPIN_NS.
  static uint64_t s_spin_ns = UINT64_MAX;
  if (__builtin_expect(s_spin_ns == UINT64_MAX, 0)) {
    const char* env_spin = getenv("REKERNEL_WAIT_SPIN_NS");
    if (env_spin && env_spin[0] != '\0') {
      s_spin_ns = (uint64_t)strtoull(env_spin, NULL, 10);
    } else {
      s_spin_ns = 2000ULL;
    }
  }
  uint64_t t_start = 0;
  uint64_t deadline = 0;
  uint64_t spin_until = 0;
  if (s_spin_ns > 0) {
    for (unsigned iter = 0; iter < 512u; iter++) {
      if (atomic_load_explicit(ptr, memory_order_acquire) != expected) {
        return 1; /* not-equal (woken during spin) */
      }
      if ((iter & 63u) == 63u) {
        uint64_t now = wasm_rt_now_ns();
        if (t_start == 0) {
          t_start = now;
          deadline = (timeout_ns > 0) ? (t_start + (uint64_t)timeout_ns) : 0;
          spin_until = t_start + s_spin_ns;
          if (timeout_ns > 0 && deadline < spin_until) {
            spin_until = deadline;
          }
        }
        if (timeout_ns > 0 && now >= deadline) {
          return 2; /* timed-out */
        }
        if (now >= spin_until) {
          break;
        }
      }
      wasm_rt_cpu_relax();
    }
  }
  if (timeout_ns > 0 && deadline == 0) {
    deadline = wasm_rt_now_ns() + (uint64_t)timeout_ns;
  }
#endif
#if defined(__APPLE__)
  for (;;) {
    int rc;
    if (timeout_ns < 0) {
      rc = os_sync_wait_on_address((void*)ptr, expected, sizeof(uint32_t),
                                   OS_SYNC_WAIT_ON_ADDRESS_SHARED);
    } else {
      uint64_t now = wasm_rt_now_ns();
      if (now >= deadline) {
        return 2;
      }
      rc = os_sync_wait_on_address_with_timeout(
          (void*)ptr, expected, sizeof(uint32_t),
          OS_SYNC_WAIT_ON_ADDRESS_SHARED, OS_CLOCK_MACH_ABSOLUTE_TIME,
          deadline - now);
    }
    if (rc >= 0) {
      return 0; /* ok */
    }
    if (errno == ETIMEDOUT) {
      return 2;
    }
    if (errno == EINTR) {
      if (atomic_load_explicit(ptr, memory_order_acquire) != expected) {
        return 0;
      }
      continue;
    }
    return (atomic_load_explicit(ptr, memory_order_acquire) != expected) ? 1 : 0;
  }
#elif defined(__linux__)
  for (;;) {
    struct timespec ts;
    struct timespec* tsp = NULL;
    if (timeout_ns > 0) {
      uint64_t now = wasm_rt_now_ns();
      if (now >= deadline) {
        return 2;
      }
      uint64_t rem = deadline - now;
      ts.tv_sec = (time_t)(rem / 1000000000ULL);
      ts.tv_nsec = (long)(rem % 1000000000ULL);
      tsp = &ts;
    }
    long rc = syscall(SYS_futex, (uint32_t*)ptr, FUTEX_WAIT, expected, tsp,
                      NULL, 0);
    if (rc == 0) {
      return 0;
    }
    if (errno == EAGAIN) {
      return 1;
    }
    if (errno == ETIMEDOUT) {
      return 2;
    }
    if (errno == EINTR) {
      continue;
    }
    return 0;
  }
#else
  (void)timeout_ns;
  return 2;
#endif
}

uint32_t wasm_rt_atomic_wait64(wasm_rt_shared_memory_t* memory,
                               uint64_t addr,
                               uint64_t expected,
                               int64_t timeout_ns) {
  if (!memory || !memory->data || addr > memory->size ||
      memory->size - addr < sizeof(uint64_t)) {
    wasm_rt_trap(WASM_RT_TRAP_OOB);
  }
  if ((addr & 7ULL) != 0) {
    wasm_rt_trap(WASM_RT_TRAP_UNALIGNED);
  }
  if (__builtin_expect(s_det_atomic_wait64 != NULL, 0)) {
    return s_det_atomic_wait64(memory, addr, expected, timeout_ns);
  }
  _Atomic volatile uint64_t* ptr =
      (_Atomic volatile uint64_t*)(memory->data + addr);
  if (atomic_load(ptr) != expected) {
    return 1; /* not-equal */
  }
  if (timeout_ns == 0) {
    return 2; /* timed-out */
  }
#if defined(__APPLE__)
  uint64_t deadline = (timeout_ns > 0) ? (wasm_rt_now_ns() + (uint64_t)timeout_ns) : 0;
  uint32_t expected_lo = (uint32_t)expected;
  for (;;) {
    if (atomic_load(ptr) != expected) {
      return 1;
    }
    int rc;
    if (timeout_ns < 0) {
      rc = os_sync_wait_on_address((void*)ptr, expected_lo, sizeof(uint32_t),
                                   OS_SYNC_WAIT_ON_ADDRESS_SHARED);
    } else {
      uint64_t now = wasm_rt_now_ns();
      if (now >= deadline) {
        return 2;
      }
      rc = os_sync_wait_on_address_with_timeout(
          (void*)ptr, expected_lo, sizeof(uint32_t),
          OS_SYNC_WAIT_ON_ADDRESS_SHARED, OS_CLOCK_MACH_ABSOLUTE_TIME,
          deadline - now);
    }
    if (rc >= 0) {
      return 0;
    }
    if (errno == ETIMEDOUT) {
      return 2;
    }
    if (errno == EINTR) {
      if (atomic_load(ptr) != expected) {
        return 0;
      }
      continue;
    }
    if (atomic_load(ptr) != expected) {
      return 1;
    }
    return 0;
  }
#elif defined(__linux__)
  uint64_t deadline = (timeout_ns > 0) ? (wasm_rt_now_ns() + (uint64_t)timeout_ns) : 0;
  uint32_t expected_lo = (uint32_t)expected;
  for (;;) {
    if (atomic_load(ptr) != expected) {
      return 1;
    }
    struct timespec ts;
    struct timespec* tsp = NULL;
    if (timeout_ns > 0) {
      uint64_t now = wasm_rt_now_ns();
      if (now >= deadline) {
        return 2;
      }
      uint64_t rem = deadline - now;
      ts.tv_sec = (time_t)(rem / 1000000000ULL);
      ts.tv_nsec = (long)(rem % 1000000000ULL);
      tsp = &ts;
    }
    long rc = syscall(SYS_futex, (uint32_t*)ptr, FUTEX_WAIT, expected_lo, tsp,
                      NULL, 0);
    if (rc == 0) {
      return 0;
    }
    if (errno == EAGAIN) {
      if (atomic_load(ptr) != expected) {
        return 1;
      }
      continue;
    }
    if (errno == ETIMEDOUT) {
      return 2;
    }
    if (errno == EINTR) {
      continue;
    }
    return 0;
  }
#else
  (void)timeout_ns;
  return 2;
#endif
}

uint32_t wasm_rt_atomic_notify(wasm_rt_shared_memory_t* memory,
                               uint64_t addr,
                               uint32_t count) {
  if (!memory || !memory->data || addr > memory->size ||
      memory->size - addr < sizeof(uint32_t)) {
    wasm_rt_trap(WASM_RT_TRAP_OOB);
  }
  if ((addr & 3ULL) != 0) {
    wasm_rt_trap(WASM_RT_TRAP_UNALIGNED);
  }
  if (__builtin_expect(s_det_atomic_notify != NULL, 0)) {
    return s_det_atomic_notify(memory, addr, count);
  }
  if (count == 0) {
    return 0;
  }
  void* ptr = (void*)(memory->data + addr);
#if defined(__APPLE__)
  if (count <= 64) {
    uint32_t woken = 0;
    for (uint32_t i = 0; i < count; ++i) {
      int rc = os_sync_wake_by_address_any(ptr, sizeof(uint32_t),
                                           OS_SYNC_WAKE_BY_ADDRESS_SHARED);
      if (rc == 0) {
        woken++;
      } else {
        break;
      }
    }
    return woken;
  }
  int rc = os_sync_wake_by_address_all(ptr, sizeof(uint32_t),
                                       OS_SYNC_WAKE_BY_ADDRESS_SHARED);
  return (rc == 0) ? count : 0;
#elif defined(__linux__)
  int n = (count > (uint32_t)INT_MAX) ? INT_MAX : (int)count;
  long rc = syscall(SYS_futex, (uint32_t*)ptr, FUTEX_WAKE, n, NULL, NULL, 0);
  return (rc > 0) ? (uint32_t)rc : 0;
#else
  return 0;
#endif
}

static void copy_nonzero_pages(uint8_t* dst, const uint8_t* src, uint64_t len, size_t page_size) {
  for (uint64_t off = 0; off < len; off += page_size) {
    uint64_t chunk = (len - off < page_size) ? (len - off) : page_size;
    const uint64_t* words = (const uint64_t*)(src + off);
    size_t nwords = (size_t)(chunk / sizeof(uint64_t));
    bool nonzero = false;
    for (size_t w = 0; w < nwords; ++w) {
      if (words[w] != 0) {
        nonzero = true;
        break;
      }
    }
    if (!nonzero) {
      for (size_t b = nwords * sizeof(uint64_t); b < (size_t)chunk; ++b) {
        if (src[off + b] != 0) {
          nonzero = true;
          break;
        }
      }
    }
    if (nonzero) {
      memcpy(dst + off, src + off, (size_t)chunk);
    }
  }
}

static bool page_is_nonzero(const uint8_t* p, uint64_t len) {
  uint64_t b = 0;
  for (; b + 8 <= len; b += 8) {
    uint64_t v = 0;
    memcpy(&v, p + b, sizeof(v));
    if (v != 0) {
      return true;
    }
  }
  for (; b < len; b++) {
    if (p[b] != 0) {
      return true;
    }
  }
  return false;
}

static uint8_t* save_nonzero_pages_sparse(const uint8_t* src,
                                          uint64_t bytes,
                                          uint64_t page_size,
                                          uint8_t** out_saved,
                                          uint64_t* out_nr_pages) {
  uint8_t* saved = (uint8_t*)mmap(NULL, (size_t)bytes, PROT_READ | PROT_WRITE,
                                  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (saved == MAP_FAILED) {
    return NULL;
  }
  *out_saved = saved;
  uint64_t nr_pages = (bytes + page_size - 1) / page_size;
  *out_nr_pages = nr_pages;

  uint8_t* vec = (uint8_t*)calloc((size_t)nr_pages, 1);
  if (vec) {
#if defined(__APPLE__)
    int mc = mincore((void*)src, (size_t)bytes, (char*)vec);
#else
    int mc = mincore((void*)src, (size_t)bytes, vec);
#endif
    if (mc == 0) {
      for (uint64_t i = 0; i < nr_pages; i++) {
        if ((vec[i] & 1) == 0) {
          vec[i] = 0;
          continue;
        }
        uint64_t off = i * page_size;
        uint64_t chunk = (bytes - off < page_size) ? (bytes - off) : page_size;
        if (page_is_nonzero(src + off, chunk)) {
          memcpy(saved + off, src + off, (size_t)chunk);
          vec[i] = 2;
        } else {
          vec[i] = 0;
        }
      }
      return vec;
    }
    free(vec);
  }
  copy_nonzero_pages(saved, src, bytes, page_size);
  return NULL;
}

static void restore_nonzero_pages_sparse(uint8_t* dst,
                                         const uint8_t* saved,
                                         uint64_t bytes,
                                         uint64_t page_size,
                                         const uint8_t* vec,
                                         uint64_t nr_pages) {
  if (vec) {
    for (uint64_t i = 0; i < nr_pages; i++) {
      if (vec[i] != 2) {
        continue;
      }
      uint64_t off = i * page_size;
      uint64_t chunk = (bytes - off < page_size) ? (bytes - off) : page_size;
      memcpy(dst + off, saved + off, (size_t)chunk);
    }
  } else {
    copy_nonzero_pages(dst, saved, bytes, page_size);
  }
}

int wasm_rt_configure_cow_region_shared(wasm_rt_shared_memory_t* memory,
                                        uint64_t cow_offset,
                                        uint64_t cow_size) {
#if WASM_RT_USE_MMAP && !defined(_WIN32)
  if (!memory || !memory->data || cow_size == 0) {
    return -1;
  }
  if (cow_offset > memory->size || cow_size > memory->size - cow_offset) {
    return -1;
  }
  if (!g_native_page_size || (cow_offset % g_native_page_size) != 0 ||
      (cow_size % g_native_page_size) != 0) {
    return -1;
  }
  uint8_t* base = (uint8_t*)memory->data;
#if defined(__APPLE__)
  /* On macOS XNU, splitting a materialized MAP_SHARED VM object via MAP_FIXED
   * breaks cross-process ulock/os_sync_wait_on_address key matching across
   * fork(). Re-map the shared prefix/suffix as fresh unsplit MAP_SHARED
   * entries alongside the MAP_PRIVATE COW middle region.
   * Only touch guest RAM [0, ram_bytes) so any DAX file mappings at >= 4 GiB
   * and the PROT_NONE gap between RAM and DAX remain untouched. */
  const uint64_t ram_bytes =
      (memory->ram_size != 0 && memory->ram_size <= memory->size)
          ? memory->ram_size
          : memory->size;
  if (cow_offset > ram_bytes || cow_size > ram_bytes - cow_offset) {
    return -1;
  }
  const uint64_t total = round_up_to_os_page_size(ram_bytes);
  if (total == 0 || !u64_fits_size_t(total)) {
    return -1;
  }
  uint8_t* saved = NULL;
  uint64_t nr_pages = 0;
  uint8_t* vec = save_nonzero_pages_sparse(base, ram_bytes, g_native_page_size,
                                           &saved, &nr_pages);
  if (!saved) {
    return -1;
  }
  if (cow_offset > 0) {
    if (mmap(base, (size_t)cow_offset, PROT_READ | PROT_WRITE,
             MAP_SHARED | MAP_ANONYMOUS | MAP_FIXED, -1, 0) != (void*)base) {
      free(vec);
      munmap(saved, (size_t)ram_bytes);
      return -1;
    }
  }
  if (mmap(base + cow_offset, (size_t)cow_size, PROT_READ | PROT_WRITE,
           MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0) !=
      (void*)(base + cow_offset)) {
    free(vec);
    munmap(saved, (size_t)ram_bytes);
    return -1;
  }
  const uint64_t tail_off = cow_offset + cow_size;
  if (tail_off < total) {
    if (mmap(base + tail_off, (size_t)(total - tail_off), PROT_READ | PROT_WRITE,
             MAP_SHARED | MAP_ANONYMOUS | MAP_FIXED, -1, 0) !=
        (void*)(base + tail_off)) {
      free(vec);
      munmap(saved, (size_t)ram_bytes);
      return -1;
    }
  }
  restore_nonzero_pages_sparse(base, saved, ram_bytes, g_native_page_size, vec,
                               nr_pages);
  free(vec);
  munmap(saved, (size_t)ram_bytes);
  return 0;
#else
  uint8_t* target = base + cow_offset;
  uint8_t* saved = NULL;
  uint64_t nr_pages = 0;
  uint8_t* vec = save_nonzero_pages_sparse(target, cow_size, g_native_page_size,
                                           &saved, &nr_pages);
  if (!saved) {
    return -1;
  }
  void* mapped = mmap(target, (size_t)cow_size, PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
  if (mapped != (void*)target) {
    free(vec);
    munmap(saved, (size_t)cow_size);
    return -1;
  }
  restore_nonzero_pages_sparse(target, saved, cow_size, g_native_page_size, vec,
                               nr_pages);
  free(vec);
  munmap(saved, (size_t)cow_size);
  return 0;
#endif
#else
  (void)memory;
  (void)cow_offset;
  (void)cow_size;
  return -1;
#endif
}

int wasm_rt_map_dax_shared(wasm_rt_shared_memory_t* memory,
                           uint64_t phys_base,
                           uint64_t map_len,
                           uint64_t window_len,
                           int fd,
                           int ro) {
#if WASM_RT_USE_MMAP && !defined(_WIN32)
  if (!memory || !memory->data || !memory->is64 || memory->mmap_size == 0) {
    return -1;
  }
  if (map_len == 0 || map_len > window_len) {
    return -1;
  }
  if (phys_base < memory->ram_size || phys_base > memory->mmap_size ||
      window_len > memory->mmap_size - phys_base) {
    return -1;
  }
  if (!g_native_page_size || (phys_base % g_native_page_size) != 0 ||
      (map_len % g_native_page_size) != 0) {
    return -1;
  }
  uint8_t* target = (uint8_t*)memory->data + phys_base;
  int prot = PROT_READ | (ro ? 0 : PROT_WRITE);
  void* mapped = mmap(target, (size_t)map_len, prot, MAP_SHARED | MAP_FIXED, fd, 0);
  if (mapped != (void*)target) {
    return -1;
  }
  uint64_t end = phys_base + window_len;
  if (end > memory->size) {
    memory->size = end;
    memory->pages = end / memory->page_size;
  }
  return 0;
#else
  (void)memory;
  (void)phys_base;
  (void)map_len;
  (void)window_len;
  (void)fd;
  (void)ro;
  return -1;
#endif
}
#endif /* WASM_RT_C11_AVAILABLE */
