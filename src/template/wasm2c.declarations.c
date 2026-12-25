// We can only use Segue for this module if it uses a single unshared,
// default-page 32-bit memory, or a single (unshared or shared) default-page
// 64-bit memory when WASM_RT_SEGUE_FREE_SEGMENT is enabled.
#if WASM_RT_USE_SEGUE &&                                             \
    (IS_SINGLE_UNSHARED_DEFAULT32_MEMORY ||                          \
     ((IS_SINGLE_UNSHARED_MEMORY64 || IS_SINGLE_SHARED_MEMORY64) &&  \
      WASM_RT_SEGUE_FREE_SEGMENT))
#define WASM_RT_USE_SEGUE_FOR_THIS_MODULE 1
#else
#define WASM_RT_USE_SEGUE_FOR_THIS_MODULE 0
#endif

#ifndef WASM_RT_USE_LOCAL_MEMORY_BASE_SIZE
#define WASM_RT_USE_LOCAL_MEMORY_BASE_SIZE 1
#endif

#if WASM_RT_USE_LOCAL_MEMORY_BASE_SIZE &&                         \
    ((WASM_RT_USE_MMAP && IS_SINGLE_UNSHARED_DEFAULT32_MEMORY) || \
     IS_SINGLE_UNSHARED_MEMORY64 || IS_SINGLE_SHARED_MEMORY64)
#define WASM_RT_USE_LOCAL_MEMORY_BASE_SIZE_FOR_THIS_MODULE 1
#else
#define WASM_RT_USE_LOCAL_MEMORY_BASE_SIZE_FOR_THIS_MODULE 0
#endif

#if WASM_RT_USE_SEGUE_FOR_THIS_MODULE
// POSIX uses FS for TLS, GS is free
static inline uintptr_t wasm_rt_segue_read_base() {
  if (wasm_rt_fsgsbase_inst_supported) {
    return (uintptr_t)__builtin_ia32_rdgsbase64();
  } else {
    return (uintptr_t)wasm_rt_syscall_get_segue_base();
  }
}
static inline void wasm_rt_segue_write_base(uintptr_t base) {
#if WASM_RT_SEGUE_FREE_SEGMENT
  if (wasm_rt_last_segment_val == base) {
    return;
  }

  wasm_rt_last_segment_val = base;
#endif

  if (wasm_rt_fsgsbase_inst_supported) {
    __builtin_ia32_wrgsbase64(base);
  } else {
    wasm_rt_syscall_set_segue_base((void*)base);
  }
}
#define MEM_ADDR_MEMOP(mem, addr) ((uint8_t __seg_gs*)(uintptr_t)addr)
#elif WASM_RT_USE_LOCAL_MEMORY_BASE_SIZE_FOR_THIS_MODULE
#define MEM_ADDR_MEMOP(mem, addr) (&wasm_rt_local_memory_base[(addr)])
#else
#define MEM_ADDR_MEMOP(mem, addr) (&(mem)->data[addr])
#endif

#define TRAP(x) (wasm_rt_trap(WASM_RT_TRAP_##x), 0)

#if WASM_RT_STACK_DEPTH_COUNT
#define FUNC_PROLOGUE                                            \
  if (++wasm_rt_call_stack_depth > WASM_RT_MAX_CALL_STACK_DEPTH) \
    TRAP(EXHAUSTION);

#define FUNC_EPILOGUE --wasm_rt_call_stack_depth
#else
#define FUNC_PROLOGUE

#define FUNC_EPILOGUE
#endif

#define UNREACHABLE TRAP(UNREACHABLE)

#if defined(__clang__) || defined(__GNUC__)
#define W2C_COLD_FUNC __attribute__((noinline, cold))
#elif defined(_MSC_VER)
#define W2C_COLD_FUNC __declspec(noinline)
#else
#define W2C_COLD_FUNC
#endif

W2C_COLD_FUNC static bool func_types_eq_slowpath(
    const wasm_rt_funcref_table_t* table,
    const wasm_rt_func_type_t expected_type,
    uint64_t index) {
  const size_t sha256size = 32;
  if (index >= table->size) {
    // Table index out of bounds. Raise Wasm trap.
    TRAP(CALL_INDIRECT);
    return false;
  }
  const wasm_rt_funcref_t* const func_ref = &table->data[index];
  if (!expected_type || !func_ref->func || !func_ref->func_type ||
      memcmp(expected_type, func_ref->func_type, sha256size) != 0) {
    // Type check failed. Raise Wasm trap.
    TRAP(CALL_INDIRECT);
    return false;
  }
  return true;
}

#define CHECK_CALL_INDIRECT(table, ft, x)                       \
  (LIKELY((x) < table.size && ft == table.data[x].func_type) || \
   func_types_eq_slowpath(&(table), ft, x))

#define DO_CALL_INDIRECT(table, t, x, ...) ((t)table.data[x].func)(__VA_ARGS__)

#define CALL_INDIRECT(table, t, ft, x, ...) \
  (CHECK_CALL_INDIRECT(table, ft, x),       \
   DO_CALL_INDIRECT(table, t, x, __VA_ARGS__))

static inline uint64_t checked_add_u64(uint64_t a, uint64_t b) {
  uint64_t ret;
#if __has_builtin(__builtin_add_overflow)
  if (__builtin_add_overflow(a, b, &ret))
    TRAP(OOB);
#elif defined(_MSC_VER) && defined(_M_X64)
  if (_addcarry_u64(0, a, b, &ret))
    TRAP(OOB);
#else
  ret = a + b;
  if (ret < a)
    TRAP(OOB);
#endif
  return ret;
}

#define RANGE_CHECK(mem, offset, len)            \
  do {                                           \
    uint64_t res = checked_add_u64(offset, len); \
    if (UNLIKELY(res > (mem)->size))             \
      TRAP(OOB);                                 \
  } while (0);

#if defined(WASM_RT_TSAN) && WASM_RT_TSAN
#include <sanitizer/tsan_interface_atomic.h>
#define WASM_RT_DAX_LOAD_U32_SC(p) \
  ((uint32_t)__tsan_atomic32_load((const volatile __tsan_atomic32*)(p), \
                                  __tsan_memory_order_seq_cst))
#define WASM_RT_DAX_STORE_U32_SC(p, v) \
  __tsan_atomic32_store((volatile __tsan_atomic32*)(p), \
                        (__tsan_atomic32)(v), __tsan_memory_order_seq_cst)
#define WASM_RT_DAX_STORE_U32_REL(p, v) \
  __tsan_atomic32_store((volatile __tsan_atomic32*)(p), \
                        (__tsan_atomic32)(v), __tsan_memory_order_release)
#define WASM_RT_DAX_LOAD_U8_ACQ(p) \
  ((uint8_t)__tsan_atomic8_load((const volatile __tsan_atomic8*)(p), \
                                __tsan_memory_order_acquire))
#define WASM_RT_DAX_CAS_U8_ACQ_REL(p, exp_ptr, des) \
  ({ \
    __tsan_atomic8 tsan_e_ = (__tsan_atomic8)(*(exp_ptr)); \
    int tsan_ok_ = __tsan_atomic8_compare_exchange_strong( \
        (volatile __tsan_atomic8*)(p), &tsan_e_, (__tsan_atomic8)(des), \
        __tsan_memory_order_acq_rel, __tsan_memory_order_acquire); \
    *(exp_ptr) = (uint8_t)tsan_e_; \
    tsan_ok_ != 0; \
  })
#define WASM_RT_DAX_FETCH_ADD_U32_ACQ_REL(p, v) \
  ((uint32_t)__tsan_atomic32_fetch_add((volatile __tsan_atomic32*)(p), \
                                       (__tsan_atomic32)(v), \
                                       __tsan_memory_order_acq_rel))

/*
 * Uninstrumented uk*.c bulk memory ops (memory.fill / memory.copy / memory.init):
 * plain Wasm scalar loads/stores in uk*.c are intentionally uninstrumented so
 * Linux's READ_ONCE/WRITE_ONCE and KCSAN-annotated data_race() struct copies
 * (e.g. arch_dup_task_struct, sk_clone) do not trigger false TSan reports.
 * Calling libc memset/memmove/memcpy directly from uk*.c still hits TSan's libc
 * interceptors; use volatile word/byte loops so bulk plain loads/stores match
 * scalar plain loads/stores, while Wasm atomics and DAX quiesce atomics flow
 * through __tsan_atomic* to preserve every synchronization edge for gpl/host
 * and wasm-rt with zero TSan suppressions.
 */
typedef uint64_t __attribute__((aligned(1), may_alias)) wasm_rt_unaligned_u64;

static inline void wasm_rt_bulk_memset(void* dst, int val, size_t n) {
  volatile uint8_t* d = (volatile uint8_t*)dst;
  uint8_t b = (uint8_t)val;
  if (n >= 8) {
    uint64_t w = (uint64_t)b * 0x0101010101010101ULL;
    while (n >= 8) {
      *(volatile wasm_rt_unaligned_u64*)d = w;
      d += 8;
      n -= 8;
    }
  }
  while (n--) {
    *d++ = b;
  }
}

static inline void wasm_rt_bulk_memcpy(void* dst, const void* src, size_t n) {
  volatile uint8_t* d = (volatile uint8_t*)dst;
  const volatile uint8_t* s = (const volatile uint8_t*)src;
  while (n >= 8) {
    *(volatile wasm_rt_unaligned_u64*)d =
        *(const volatile wasm_rt_unaligned_u64*)s;
    d += 8;
    s += 8;
    n -= 8;
  }
  while (n--) {
    *d++ = *s++;
  }
}

static inline void wasm_rt_bulk_memmove(void* dst, const void* src, size_t n) {
  uintptr_t da = (uintptr_t)dst;
  uintptr_t sa = (uintptr_t)src;
  if (da == sa || n == 0) {
    return;
  }
  if (da < sa || da - sa >= n) {
    volatile uint8_t* d = (volatile uint8_t*)dst;
    const volatile uint8_t* s = (const volatile uint8_t*)src;
    if (da > sa || sa - da >= 8) {
      while (n >= 8) {
        *(volatile wasm_rt_unaligned_u64*)d =
            *(const volatile wasm_rt_unaligned_u64*)s;
        d += 8;
        s += 8;
        n -= 8;
      }
    }
    while (n--) {
      *d++ = *s++;
    }
  } else {
    volatile uint8_t* d = (volatile uint8_t*)dst + n;
    const volatile uint8_t* s = (const volatile uint8_t*)src + n;
    if (da - sa >= 8) {
      while (n >= 8) {
        d -= 8;
        s -= 8;
        *(volatile wasm_rt_unaligned_u64*)d =
            *(const volatile wasm_rt_unaligned_u64*)s;
        n -= 8;
      }
    }
    while (n--) {
      *--d = *--s;
    }
  }
}
#else
#define WASM_RT_DAX_LOAD_U32_SC(p) __atomic_load_n((p), __ATOMIC_SEQ_CST)
#define WASM_RT_DAX_STORE_U32_SC(p, v) __atomic_store_n((p), (v), __ATOMIC_SEQ_CST)
#define WASM_RT_DAX_STORE_U32_REL(p, v) __atomic_store_n((p), (v), __ATOMIC_RELEASE)
#define WASM_RT_DAX_LOAD_U8_ACQ(p) __atomic_load_n((p), __ATOMIC_ACQUIRE)
#define WASM_RT_DAX_CAS_U8_ACQ_REL(p, exp_ptr, des) \
  __atomic_compare_exchange_n((p), (exp_ptr), (des), false, __ATOMIC_ACQ_REL, \
                              __ATOMIC_ACQUIRE)
#define WASM_RT_DAX_FETCH_ADD_U32_ACQ_REL(p, v) \
  __atomic_fetch_add((p), (v), __ATOMIC_ACQ_REL)
#define wasm_rt_bulk_memset(dst, val, n) memset((dst), (val), (n))
#define wasm_rt_bulk_memcpy(dst, src, n) wasm_rt_memcpy((dst), (src), (n))
#define wasm_rt_bulk_memmove(dst, src, n) memmove((dst), (src), (n))
#endif

#ifdef WASM_RT_DAX
/*
 * An access past the RAM's end: in the DAX window, fault its pages in (and
 * mark them dirty for a write) through the host; anywhere else, trap. The body
 * holds the per-vCPU DAX reader slot across the state-table check, dirty-list
 * publish, and the subsequent load/store/bulk-memory op, while always exiting
 * the slot before calling dax_fault_cb so host commit/reclaim/discard quiesce
 * barriers never deadlock on fault_lock.
 */
typedef struct {
  uint64_t size;
  uint64_t dax_ram_limit;
  uint64_t dax_total_size;
  uint8_t* dax_state_table;
  size_t dax_state_table_len;
  uint32_t* dax_dirty_list;
  uint32_t* dax_dirty_count;
  uint32_t dax_dirty_cap;
  wasm_rt_dax_fault_cb_t dax_fault_cb;
  void* dax_fault_ctx;
  wasm_rt_dax_quiesce_t* dax_quiesce;
  bool dax_fast_wp_dirty_list;
  bool dax_read_only;
} wasm_rt_dax_view_t;

#define WASM_RT_DAX_VIEW(m)                                            \
  ((wasm_rt_dax_view_t){                                               \
      .size = (m)->size,                                               \
      .dax_ram_limit = (m)->dax_ram_limit,                             \
      .dax_total_size = (m)->dax_total_size,                           \
      .dax_state_table = (m)->dax_state_table,                         \
      .dax_state_table_len = (m)->dax_state_table_len,                 \
      .dax_dirty_list = (m)->dax_dirty_list,                           \
      .dax_dirty_count = (m)->dax_dirty_count,                         \
      .dax_dirty_cap = (m)->dax_dirty_cap,                             \
      .dax_fault_cb = (m)->dax_fault_cb,                               \
      .dax_fault_ctx = (m)->dax_fault_ctx,                             \
      .dax_quiesce = (m)->dax_quiesce,                                 \
      .dax_fast_wp_dirty_list = (m)->dax_fast_wp_dirty_list,           \
      .dax_read_only = (m)->dax_read_only,                             \
  })

static inline void wasm_rt_dax_enter(wasm_rt_dax_quiesce_t* q) {
  if (!q)
    return;
  uint32_t slot = wasm_rt_dax_slot;
  if (UNLIKELY(slot >= WASM_RT_DAX_MAX_SLOTS))
    slot = 0;
  for (;;) {
    WASM_RT_DAX_STORE_U32_SC(&q->slots[slot].active, 1u);
    if (LIKELY(WASM_RT_DAX_LOAD_U32_SC(&q->freeze) == 0u))
      return;
    WASM_RT_DAX_STORE_U32_REL(&q->slots[slot].active, 0u);
    if (q->wait_unfrozen)
      q->wait_unfrozen(q->wait_ctx);
  }
}

static inline void wasm_rt_dax_exit(wasm_rt_dax_quiesce_t* q) {
  if (!q)
    return;
  uint32_t slot = wasm_rt_dax_slot;
  if (UNLIKELY(slot >= WASM_RT_DAX_MAX_SLOTS))
    slot = 0;
  WASM_RT_DAX_STORE_U32_REL(&q->slots[slot].active, 0u);
}

static inline void wasm_rt_dax_guard_cleanup(wasm_rt_dax_quiesce_t** qp) {
  if (*qp)
    wasm_rt_dax_exit(*qp);
}

static inline void wasm_rt_dax_validate_range(const wasm_rt_dax_view_t* v,
                                              uint64_t addr,
                                              uint64_t len,
                                              bool is_write) {
  if (UNLIKELY(!v->dax_state_table))
    TRAP(OOB);
  if (len == 0) {
    if (UNLIKELY(addr > v->dax_total_size))
      TRAP(OOB);
    return;
  }
  if (UNLIKELY(len > v->dax_total_size || addr > v->dax_total_size - len))
    TRAP(OOB);
  if (UNLIKELY(addr < v->dax_ram_limit))
    TRAP(OOB);
  if (UNLIKELY(is_write && v->dax_read_only))
    TRAP(OOB);
  uint64_t dax_off = addr - v->dax_ram_limit;
  uint64_t last_pfn = (dax_off + len - 1) >> 12;
  if (UNLIKELY(last_pfn >= (uint64_t)v->dax_state_table_len))
    TRAP(OOB);
}

static inline bool wasm_rt_dax_check_locked(const wasm_rt_dax_view_t* v,
                                            uint64_t addr,
                                            uint64_t len,
                                            bool is_write,
                                            uint64_t* fault_off_out,
                                            uint32_t* fault_sz_out) {
  uint64_t dax_off = addr - v->dax_ram_limit;
  uint64_t first_pfn = dax_off >> 12;
  uint64_t last_pfn = (dax_off + len - 1) >> 12;
  for (uint64_t pfn = first_pfn; pfn <= last_pfn; pfn++) {
    uint8_t st = WASM_RT_DAX_LOAD_U8_ACQ(&v->dax_state_table[pfn]);
    if (UNLIKELY(st == 0)) {
      uint64_t foff = pfn << 12;
      uint64_t rem = (dax_off + len) - foff;
      *fault_off_out = foff;
      *fault_sz_out = rem > 65536u ? 65536u : (uint32_t)rem;
      return false;
    }
    if (is_write && st == 1) {
      if (v->dax_fast_wp_dirty_list) {
        uint8_t expected = 1;
        if (WASM_RT_DAX_CAS_U8_ACQ_REL(&v->dax_state_table[pfn], &expected,
                                       2)) {
          uint32_t idx =
              WASM_RT_DAX_FETCH_ADD_U32_ACQ_REL(v->dax_dirty_count, 1u);
          if (idx < v->dax_dirty_cap)
            v->dax_dirty_list[idx] = (uint32_t)pfn;
        } else if (UNLIKELY(expected != 2)) {
          /* Reclaim or discard transitioned this page to 0 concurrently. */
          uint64_t foff = pfn << 12;
          uint64_t rem = (dax_off + len) - foff;
          *fault_off_out = foff;
          *fault_sz_out = rem > 65536u ? 65536u : (uint32_t)rem;
          return false;
        }
      } else {
        *fault_off_out = pfn << 12;
        *fault_sz_out = 4096u;
        return false;
      }
    }
  }
  return true;
}

static inline void wasm_rt_dax_invoke_fault(const wasm_rt_dax_view_t* v,
                                            uint64_t foff,
                                            uint32_t fsz,
                                            bool is_write,
                                            uint32_t* stale_retries) {
  if (UNLIKELY(!v->dax_fault_cb))
    TRAP(OOB);
  v->dax_fault_cb(v->dax_fault_ctx, foff, fsz, is_write);
  uint8_t st =
      WASM_RT_DAX_LOAD_U8_ACQ(&v->dax_state_table[foff >> 12]);
  if (UNLIKELY(st == 0 || (is_write && !v->dax_fast_wp_dirty_list && st != 2))) {
    if (++(*stale_retries) > 64u)
      TRAP(OOB);
  } else {
    *stale_retries = 0;
  }
}

static __attribute__((noinline, cold)) wasm_rt_dax_quiesce_t*
wasm_rt_dax_enter1(wasm_rt_dax_view_t v,
                   uint64_t addr,
                   uint64_t len,
                   bool is_write) {
  wasm_rt_dax_validate_range(&v, addr, len, is_write);
  if (len == 0)
    return NULL;
  uint32_t stale_retries = 0;
  for (;;) {
    uint64_t foff = 0;
    uint32_t fsz = 0;
    wasm_rt_dax_enter(v.dax_quiesce);
    if (LIKELY(wasm_rt_dax_check_locked(&v, addr, len, is_write, &foff, &fsz)))
      return v.dax_quiesce;
    wasm_rt_dax_exit(v.dax_quiesce);
    wasm_rt_dax_invoke_fault(&v, foff, fsz, is_write, &stale_retries);
  }
}

static __attribute__((noinline, cold)) wasm_rt_dax_quiesce_t*
wasm_rt_dax_enter2(wasm_rt_dax_view_t dst,
                   uint64_t dst_addr,
                   wasm_rt_dax_view_t src,
                   uint64_t src_addr,
                   uint64_t len) {
  bool dst_in_ram = (len <= dst.size && dst_addr <= dst.size - len);
  bool src_in_ram = (len <= src.size && src_addr <= src.size - len);
  if (!dst_in_ram)
    wasm_rt_dax_validate_range(&dst, dst_addr, len, true);
  if (!src_in_ram)
    wasm_rt_dax_validate_range(&src, src_addr, len, false);
  if (len == 0 || (dst_in_ram && src_in_ram))
    return NULL;
  wasm_rt_dax_quiesce_t* q =
      (!dst_in_ram && dst.dax_quiesce)
          ? dst.dax_quiesce
          : (!src_in_ram ? src.dax_quiesce : NULL);
  uint32_t dst_stale = 0;
  uint32_t src_stale = 0;
  for (;;) {
    uint64_t foff = 0;
    uint32_t fsz = 0;
    wasm_rt_dax_enter(q);
    if (!dst_in_ram &&
        !wasm_rt_dax_check_locked(&dst, dst_addr, len, true, &foff, &fsz)) {
      wasm_rt_dax_exit(q);
      wasm_rt_dax_invoke_fault(&dst, foff, fsz, true, &dst_stale);
      continue;
    }
    if (!src_in_ram &&
        !wasm_rt_dax_check_locked(&src, src_addr, len, false, &foff, &fsz)) {
      wasm_rt_dax_exit(q);
      wasm_rt_dax_invoke_fault(&src, foff, fsz, false, &src_stale);
      continue;
    }
    return q;
  }
}

#define WASM_RT_DAX_ENTER(mem, addr, len, is_write) \
  wasm_rt_dax_enter1(WASM_RT_DAX_VIEW(mem), (addr), (len), (is_write))

#if WASM_RT_USE_LOCAL_MEMORY_BASE_SIZE_FOR_THIS_MODULE
#define WASM_RT_IN_RAM(mem, local_memory_size, a, t)                    \
  LIKELY((uint64_t)sizeof(t) <= (local_memory_size) &&                  \
         (uint64_t)(a) <= (local_memory_size) - (uint64_t)sizeof(t))
#define WASM_RT_IN_RAM_OFF(mem, local_memory_size, a, off, t)           \
  LIKELY((uint64_t)(off) <= UINT64_MAX - (uint64_t)sizeof(t) &&         \
         (uint64_t)(off) + (uint64_t)sizeof(t) <= (local_memory_size) && \
         (uint64_t)(a) <=                                               \
             (local_memory_size) - ((uint64_t)(off) + (uint64_t)sizeof(t)))
#else
#define WASM_RT_IN_RAM(mem, local_memory_size, a, t)              \
  LIKELY((uint64_t)sizeof(t) <= (mem)->size &&                    \
         (uint64_t)(a) <= (mem)->size - (uint64_t)sizeof(t))
#define WASM_RT_IN_RAM_OFF(mem, local_memory_size, a, off, t)     \
  LIKELY((uint64_t)(off) <= UINT64_MAX - (uint64_t)sizeof(t) &&   \
         (uint64_t)(off) + (uint64_t)sizeof(t) <= (mem)->size &&  \
         (uint64_t)(a) <=                                         \
             (mem)->size - ((uint64_t)(off) + (uint64_t)sizeof(t)))
#endif

#define WASM_RT_DAX_DISPATCH(mem, addr, len, is_write) \
  wasm_rt_dax_exit(WASM_RT_DAX_ENTER((mem), (addr), (len), (is_write)))

#define MEM_RANGE_CHECK(mem, offset, len, is_write)                   \
  do {                                                                \
    uint64_t res = checked_add_u64((offset), (len));                  \
    if (UNLIKELY(res > (mem)->size))                                  \
      WASM_RT_DAX_DISPATCH((mem), (offset), (len), (is_write));       \
  } while (0)
#else
#define MEM_RANGE_CHECK(mem, offset, len, is_write) RANGE_CHECK(mem, offset, len)
#endif

#if WASM_RT_USE_SEGUE_FOR_THIS_MODULE && WASM_RT_SANITY_CHECKS
#include <stdio.h>
#define WASM_RT_CHECK_BASE(mem)                                               \
  if (((uintptr_t)((mem)->data)) != ((uintptr_t)wasm_rt_segue_read_base())) { \
    puts("Segment register mismatch\n");                                      \
    abort();                                                                  \
  }
#else
#define WASM_RT_CHECK_BASE(mem)
#endif

// MEMCHECK_DEFAULT32 is an "accelerated" MEMCHECK used only for
// default-page-size, 32-bit memories. It may do nothing at all
// (if hardware bounds-checking is enabled via guard pages)
// or it may do a slightly faster RANGE_CHECK.
#if WASM_RT_MEMCHECK_GUARD_PAGES
#define MEMCHECK_DEFAULT32(mem, local_memory_size, a, t) \
  WASM_RT_CHECK_BASE(mem);
#else
#if WASM_RT_USE_LOCAL_MEMORY_BASE_SIZE_FOR_THIS_MODULE
#define MEMCHECK_DEFAULT32(mem, local_memory_size, a, t)     \
  WASM_RT_CHECK_BASE(mem);                                   \
  if (UNLIKELY(a + (uint64_t)sizeof(t) > local_memory_size)) \
    TRAP(OOB);
#else
#define MEMCHECK_DEFAULT32(mem, local_memory_size, a, t) \
  WASM_RT_CHECK_BASE(mem);                               \
  if (UNLIKELY(a + (uint64_t)sizeof(t) > mem->size))     \
    TRAP(OOB);
#endif
#endif

// MEMCHECK_GENERAL can be used for any memory
#ifndef WASM_RT_MEM64_GUARD_SIZE
#define WASM_RT_MEM64_GUARD_SIZE (64ULL * 1024ULL * 1024ULL)
#endif
#ifndef WASM_RT_MEM64_VIRTUAL_SIZE
#define WASM_RT_MEM64_VIRTUAL_SIZE (16ULL * 1024ULL * 1024ULL * 1024ULL)
#endif
#if defined(WASM_RT_SINGLE_GLOBAL_MEM_BASE) && WASM_RT_SINGLE_GLOBAL_MEM_BASE
extern uint8_t* wasm_rt_global_memory_base;
#endif

#if WASM_RT_USE_LOCAL_MEMORY_BASE_SIZE_FOR_THIS_MODULE && \
    defined(WASM_RT_MEM64_GUARD_PAGES) && WASM_RT_MEM64_GUARD_PAGES && \
    WASM_RT_MEMCHECK_GUARD_PAGES && IS_SINGLE_SHARED_MEMORY64
// Strict SFI single-check bounds check for memory64 with a >=64 MiB PROT_NONE
// guard region immediately following [0, local_memory_size):
//   - If a >= local_memory_size -> traps in software (1 cmp + b.hs).
//   - If a < local_memory_size and a + off + sizeof(t) > local_memory_size
//     (with constant off <= 64 MiB - sizeof(t)) -> touches PROT_NONE guard ->
//     traps immediately in hardware (SIGSEGV/SIGBUS).
// Checking only `a >= local_memory_size` lets LLVM CSE bounds checks across
// all field accesses of the same struct/pointer!
#define MEMCHECK_GENERAL(mem, local_memory_size, a, t) \
  WASM_RT_CHECK_BASE(mem);                             \
  if (UNLIKELY((uint64_t)(a) >= (local_memory_size)))  \
    TRAP(OOB);
#define MEMCHECK_GENERAL_OFF(mem, local_memory_size, a, off, t)              \
  WASM_RT_CHECK_BASE(mem);                                                   \
  if (__builtin_constant_p(off) &&                                           \
      (uint64_t)(off) <= WASM_RT_MEM64_GUARD_SIZE - (uint64_t)sizeof(t)) {   \
    if (UNLIKELY((uint64_t)(a) >= (local_memory_size)))                      \
      TRAP(OOB);                                                             \
  } else {                                                                   \
    if (UNLIKELY((uint64_t)(off) > UINT64_MAX - (uint64_t)sizeof(t) ||       \
                 (uint64_t)(off) + (uint64_t)sizeof(t) > (local_memory_size) || \
                 (uint64_t)(a) > (local_memory_size) -                       \
                     ((uint64_t)(off) + (uint64_t)sizeof(t))))               \
      TRAP(OOB);                                                             \
  }
#elif WASM_RT_USE_LOCAL_MEMORY_BASE_SIZE_FOR_THIS_MODULE
#define MEMCHECK_GENERAL(mem, local_memory_size, a, t)                      \
  WASM_RT_CHECK_BASE(mem);                                                  \
  if (UNLIKELY((uint64_t)sizeof(t) > (local_memory_size) ||                 \
               (uint64_t)(a) > (local_memory_size) - (uint64_t)sizeof(t)))  \
    TRAP(OOB);
#define MEMCHECK_GENERAL_OFF(mem, local_memory_size, a, off, t)              \
  WASM_RT_CHECK_BASE(mem);                                                   \
  if (UNLIKELY((uint64_t)(off) > UINT64_MAX - (uint64_t)sizeof(t) ||         \
               (uint64_t)(off) + (uint64_t)sizeof(t) > (local_memory_size) || \
               (uint64_t)(a) > (local_memory_size) -                         \
                   ((uint64_t)(off) + (uint64_t)sizeof(t))))                 \
    TRAP(OOB);
#else
#define MEMCHECK_GENERAL(mem, local_memory_size, a, t) \
  WASM_RT_CHECK_BASE(mem);                             \
  RANGE_CHECK(mem, a, sizeof(t));
#define MEMCHECK_GENERAL_OFF(mem, local_memory_size, a, off, t)       \
  WASM_RT_CHECK_BASE(mem);                                            \
  if (UNLIKELY((uint64_t)(off) > UINT64_MAX - (uint64_t)sizeof(t) ||  \
               (uint64_t)(off) + (uint64_t)sizeof(t) > (mem)->size || \
               (uint64_t)(a) > (mem)->size -                          \
                   ((uint64_t)(off) + (uint64_t)sizeof(t))))          \
    TRAP(OOB);
#endif

#ifdef WASM_RT_DAX
#if WASM_RT_USE_LOCAL_MEMORY_BASE_SIZE_FOR_THIS_MODULE
#define MEMCHECK_GENERAL_RW(mem, local_memory_size, a, t, is_write)         \
  WASM_RT_CHECK_BASE(mem);                                                  \
  if (UNLIKELY((uint64_t)sizeof(t) > (local_memory_size) ||                 \
               (uint64_t)(a) > (local_memory_size) - (uint64_t)sizeof(t)))  \
    WASM_RT_DAX_DISPATCH((mem), (uint64_t)(a), (uint64_t)sizeof(t),         \
                         (is_write));
#define MEMCHECK_GENERAL_OFF_RW(mem, local_memory_size, a, off, t, is_write) \
  WASM_RT_CHECK_BASE(mem);                                                   \
  if (UNLIKELY((uint64_t)(off) > UINT64_MAX - (uint64_t)sizeof(t) ||         \
               (uint64_t)(off) + (uint64_t)sizeof(t) > (local_memory_size) || \
               (uint64_t)(a) > (local_memory_size) -                         \
                   ((uint64_t)(off) + (uint64_t)sizeof(t)))) {               \
    if (UNLIKELY((uint64_t)(a) > UINT64_MAX - (uint64_t)(off)))              \
      TRAP(OOB);                                                             \
    WASM_RT_DAX_DISPATCH((mem), (uint64_t)(a) + (uint64_t)(off),             \
                         (uint64_t)sizeof(t), (is_write));                   \
  }
#else
#define MEMCHECK_GENERAL_RW(mem, local_memory_size, a, t, is_write) \
  WASM_RT_CHECK_BASE(mem);                                          \
  MEM_RANGE_CHECK((mem), (uint64_t)(a), (uint64_t)sizeof(t), (is_write));
#define MEMCHECK_GENERAL_OFF_RW(mem, local_memory_size, a, off, t, is_write) \
  WASM_RT_CHECK_BASE(mem);                                                   \
  if (UNLIKELY((uint64_t)(off) > UINT64_MAX - (uint64_t)sizeof(t) ||         \
               (uint64_t)(off) + (uint64_t)sizeof(t) > (mem)->size ||        \
               (uint64_t)(a) > (mem)->size -                                 \
                   ((uint64_t)(off) + (uint64_t)sizeof(t)))) {               \
    if (UNLIKELY((uint64_t)(a) > UINT64_MAX - (uint64_t)(off)))              \
      TRAP(OOB);                                                             \
    WASM_RT_DAX_DISPATCH((mem), (uint64_t)(a) + (uint64_t)(off),             \
                         (uint64_t)sizeof(t), (is_write));                   \
  }
#endif
#else
#define MEMCHECK_GENERAL_RW(mem, local_memory_size, a, t, is_write) \
  MEMCHECK_GENERAL(mem, local_memory_size, a, t)
#define MEMCHECK_GENERAL_OFF_RW(mem, local_memory_size, a, off, t, is_write) \
  MEMCHECK_GENERAL_OFF(mem, local_memory_size, a, off, t)
#endif

// When using guard pages, reads have to be immediately consumed so that OOB
// trap checks are applied in the right place, and not optimized away. This is
// done using FORCE_READ_INT/FORCE_READ_FLOAT
#if WASM_RT_MEMCHECK_BOUNDS_CHECK ||                    \
    WASM_RT_NONCONFORMING_ALLOW_OOB_READ_ELIMINATION || \
    IS_SINGLE_UNSHARED_MEMORY64 ||                      \
    IS_SINGLE_SHARED_MEMORY64
#define FORCE_READ_INT(var)
#define FORCE_READ_FLOAT(var)
#elif (defined(__GNUC__) || defined(__clang__)) && WASM_RT_MEMCHECK_GUARD_PAGES
#define FORCE_READ_INT(var) __asm__("" ::"r"(var))

#if defined(__x86_64__) || defined(_M_X64)
#define FORCE_READ_FLOAT_CONSTRAINT "x"
#elif defined(__aarch64__) && defined(__ARM_FP) && ((__ARM_FP & 0x4) != 0)
#define FORCE_READ_FLOAT_CONSTRAINT "w"
#elif defined(__mips__) && defined(__clang__) && !defined(__mips_soft_float)
// Clang before v18 uses hard floats which has a different constraint
#define FORCE_READ_FLOAT_CONSTRAINT "f"
#elif (defined(__powerpc__) || defined(__ppc__) || defined(__PPC__)) && \
    !(defined(_SOFT_FLOAT) || defined(__NO_FPRS__))
#define FORCE_READ_FLOAT_CONSTRAINT "f"
#elif defined(__riscv) && defined(__riscv_flen) && (__riscv_flen >= 32)
#define FORCE_READ_FLOAT_CONSTRAINT "f"
#elif defined(__s390__) || defined(__s390x__)
#define FORCE_READ_FLOAT_CONSTRAINT "f"
#else
#define FORCE_READ_FLOAT_CONSTRAINT "r"
#endif

#define FORCE_READ_FLOAT(var) __asm__("" ::FORCE_READ_FLOAT_CONSTRAINT(var))
#else
#error \
    "Guard page mode for Wasm not supported on this platform because FORCE_READ_INT/FORCE_READ_FLOAT could not be instantiated." \
   "Either enable specify -DWASM_RT_NONCONFORMING_ALLOW_OOB_READ_ELIMINATION=1 during compilation or use -DWASM_RT_MEMCHECK_BOUNDS_CHECK=1 to use bounds check mode"
#endif

#define WASM_ADJUST_ENDIAN_u8(value) (value)
#define WASM_ADJUST_ENDIAN_s8(value) (value)
#if WABT_BIG_ENDIAN
#define WASM_ADJUST_ENDIAN_u16 htole16
#define WASM_ADJUST_ENDIAN_s16 htole16
#define WASM_ADJUST_ENDIAN_u32 htole32
#define WASM_ADJUST_ENDIAN_s32 htole32
#define WASM_ADJUST_ENDIAN_u64 htole64
static inline f32 WASM_ADJUST_ENDIAN_f32(f32 value) {
  u32 bits;
  wasm_rt_memcpy(&bits, &value, sizeof(bits));
  bits = htole32(bits);
  wasm_rt_memcpy(&value, &bits, sizeof(value));
  return value;
}

static inline f64 WASM_ADJUST_ENDIAN_f64(f64 value) {
  u64 bits;
  wasm_rt_memcpy(&bits, &value, sizeof(bits));
  bits = htole64(bits);
  wasm_rt_memcpy(&value, &bits, sizeof(value));
  return value;
}
#else
#define WASM_ADJUST_ENDIAN_u16(value) (value)
#define WASM_ADJUST_ENDIAN_s16(value) (value)
#define WASM_ADJUST_ENDIAN_u32(value) (value)
#define WASM_ADJUST_ENDIAN_s32(value) (value)
#define WASM_ADJUST_ENDIAN_u64(value) (value)
#define WASM_ADJUST_ENDIAN_f32(value) (value)
#define WASM_ADJUST_ENDIAN_f64(value) (value)
#endif

static inline void load_data(u8* dest, const u8* src, size_t n) {
  if (!n) {
    return;
  }
  wasm_rt_bulk_memcpy(dest, src, n);
}

#ifdef WASM_RT_DAX
#define LOAD_DATA(m, o, i, s)                                               \
  do {                                                                      \
    if (LIKELY((uint64_t)(s) <= (m).size &&                                 \
               (uint64_t)(o) <= (m).size - (uint64_t)(s))) {                \
      load_data((u8*)(uintptr_t)&(m).data[o], i, s);                        \
    } else {                                                                \
      wasm_rt_dax_quiesce_t* wasm_rt_dax_q =                                \
          WASM_RT_DAX_ENTER((&(m)), (uint64_t)(o), (uint64_t)(s), true);    \
      load_data((u8*)(uintptr_t)&(m).data[o], i, s);                        \
      wasm_rt_dax_exit(wasm_rt_dax_q);                                      \
    }                                                                       \
  } while (0)
#else
#define LOAD_DATA(m, o, i, s)                            \
  do {                                                   \
    MEM_RANGE_CHECK((&m), o, s, true);                   \
    load_data((u8*)(uintptr_t)&(m).data[o], i, s);       \
  } while (0)
#endif

#ifdef WASM_RT_DAX
#define DEF_MEM_CHECKS0_RW(name, shared, mem_type, ret_kw, return_type,       \
                           is_write)                                          \
  static inline return_type name##_default32(                                 \
      uint8_t* const wasm_rt_local_memory_base,                               \
      uint64_t wasm_rt_local_memory_size, wasm_rt##shared##memory_t* mem,     \
      u64 addr) {                                                             \
    MEMCHECK_DEFAULT32(mem, wasm_rt_local_memory_size, addr, mem_type);       \
    ret_kw name##_unchecked(wasm_rt_local_memory_base, mem, addr);            \
  }                                                                           \
  static inline return_type name(uint8_t* const wasm_rt_local_memory_base,    \
                                 uint64_t wasm_rt_local_memory_size,          \
                                 wasm_rt##shared##memory_t* mem, u64 addr) {  \
    WASM_RT_CHECK_BASE(mem);                                                  \
    if (WASM_RT_IN_RAM(mem, wasm_rt_local_memory_size, addr, mem_type)) {     \
      ret_kw name##_unchecked(wasm_rt_local_memory_base, mem, addr);          \
    } else {                                                                  \
      wasm_rt_dax_quiesce_t* wasm_rt_dax_q                                    \
          __attribute__((cleanup(wasm_rt_dax_guard_cleanup))) =               \
              WASM_RT_DAX_ENTER((mem), (uint64_t)(addr),                      \
                                (uint64_t)sizeof(mem_type), (is_write));      \
      (void)wasm_rt_dax_q;                                                    \
      ret_kw name##_unchecked(wasm_rt_local_memory_base, mem, addr);          \
    }                                                                         \
  }                                                                           \
  static inline return_type name##_off(                                       \
      uint8_t* const wasm_rt_local_memory_base,                               \
      uint64_t wasm_rt_local_memory_size, wasm_rt##shared##memory_t* mem,     \
      u64 addr, u64 offset) {                                                 \
    WASM_RT_CHECK_BASE(mem);                                                  \
    if (WASM_RT_IN_RAM_OFF(mem, wasm_rt_local_memory_size, addr, offset,      \
                           mem_type)) {                                       \
      ret_kw name##_unchecked(wasm_rt_local_memory_base, mem, addr + offset); \
    } else {                                                                  \
      if (UNLIKELY((uint64_t)(addr) > UINT64_MAX - (uint64_t)(offset)))       \
        TRAP(OOB);                                                            \
      wasm_rt_dax_quiesce_t* wasm_rt_dax_q                                    \
          __attribute__((cleanup(wasm_rt_dax_guard_cleanup))) =               \
              WASM_RT_DAX_ENTER((mem), (uint64_t)(addr) + (uint64_t)(offset), \
                                (uint64_t)sizeof(mem_type), (is_write));      \
      (void)wasm_rt_dax_q;                                                    \
      ret_kw name##_unchecked(wasm_rt_local_memory_base, mem, addr + offset); \
    }                                                                         \
  }
#else
#define DEF_MEM_CHECKS0_RW(name, shared, mem_type, ret_kw, return_type,       \
                           is_write)                                          \
  static inline return_type name##_default32(                                 \
      uint8_t* const wasm_rt_local_memory_base,                               \
      uint64_t wasm_rt_local_memory_size, wasm_rt##shared##memory_t* mem,     \
      u64 addr) {                                                             \
    MEMCHECK_DEFAULT32(mem, wasm_rt_local_memory_size, addr, mem_type);       \
    ret_kw name##_unchecked(wasm_rt_local_memory_base, mem, addr);            \
  }                                                                           \
  static inline return_type name(uint8_t* const wasm_rt_local_memory_base,    \
                                 uint64_t wasm_rt_local_memory_size,          \
                                 wasm_rt##shared##memory_t* mem, u64 addr) {  \
    MEMCHECK_GENERAL_RW(mem, wasm_rt_local_memory_size, addr, mem_type,       \
                        is_write);                                            \
    ret_kw name##_unchecked(wasm_rt_local_memory_base, mem, addr);            \
  }                                                                           \
  static inline return_type name##_off(                                       \
      uint8_t* const wasm_rt_local_memory_base,                               \
      uint64_t wasm_rt_local_memory_size, wasm_rt##shared##memory_t* mem,     \
      u64 addr, u64 offset) {                                                 \
    MEMCHECK_GENERAL_OFF_RW(mem, wasm_rt_local_memory_size, addr, offset,     \
                            mem_type, is_write);                              \
    ret_kw name##_unchecked(wasm_rt_local_memory_base, mem, addr + offset);   \
  }
#endif

#define DEF_MEM_CHECKS0(name, shared, mem_type, ret_kw, return_type) \
  DEF_MEM_CHECKS0_RW(name, shared, mem_type, ret_kw, return_type, false)

#ifdef WASM_RT_DAX
#define DEF_MEM_CHECKS1_RW(name, shared, mem_type, ret_kw, return_type,     \
                           val_type1, is_write)                             \
  static inline return_type name##_default32(                               \
      uint8_t* const wasm_rt_local_memory_base,                             \
      uint64_t wasm_rt_local_memory_size, wasm_rt##shared##memory_t* mem,   \
      u64 addr, val_type1 val1) {                                           \
    MEMCHECK_DEFAULT32(mem, wasm_rt_local_memory_size, addr, mem_type);     \
    ret_kw name##_unchecked(wasm_rt_local_memory_base, mem, addr, val1);    \
  }                                                                         \
  static inline return_type name(uint8_t* const wasm_rt_local_memory_base,  \
                                 uint64_t wasm_rt_local_memory_size,        \
                                 wasm_rt##shared##memory_t* mem, u64 addr,  \
                                 val_type1 val1) {                          \
    WASM_RT_CHECK_BASE(mem);                                                \
    if (WASM_RT_IN_RAM(mem, wasm_rt_local_memory_size, addr, mem_type)) {   \
      ret_kw name##_unchecked(wasm_rt_local_memory_base, mem, addr, val1);  \
    } else {                                                                \
      wasm_rt_dax_quiesce_t* wasm_rt_dax_q                                  \
          __attribute__((cleanup(wasm_rt_dax_guard_cleanup))) =             \
              WASM_RT_DAX_ENTER((mem), (uint64_t)(addr),                    \
                                (uint64_t)sizeof(mem_type), (is_write));    \
      (void)wasm_rt_dax_q;                                                  \
      ret_kw name##_unchecked(wasm_rt_local_memory_base, mem, addr, val1);  \
    }                                                                       \
  }                                                                         \
  static inline return_type name##_off(                                     \
      uint8_t* const wasm_rt_local_memory_base,                             \
      uint64_t wasm_rt_local_memory_size, wasm_rt##shared##memory_t* mem,   \
      u64 addr, u64 offset, val_type1 val1) {                               \
    WASM_RT_CHECK_BASE(mem);                                                \
    if (WASM_RT_IN_RAM_OFF(mem, wasm_rt_local_memory_size, addr, offset,    \
                           mem_type)) {                                     \
      ret_kw name##_unchecked(wasm_rt_local_memory_base, mem, addr + offset,\
                              val1);                                        \
    } else {                                                                \
      if (UNLIKELY((uint64_t)(addr) > UINT64_MAX - (uint64_t)(offset)))     \
        TRAP(OOB);                                                          \
      wasm_rt_dax_quiesce_t* wasm_rt_dax_q                                  \
          __attribute__((cleanup(wasm_rt_dax_guard_cleanup))) =             \
              WASM_RT_DAX_ENTER((mem), (uint64_t)(addr) + (uint64_t)(offset),\
                                (uint64_t)sizeof(mem_type), (is_write));    \
      (void)wasm_rt_dax_q;                                                  \
      ret_kw name##_unchecked(wasm_rt_local_memory_base, mem, addr + offset,\
                              val1);                                        \
    }                                                                       \
  }
#else
#define DEF_MEM_CHECKS1_RW(name, shared, mem_type, ret_kw, return_type,     \
                           val_type1, is_write)                             \
  static inline return_type name##_default32(                               \
      uint8_t* const wasm_rt_local_memory_base,                             \
      uint64_t wasm_rt_local_memory_size, wasm_rt##shared##memory_t* mem,   \
      u64 addr, val_type1 val1) {                                           \
    MEMCHECK_DEFAULT32(mem, wasm_rt_local_memory_size, addr, mem_type);     \
    ret_kw name##_unchecked(wasm_rt_local_memory_base, mem, addr, val1);    \
  }                                                                         \
  static inline return_type name(uint8_t* const wasm_rt_local_memory_base,  \
                                 uint64_t wasm_rt_local_memory_size,        \
                                 wasm_rt##shared##memory_t* mem, u64 addr,  \
                                 val_type1 val1) {                          \
    MEMCHECK_GENERAL_RW(mem, wasm_rt_local_memory_size, addr, mem_type,     \
                        is_write);                                          \
    ret_kw name##_unchecked(wasm_rt_local_memory_base, mem, addr, val1);    \
  }                                                                         \
  static inline return_type name##_off(                                     \
      uint8_t* const wasm_rt_local_memory_base,                             \
      uint64_t wasm_rt_local_memory_size, wasm_rt##shared##memory_t* mem,   \
      u64 addr, u64 offset, val_type1 val1) {                               \
    MEMCHECK_GENERAL_OFF_RW(mem, wasm_rt_local_memory_size, addr, offset,   \
                            mem_type, is_write);                            \
    ret_kw name##_unchecked(wasm_rt_local_memory_base, mem, addr + offset,  \
                            val1);                                          \
  }
#endif

#define DEF_MEM_CHECKS1(name, shared, mem_type, ret_kw, return_type, \
                        val_type1)                                   \
  DEF_MEM_CHECKS1_RW(name, shared, mem_type, ret_kw, return_type, val_type1, true)

#ifdef WASM_RT_DAX
#define DEF_MEM_CHECKS2(name, shared, mem_type, ret_kw, return_type,           \
                        val_type1, val_type2)                                  \
  static inline return_type name##_default32(                                  \
      uint8_t* const wasm_rt_local_memory_base,                                \
      uint64_t wasm_rt_local_memory_size, wasm_rt##shared##memory_t* mem,      \
      u64 addr, val_type1 val1, val_type2 val2) {                              \
    MEMCHECK_DEFAULT32(mem, wasm_rt_local_memory_size, addr, mem_type);        \
    ret_kw name##_unchecked(wasm_rt_local_memory_base, mem, addr, val1, val2); \
  }                                                                            \
  static inline return_type name(uint8_t* const wasm_rt_local_memory_base,     \
                                 uint64_t wasm_rt_local_memory_size,           \
                                 wasm_rt##shared##memory_t* mem, u64 addr,     \
                                 val_type1 val1, val_type2 val2) {             \
    WASM_RT_CHECK_BASE(mem);                                                   \
    if (WASM_RT_IN_RAM(mem, wasm_rt_local_memory_size, addr, mem_type)) {      \
      ret_kw name##_unchecked(wasm_rt_local_memory_base, mem, addr, val1,      \
                              val2);                                           \
    } else {                                                                   \
      wasm_rt_dax_quiesce_t* wasm_rt_dax_q                                     \
          __attribute__((cleanup(wasm_rt_dax_guard_cleanup))) =                \
              WASM_RT_DAX_ENTER((mem), (uint64_t)(addr),                       \
                                (uint64_t)sizeof(mem_type), true);             \
      (void)wasm_rt_dax_q;                                                     \
      ret_kw name##_unchecked(wasm_rt_local_memory_base, mem, addr, val1,      \
                              val2);                                           \
    }                                                                          \
  }                                                                            \
  static inline return_type name##_off(                                        \
      uint8_t* const wasm_rt_local_memory_base,                                \
      uint64_t wasm_rt_local_memory_size, wasm_rt##shared##memory_t* mem,      \
      u64 addr, u64 offset, val_type1 val1, val_type2 val2) {                  \
    WASM_RT_CHECK_BASE(mem);                                                   \
    if (WASM_RT_IN_RAM_OFF(mem, wasm_rt_local_memory_size, addr, offset,       \
                           mem_type)) {                                        \
      ret_kw name##_unchecked(wasm_rt_local_memory_base, mem, addr + offset,   \
                              val1, val2);                                     \
    } else {                                                                   \
      if (UNLIKELY((uint64_t)(addr) > UINT64_MAX - (uint64_t)(offset)))        \
        TRAP(OOB);                                                             \
      wasm_rt_dax_quiesce_t* wasm_rt_dax_q                                     \
          __attribute__((cleanup(wasm_rt_dax_guard_cleanup))) =                \
              WASM_RT_DAX_ENTER((mem), (uint64_t)(addr) + (uint64_t)(offset),  \
                                (uint64_t)sizeof(mem_type), true);             \
      (void)wasm_rt_dax_q;                                                     \
      ret_kw name##_unchecked(wasm_rt_local_memory_base, mem, addr + offset,   \
                              val1, val2);                                     \
    }                                                                          \
  }
#else
#define DEF_MEM_CHECKS2(name, shared, mem_type, ret_kw, return_type,           \
                        val_type1, val_type2)                                  \
  static inline return_type name##_default32(                                  \
      uint8_t* const wasm_rt_local_memory_base,                                \
      uint64_t wasm_rt_local_memory_size, wasm_rt##shared##memory_t* mem,      \
      u64 addr, val_type1 val1, val_type2 val2) {                              \
    MEMCHECK_DEFAULT32(mem, wasm_rt_local_memory_size, addr, mem_type);        \
    ret_kw name##_unchecked(wasm_rt_local_memory_base, mem, addr, val1, val2); \
  }                                                                            \
  static inline return_type name(uint8_t* const wasm_rt_local_memory_base,     \
                                 uint64_t wasm_rt_local_memory_size,           \
                                 wasm_rt##shared##memory_t* mem, u64 addr,     \
                                 val_type1 val1, val_type2 val2) {             \
    MEMCHECK_GENERAL_RW(mem, wasm_rt_local_memory_size, addr, mem_type, true); \
    ret_kw name##_unchecked(wasm_rt_local_memory_base, mem, addr, val1, val2); \
  }                                                                            \
  static inline return_type name##_off(                                        \
      uint8_t* const wasm_rt_local_memory_base,                                \
      uint64_t wasm_rt_local_memory_size, wasm_rt##shared##memory_t* mem,      \
      u64 addr, u64 offset, val_type1 val1, val_type2 val2) {                  \
    MEMCHECK_GENERAL_OFF_RW(mem, wasm_rt_local_memory_size, addr, offset,      \
                            mem_type, true);                                   \
    ret_kw name##_unchecked(wasm_rt_local_memory_base, mem, addr + offset,     \
                            val1, val2);                                       \
  }
#endif

#define DEFINE_LOAD(name, t1, t2, t3, force_read)                             \
  static inline t3 name##_unchecked(uint8_t* const wasm_rt_local_memory_base, \
                                    wasm_rt_memory_t* mem, u64 addr) {        \
    t1 result;                                                                \
    wasm_rt_memcpy(&result, MEM_ADDR_MEMOP(mem, addr), sizeof(t1));           \
    result = WASM_ADJUST_ENDIAN_##t1(result);                                 \
    t3 ret = (t3)(t2)result;                                                  \
    force_read(ret);                                                          \
    return ret;                                                               \
  }                                                                           \
  DEF_MEM_CHECKS0(name, _, t1, return, t3)

#define DEFINE_STORE(name, t1, t2)                                     \
  static inline void name##_unchecked(                                 \
      uint8_t* const wasm_rt_local_memory_base, wasm_rt_memory_t* mem, \
      u64 addr, t2 value) {                                            \
    t1 wrapped = (t1)value;                                            \
    wrapped = WASM_ADJUST_ENDIAN_##t1(wrapped);                        \
    wasm_rt_memcpy(MEM_ADDR_MEMOP(mem, addr), &wrapped, sizeof(t1));   \
  }                                                                    \
  DEF_MEM_CHECKS1(name, _, t1, , void, t2)

DEFINE_LOAD(i32_load, u32, u32, u32, FORCE_READ_INT)
DEFINE_LOAD(i64_load, u64, u64, u64, FORCE_READ_INT)
DEFINE_LOAD(f32_load, f32, f32, f32, FORCE_READ_FLOAT)
DEFINE_LOAD(f64_load, f64, f64, f64, FORCE_READ_FLOAT)
DEFINE_LOAD(i32_load8_s, s8, s32, u32, FORCE_READ_INT)
DEFINE_LOAD(i64_load8_s, s8, s64, u64, FORCE_READ_INT)
DEFINE_LOAD(i32_load8_u, u8, u32, u32, FORCE_READ_INT)
DEFINE_LOAD(i64_load8_u, u8, u64, u64, FORCE_READ_INT)
DEFINE_LOAD(i32_load16_s, s16, s32, u32, FORCE_READ_INT)
DEFINE_LOAD(i64_load16_s, s16, s64, u64, FORCE_READ_INT)
DEFINE_LOAD(i32_load16_u, u16, u32, u32, FORCE_READ_INT)
DEFINE_LOAD(i64_load16_u, u16, u64, u64, FORCE_READ_INT)
DEFINE_LOAD(i64_load32_s, s32, s64, u64, FORCE_READ_INT)
DEFINE_LOAD(i64_load32_u, u32, u64, u64, FORCE_READ_INT)
DEFINE_STORE(i32_store, u32, u32)
DEFINE_STORE(i64_store, u64, u64)
DEFINE_STORE(f32_store, f32, f32)
DEFINE_STORE(f64_store, f64, f64)
DEFINE_STORE(i32_store8, u8, u32)
DEFINE_STORE(i32_store16, u16, u32)
DEFINE_STORE(i64_store8, u8, u64)
DEFINE_STORE(i64_store16, u16, u64)
DEFINE_STORE(i64_store32, u32, u64)

#if defined(_MSC_VER)

// Adapted from
// https://github.com/nemequ/portable-snippets/blob/master/builtin/builtin.h

static inline int I64_CLZ(unsigned long long v) {
  unsigned long r = 0;
#if defined(_M_AMD64) || defined(_M_ARM)
  if (_BitScanReverse64(&r, v)) {
    return 63 - r;
  }
#else
  if (_BitScanReverse(&r, (unsigned long)(v >> 32))) {
    return 31 - r;
  } else if (_BitScanReverse(&r, (unsigned long)v)) {
    return 63 - r;
  }
#endif
  return 64;
}

static inline int I32_CLZ(unsigned long v) {
  unsigned long r = 0;
  if (_BitScanReverse(&r, v)) {
    return 31 - r;
  }
  return 32;
}

static inline int I64_CTZ(unsigned long long v) {
  if (!v) {
    return 64;
  }
  unsigned long r = 0;
#if defined(_M_AMD64) || defined(_M_ARM)
  _BitScanForward64(&r, v);
  return (int)r;
#else
  if (_BitScanForward(&r, (unsigned int)(v))) {
    return (int)(r);
  }

  _BitScanForward(&r, (unsigned int)(v >> 32));
  return (int)(r + 32);
#endif
}

static inline int I32_CTZ(unsigned long v) {
  if (!v) {
    return 32;
  }
  unsigned long r = 0;
  _BitScanForward(&r, v);
  return (int)r;
}

#define POPCOUNT_DEFINE_PORTABLE(f_n, T)                            \
  static inline u32 f_n(T x) {                                      \
    x = x - ((x >> 1) & (T) ~(T)0 / 3);                             \
    x = (x & (T) ~(T)0 / 15 * 3) + ((x >> 2) & (T) ~(T)0 / 15 * 3); \
    x = (x + (x >> 4)) & (T) ~(T)0 / 255 * 15;                      \
    return (T)(x * ((T) ~(T)0 / 255)) >> (sizeof(T) - 1) * 8;       \
  }

POPCOUNT_DEFINE_PORTABLE(I32_POPCNT, u32)
POPCOUNT_DEFINE_PORTABLE(I64_POPCNT, u64)

#undef POPCOUNT_DEFINE_PORTABLE

#else

#define I32_CLZ(x) ((x) ? __builtin_clz(x) : 32)
#define I64_CLZ(x) ((x) ? __builtin_clzll(x) : 64)
#define I32_CTZ(x) ((x) ? __builtin_ctz(x) : 32)
#define I64_CTZ(x) ((x) ? __builtin_ctzll(x) : 64)
#define I32_POPCNT(x) (__builtin_popcount(x))
#define I64_POPCNT(x) (__builtin_popcountll(x))

#endif

#define DIV_S(ut, min, x, y)                                  \
  ((UNLIKELY((y) == 0))                  ? TRAP(DIV_BY_ZERO)  \
   : (UNLIKELY((x) == min && (y) == -1)) ? TRAP(INT_OVERFLOW) \
                                         : (ut)((x) / (y)))

#define REM_S(ut, min, x, y)                                 \
  ((UNLIKELY((y) == 0))                  ? TRAP(DIV_BY_ZERO) \
   : (UNLIKELY((x) == min && (y) == -1)) ? 0                 \
                                         : (ut)((x) % (y)))

#define I32_DIV_S(x, y) DIV_S(u32, INT32_MIN, (s32)x, (s32)y)
#define I64_DIV_S(x, y) DIV_S(u64, INT64_MIN, (s64)x, (s64)y)
#define I32_REM_S(x, y) REM_S(u32, INT32_MIN, (s32)x, (s32)y)
#define I64_REM_S(x, y) REM_S(u64, INT64_MIN, (s64)x, (s64)y)

#define DIVREM_U(op, x, y) \
  ((UNLIKELY((y) == 0)) ? TRAP(DIV_BY_ZERO) : ((x)op(y)))

#define DIV_U(x, y) DIVREM_U(/, x, y)
#define REM_U(x, y) DIVREM_U(%, x, y)

#define ROTL(x, y, mask) \
  (((x) << ((y) & (mask))) | ((x) >> (((mask) - (y) + 1) & (mask))))
#define ROTR(x, y, mask) \
  (((x) >> ((y) & (mask))) | ((x) << (((mask) - (y) + 1) & (mask))))

#define I32_ROTL(x, y) ROTL(x, y, 31)
#define I64_ROTL(x, y) ROTL(x, y, 63)
#define I32_ROTR(x, y) ROTR(x, y, 31)
#define I64_ROTR(x, y) ROTR(x, y, 63)

#define FMIN(x, y)                                           \
  ((UNLIKELY((x) != (x)))             ? NAN                  \
   : (UNLIKELY((y) != (y)))           ? NAN                  \
   : (UNLIKELY((x) == 0 && (y) == 0)) ? (signbit(x) ? x : y) \
   : (x < y)                          ? x                    \
                                      : y)

#define FMAX(x, y)                                           \
  ((UNLIKELY((x) != (x)))             ? NAN                  \
   : (UNLIKELY((y) != (y)))           ? NAN                  \
   : (UNLIKELY((x) == 0 && (y) == 0)) ? (signbit(x) ? y : x) \
   : (x > y)                          ? x                    \
                                      : y)

#define TRUNC_S(ut, st, ft, min, minop, max, x)                             \
  ((UNLIKELY((x) != (x)))                        ? TRAP(INVALID_CONVERSION) \
   : (UNLIKELY(!((x)minop(min) && (x) < (max)))) ? TRAP(INT_OVERFLOW)       \
                                                 : (ut)(st)(x))

#define I32_TRUNC_S_F32(x) \
  TRUNC_S(u32, s32, f32, (f32)INT32_MIN, >=, 2147483648.f, x)
#define I64_TRUNC_S_F32(x) \
  TRUNC_S(u64, s64, f32, (f32)INT64_MIN, >=, (f32)INT64_MAX, x)
#define I32_TRUNC_S_F64(x) \
  TRUNC_S(u32, s32, f64, -2147483649., >, 2147483648., x)
#define I64_TRUNC_S_F64(x) \
  TRUNC_S(u64, s64, f64, (f64)INT64_MIN, >=, (f64)INT64_MAX, x)

#define TRUNC_U(ut, ft, max, x)                                              \
  ((UNLIKELY((x) != (x)))                         ? TRAP(INVALID_CONVERSION) \
   : (UNLIKELY(!((x) > (ft) - 1 && (x) < (max)))) ? TRAP(INT_OVERFLOW)       \
                                                  : (ut)(x))

#define I32_TRUNC_U_F32(x) TRUNC_U(u32, f32, 4294967296.f, x)
#define I64_TRUNC_U_F32(x) TRUNC_U(u64, f32, (f32)UINT64_MAX, x)
#define I32_TRUNC_U_F64(x) TRUNC_U(u32, f64, 4294967296., x)
#define I64_TRUNC_U_F64(x) TRUNC_U(u64, f64, (f64)UINT64_MAX, x)

#define TRUNC_SAT_S(ut, st, ft, min, smin, minop, max, smax, x) \
  ((UNLIKELY((x) != (x)))         ? 0                           \
   : (UNLIKELY(!((x)minop(min)))) ? smin                        \
   : (UNLIKELY(!((x) < (max))))   ? smax                        \
                                  : (ut)(st)(x))

#define I32_TRUNC_SAT_S_F32(x)                                            \
  TRUNC_SAT_S(u32, s32, f32, (f32)INT32_MIN, INT32_MIN, >=, 2147483648.f, \
              INT32_MAX, x)
#define I64_TRUNC_SAT_S_F32(x)                                              \
  TRUNC_SAT_S(u64, s64, f32, (f32)INT64_MIN, INT64_MIN, >=, (f32)INT64_MAX, \
              INT64_MAX, x)
#define I32_TRUNC_SAT_S_F64(x)                                        \
  TRUNC_SAT_S(u32, s32, f64, -2147483649., INT32_MIN, >, 2147483648., \
              INT32_MAX, x)
#define I64_TRUNC_SAT_S_F64(x)                                              \
  TRUNC_SAT_S(u64, s64, f64, (f64)INT64_MIN, INT64_MIN, >=, (f64)INT64_MAX, \
              INT64_MAX, x)

#define TRUNC_SAT_U(ut, ft, max, smax, x) \
  ((UNLIKELY((x) != (x)))          ? 0    \
   : (UNLIKELY(!((x) > (ft) - 1))) ? 0    \
   : (UNLIKELY(!((x) < (max))))    ? smax \
                                   : (ut)(x))

#define I32_TRUNC_SAT_U_F32(x) \
  TRUNC_SAT_U(u32, f32, 4294967296.f, UINT32_MAX, x)
#define I64_TRUNC_SAT_U_F32(x) \
  TRUNC_SAT_U(u64, f32, (f32)UINT64_MAX, UINT64_MAX, x)
#define I32_TRUNC_SAT_U_F64(x) TRUNC_SAT_U(u32, f64, 4294967296., UINT32_MAX, x)
#define I64_TRUNC_SAT_U_F64(x) \
  TRUNC_SAT_U(u64, f64, (f64)UINT64_MAX, UINT64_MAX, x)

#define DEFINE_REINTERPRET(name, t1, t2)         \
  static inline t2 name(t1 x) {                  \
    t2 result;                                   \
    wasm_rt_memcpy(&result, &x, sizeof(result)); \
    return result;                               \
  }

DEFINE_REINTERPRET(f32_reinterpret_i32, u32, f32)
DEFINE_REINTERPRET(i32_reinterpret_f32, f32, u32)
DEFINE_REINTERPRET(f64_reinterpret_i64, u64, f64)
DEFINE_REINTERPRET(i64_reinterpret_f64, f64, u64)

static float quiet_nanf(float x) {
  uint32_t tmp;
  wasm_rt_memcpy(&tmp, &x, 4);
  tmp |= 0x7fc00000lu;
  wasm_rt_memcpy(&x, &tmp, 4);
  return x;
}

static double quiet_nan(double x) {
  uint64_t tmp;
  wasm_rt_memcpy(&tmp, &x, 8);
  tmp |= 0x7ff8000000000000llu;
  wasm_rt_memcpy(&x, &tmp, 8);
  return x;
}

static double wasm_quiet(double x) {
  if (UNLIKELY(isnan(x))) {
    return quiet_nan(x);
  }
  return x;
}

static float wasm_quietf(float x) {
  if (UNLIKELY(isnan(x))) {
    return quiet_nanf(x);
  }
  return x;
}

static double wasm_floor(double x) {
  if (UNLIKELY(isnan(x))) {
    return quiet_nan(x);
  }
  return floor(x);
}

static float wasm_floorf(float x) {
  if (UNLIKELY(isnan(x))) {
    return quiet_nanf(x);
  }
  return floorf(x);
}

static double wasm_ceil(double x) {
  if (UNLIKELY(isnan(x))) {
    return quiet_nan(x);
  }
  return ceil(x);
}

static float wasm_ceilf(float x) {
  if (UNLIKELY(isnan(x))) {
    return quiet_nanf(x);
  }
  return ceilf(x);
}

static double wasm_trunc(double x) {
  if (UNLIKELY(isnan(x))) {
    return quiet_nan(x);
  }
  return trunc(x);
}

static float wasm_truncf(float x) {
  if (UNLIKELY(isnan(x))) {
    return quiet_nanf(x);
  }
  return truncf(x);
}

static float wasm_nearbyintf(float x) {
  if (UNLIKELY(isnan(x))) {
    return quiet_nanf(x);
  }
  return nearbyintf(x);
}

static double wasm_nearbyint(double x) {
  if (UNLIKELY(isnan(x))) {
    return quiet_nan(x);
  }
  return nearbyint(x);
}

static float wasm_fabsf(float x) {
  if (UNLIKELY(isnan(x))) {
    uint32_t tmp;
    wasm_rt_memcpy(&tmp, &x, 4);
    tmp = tmp & ~(1UL << 31);
    wasm_rt_memcpy(&x, &tmp, 4);
    return x;
  }
  return fabsf(x);
}

static double wasm_fabs(double x) {
  if (UNLIKELY(isnan(x))) {
    uint64_t tmp;
    wasm_rt_memcpy(&tmp, &x, 8);
    tmp = tmp & ~(1ULL << 63);
    wasm_rt_memcpy(&x, &tmp, 8);
    return x;
  }
  return fabs(x);
}

static double wasm_sqrt(double x) {
  if (UNLIKELY(isnan(x))) {
    return quiet_nan(x);
  }

#if __has_builtin(__builtin_elementwise_sqrt)
  // Fastest option: doesn't set errno
  return __builtin_elementwise_sqrt(x);
#elif __has_builtin(__builtin_sqrt)
  // Optimized if -fno-math-errno is set
  return __builtin_sqrt(x);
#else
  // Libc call. May/may not be optimized
  return sqrt(x);
#endif
}

static float wasm_sqrtf(float x) {
  if (UNLIKELY(isnan(x))) {
    return quiet_nanf(x);
  }

#if __has_builtin(__builtin_elementwise_sqrt)
  // Fastest option: doesn't set errno
  return __builtin_elementwise_sqrt(x);
#elif __has_builtin(__builtin_sqrt)
  // Optimized if -fno-math-errno is set
  return __builtin_sqrtf(x);
#else
  // Libc call. May/may not be optimized
  return sqrtf(x);
#endif
}

static inline void memory_fill(wasm_rt_memory_t* mem, u64 d, u32 val, u64 n) {
#ifdef WASM_RT_DAX
  if (LIKELY(n <= mem->size && d <= mem->size - n)) {
    wasm_rt_bulk_memset(&mem->data[d], val, n);
    return;
  }
  wasm_rt_dax_quiesce_t* q = WASM_RT_DAX_ENTER(mem, d, n, true);
  wasm_rt_bulk_memset(&mem->data[d], val, n);
  wasm_rt_dax_exit(q);
#else
  MEM_RANGE_CHECK(mem, d, n, true);
  wasm_rt_bulk_memset(&mem->data[d], val, n);
#endif
}

static inline void memory_copy(wasm_rt_memory_t* dest,
                               const wasm_rt_memory_t* src,
                               u64 dest_addr,
                               u64 src_addr,
                               u64 n) {
#ifdef WASM_RT_DAX
  if (LIKELY(n <= dest->size && dest_addr <= dest->size - n &&
             n <= src->size && src_addr <= src->size - n)) {
    wasm_rt_bulk_memmove(&dest->data[dest_addr], &src->data[src_addr], n);
    return;
  }
  wasm_rt_dax_quiesce_t* q = wasm_rt_dax_enter2(
      WASM_RT_DAX_VIEW(dest), dest_addr, WASM_RT_DAX_VIEW(src), src_addr, n);
  wasm_rt_bulk_memmove(&dest->data[dest_addr], &src->data[src_addr], n);
  wasm_rt_dax_exit(q);
#else
  MEM_RANGE_CHECK(dest, dest_addr, n, true);
  MEM_RANGE_CHECK(src, src_addr, n, false);
  wasm_rt_bulk_memmove(&dest->data[dest_addr], &src->data[src_addr], n);
#endif
}

static inline void memory_init(wasm_rt_memory_t* dest,
                               const u8* src,
                               u32 src_size,
                               u64 dest_addr,
                               u32 src_addr,
                               u32 n) {
  if (UNLIKELY(src_addr + (uint64_t)n > src_size))
    TRAP(OOB);
  LOAD_DATA((*dest), dest_addr, src + src_addr, n);
}

#ifdef WASM_RT_C11_AVAILABLE
static inline void memory_fill_shared(wasm_rt_shared_memory_t* mem,
                                      u64 d,
                                      u32 val,
                                      u64 n) {
#ifdef WASM_RT_DAX
  if (LIKELY(n <= mem->size && d <= mem->size - n)) {
    wasm_rt_bulk_memset((void*)(uintptr_t)&mem->data[d], val, n);
    return;
  }
  wasm_rt_dax_quiesce_t* q = WASM_RT_DAX_ENTER(mem, d, n, true);
  wasm_rt_bulk_memset((void*)(uintptr_t)&mem->data[d], val, n);
  wasm_rt_dax_exit(q);
#else
  MEM_RANGE_CHECK(mem, d, n, true);
  wasm_rt_bulk_memset((void*)(uintptr_t)&mem->data[d], val, n);
#endif
}

static inline void memory_copy_shared(wasm_rt_shared_memory_t* dest,
                                      const wasm_rt_shared_memory_t* src,
                                      u64 dest_addr,
                                      u64 src_addr,
                                      u64 n) {
#ifdef WASM_RT_DAX
  if (LIKELY(n <= dest->size && dest_addr <= dest->size - n &&
             n <= src->size && src_addr <= src->size - n)) {
    wasm_rt_bulk_memmove((void*)(uintptr_t)&dest->data[dest_addr],
            (const void*)(uintptr_t)&src->data[src_addr], n);
    return;
  }
  wasm_rt_dax_quiesce_t* q = wasm_rt_dax_enter2(
      WASM_RT_DAX_VIEW(dest), dest_addr, WASM_RT_DAX_VIEW(src), src_addr, n);
  wasm_rt_bulk_memmove((void*)(uintptr_t)&dest->data[dest_addr],
          (const void*)(uintptr_t)&src->data[src_addr], n);
  wasm_rt_dax_exit(q);
#else
  MEM_RANGE_CHECK(dest, dest_addr, n, true);
  MEM_RANGE_CHECK(src, src_addr, n, false);
  wasm_rt_bulk_memmove((void*)(uintptr_t)&dest->data[dest_addr],
          (const void*)(uintptr_t)&src->data[src_addr], n);
#endif
}

static inline void memory_copy_shared_src_unshared(wasm_rt_shared_memory_t* dest,
                                                   const wasm_rt_memory_t* src,
                                                   u64 dest_addr,
                                                   u64 src_addr,
                                                   u64 n) {
#ifdef WASM_RT_DAX
  if (LIKELY(n <= dest->size && dest_addr <= dest->size - n &&
             n <= src->size && src_addr <= src->size - n)) {
    wasm_rt_bulk_memmove((void*)(uintptr_t)&dest->data[dest_addr], &src->data[src_addr], n);
    return;
  }
  wasm_rt_dax_quiesce_t* q = wasm_rt_dax_enter2(
      WASM_RT_DAX_VIEW(dest), dest_addr, WASM_RT_DAX_VIEW(src), src_addr, n);
  wasm_rt_bulk_memmove((void*)(uintptr_t)&dest->data[dest_addr], &src->data[src_addr], n);
  wasm_rt_dax_exit(q);
#else
  MEM_RANGE_CHECK(dest, dest_addr, n, true);
  MEM_RANGE_CHECK(src, src_addr, n, false);
  wasm_rt_bulk_memmove((void*)(uintptr_t)&dest->data[dest_addr], &src->data[src_addr], n);
#endif
}

static inline void memory_copy_unshared_src_shared(
    wasm_rt_memory_t* dest,
    const wasm_rt_shared_memory_t* src,
    u64 dest_addr,
    u64 src_addr,
    u64 n) {
#ifdef WASM_RT_DAX
  if (LIKELY(n <= dest->size && dest_addr <= dest->size - n &&
             n <= src->size && src_addr <= src->size - n)) {
    wasm_rt_bulk_memmove(&dest->data[dest_addr],
            (const void*)(uintptr_t)&src->data[src_addr], n);
    return;
  }
  wasm_rt_dax_quiesce_t* q = wasm_rt_dax_enter2(
      WASM_RT_DAX_VIEW(dest), dest_addr, WASM_RT_DAX_VIEW(src), src_addr, n);
  wasm_rt_bulk_memmove(&dest->data[dest_addr],
          (const void*)(uintptr_t)&src->data[src_addr], n);
  wasm_rt_dax_exit(q);
#else
  MEM_RANGE_CHECK(dest, dest_addr, n, true);
  MEM_RANGE_CHECK(src, src_addr, n, false);
  wasm_rt_bulk_memmove(&dest->data[dest_addr],
          (const void*)(uintptr_t)&src->data[src_addr], n);
#endif
}

static inline void memory_init_shared(wasm_rt_shared_memory_t* dest,
                                      const u8* src,
                                      u32 src_size,
                                      u64 dest_addr,
                                      u32 src_addr,
                                      u32 n) {
  if (UNLIKELY(src_addr + (uint64_t)n > src_size))
    TRAP(OOB);
  LOAD_DATA((*dest), dest_addr, src + src_addr, n);
}
#endif

typedef enum {
  RefFunc,
  RefNull,
  GlobalGet,
  RefImportFunc
} wasm_elem_segment_expr_type_t;

typedef struct {
  wasm_elem_segment_expr_type_t expr_type;
  wasm_rt_func_type_t type;
  wasm_rt_function_ptr_t func;
  wasm_rt_tailcallee_t func_tailcallee;
  size_t module_offset;
} wasm_elem_segment_expr_t;

static inline void funcref_table_init(wasm_rt_funcref_table_t* dest,
                                      const wasm_elem_segment_expr_t* src,
                                      u32 src_size,
                                      u64 dest_addr,
                                      u32 src_addr,
                                      u32 n,
                                      void* module_instance) {
  if (UNLIKELY(src_addr + (uint64_t)n > src_size))
    TRAP(OOB);
  RANGE_CHECK(dest, dest_addr, n);
  for (u32 i = 0; i < n; i++) {
    const wasm_elem_segment_expr_t* const src_expr = &src[src_addr + i];
    wasm_rt_funcref_t* const dest_val = &(dest->data[dest_addr + i]);
    switch (src_expr->expr_type) {
      case RefFunc:
        *dest_val = (wasm_rt_funcref_t){
            src_expr->type, src_expr->func, src_expr->func_tailcallee,
            (char*)module_instance + src_expr->module_offset};
        break;
      case RefImportFunc:
        *dest_val = (wasm_rt_funcref_t){
            src_expr->type, src_expr->func, src_expr->func_tailcallee,
            *(void**)((char*)module_instance + src_expr->module_offset)};
        break;
      case RefNull:
        *dest_val = wasm_rt_funcref_null_value;
        break;
      case GlobalGet:
        *dest_val = **(wasm_rt_funcref_t**)((char*)module_instance +
                                            src_expr->module_offset);
        break;
    }
  }
}

// Currently wasm2c only supports initializing externref tables with ref.null.
static inline void externref_table_init(wasm_rt_externref_table_t* dest,
                                        u32 src_size,
                                        u64 dest_addr,
                                        u32 src_addr,
                                        u32 n) {
  if (UNLIKELY(src_addr + (uint64_t)n > src_size))
    TRAP(OOB);
  RANGE_CHECK(dest, dest_addr, n);
  for (u32 i = 0; i < n; i++) {
    dest->data[dest_addr + i] = wasm_rt_externref_null_value;
  }
}

#define DEFINE_TABLE_COPY(type)                                              \
  static inline void type##_table_copy(wasm_rt_##type##_table_t* dest,       \
                                       const wasm_rt_##type##_table_t* src,  \
                                       u64 dest_addr, u64 src_addr, u64 n) { \
    RANGE_CHECK(dest, dest_addr, n);                                         \
    RANGE_CHECK(src, src_addr, n);                                           \
    wasm_rt_bulk_memmove(dest->data + dest_addr, src->data + src_addr,       \
                         n * sizeof(wasm_rt_##type##_t));                    \
  }

DEFINE_TABLE_COPY(funcref)
DEFINE_TABLE_COPY(externref)

#define DEFINE_TABLE_GET(type)                        \
  static inline wasm_rt_##type##_t type##_table_get(  \
      const wasm_rt_##type##_table_t* table, u64 i) { \
    if (UNLIKELY(i >= table->size))                   \
      TRAP(OOB);                                      \
    return table->data[i];                            \
  }

DEFINE_TABLE_GET(funcref)
DEFINE_TABLE_GET(externref)

#define DEFINE_TABLE_SET(type)                                               \
  static inline void type##_table_set(const wasm_rt_##type##_table_t* table, \
                                      u64 i, const wasm_rt_##type##_t val) { \
    if (UNLIKELY(i >= table->size))                                          \
      TRAP(OOB);                                                             \
    table->data[i] = val;                                                    \
  }

DEFINE_TABLE_SET(funcref)
DEFINE_TABLE_SET(externref)

#define DEFINE_TABLE_FILL(type)                                               \
  static inline void type##_table_fill(const wasm_rt_##type##_table_t* table, \
                                       u64 d, const wasm_rt_##type##_t val,   \
                                       u64 n) {                               \
    RANGE_CHECK(table, d, n);                                                 \
    for (uint32_t i = d; i < d + n; i++) {                                    \
      table->data[i] = val;                                                   \
    }                                                                         \
  }

DEFINE_TABLE_FILL(funcref)
DEFINE_TABLE_FILL(externref)

#if defined(__GNUC__) || defined(__clang__)
#define FUNC_TYPE_DECL_EXTERN_T(x) extern const char* const x
#define FUNC_TYPE_EXTERN_T(x) const char* const x
#define FUNC_TYPE_T(x) static const char* const x
#else
#define FUNC_TYPE_DECL_EXTERN_T(x) extern const char x[]
#define FUNC_TYPE_EXTERN_T(x) const char x[]
#define FUNC_TYPE_T(x) static const char x[]
#endif

#if (__STDC_VERSION__ < 201112L) && !defined(static_assert)
#define static_assert(X) \
  extern int(*assertion(void))[!!sizeof(struct { int x : (X) ? 2 : -1; })];
#endif

#ifdef _MSC_VER
#define WEAK_FUNC_DECL(func, fallback)                             \
  __pragma(comment(linker, "/alternatename:" #func "=" #fallback)) \
                                                                   \
      void                                                         \
      fallback(void** instance_ptr, void* tail_call_stack,         \
               wasm_rt_tailcallee_t* next)
#else
#define WEAK_FUNC_DECL(func, fallback)                                        \
  __attribute__((weak)) void func(void** instance_ptr, void* tail_call_stack, \
                                  wasm_rt_tailcallee_t* next)
#endif
