/* Executable definitions for the SIMD helpers used by the memory fixture.
   This header is a test adapter, not a general intrinsic implementation. */
#include <stdint.h>
typedef int32_t __m128 __attribute__((ext_vector_type(4), aligned(1)));
typedef __m128 uint8x16_t;
typedef __m128 __m128i;
typedef int32_t __m256i __attribute__((ext_vector_type(8), aligned(1)));
typedef int32_t __m512i __attribute__((ext_vector_type(16), aligned(1)));

static __m128 __a64_vector_movi_2d(uint64_t x) {
    union { uint64_t q[2]; __m128 v; } u = {{x, x}};
    return u.v;
}
static __m128 __a64_vector_add_4s(__m128 a, __m128 b) { return a + b; }
static __m128 __a64_vector_sub_4s(__m128 a, __m128 b) { return a - b; }
static __m128 __a64_vector_cmgt_4s(__m128 a, int32_t b) { return a > b; }
static uint32_t __a64_vector_addv_4s(__m128 a) {
    return (uint32_t)a[0] + (uint32_t)a[1] + (uint32_t)a[2] + (uint32_t)a[3];
}
static __m128 __a64_insert_s(__m128 a, uint32_t value, unsigned lane) {
    a[lane & 3] = value;
    return a;
}
static __m128 __Paddd(__m128 a, __m128 b) { return a + b; }
static __m128 __Psubd(__m128 a, __m128 b) { return a - b; }
static __m128 __Pcmpgtd(__m128 a, __m128 b) { return a > b; }
static __m128 __pshufd(__m128 a, unsigned imm) {
    __m128 result;
    for (unsigned i = 0; i < 4; ++i) result[i] = a[(imm >> (2 * i)) & 3];
    return result;
}
static uint32_t __x86_extract_u32(__m128 a) { return (uint32_t)a[0]; }
