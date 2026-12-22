#include <cstdint>

extern "C" __attribute__((noinline, used))
int lens_callback(int (*fn)(int), int value) { return fn(value); }

extern "C" __attribute__((noinline, used))
int lens_callback_multi(int (*fn)(int, const char *, long), int value) {
    return fn(value, "test", 7);
}

extern "C" __attribute__((noinline, used))
int lens_ref(int &&value) { return value + 1; }
int lens_lref(const int &value) { return value + 2; }
int lens_array_ref(int (&values)[4], int index) { return values[index]; }
int lens_callback_ref(int (&callback)(int), int value) { return callback(value); }
const int &lens_return_ref(const int &value) { return value; }

extern "C" __attribute__((noinline, used))
int lens_row(const int (*rows)[4], int index) { return rows[index][2]; }

extern "C" __attribute__((noinline, used))
int lens_nested_callback(int (*outer)(int (*inner)(int)), int (*inner)(int)) {
    return outer(inner);
}

extern "C" __attribute__((noinline, used))
auto lens_return_callback(int (*callback)(int)) -> int (*)(int) { return callback; }

struct LensPair { uint64_t first, second; };
extern "C" __attribute__((noinline, used))
int lens_after_pair(LensPair pair, int tail) { return tail + 3; }
extern "C" __attribute__((noinline, used))
uint64_t lens_pair_sum(LensPair pair, uint64_t tail) { return pair.first + pair.second + tail; }
struct LensFloatPair { float first, second; };
struct LensDoubleQuad { double a, b, c, d; };
struct LensNestedFloat { LensFloatPair left, right; };
struct LensFloatArray { float values[2][2]; };
struct LensPairArray { LensFloatPair pairs[2]; };
extern "C" __attribute__((noinline, used))
float lens_float_pair(LensFloatPair pair, float tail) { return pair.first + pair.second + tail; }
extern "C" __attribute__((noinline, used))
double lens_double_quad(LensDoubleQuad quad, double tail) { return quad.a + quad.d + tail; }
extern "C" __attribute__((noinline, used))
float lens_nested_float(LensNestedFloat value, float tail) {
    return value.left.second + value.right.first + tail;
}
extern "C" __attribute__((noinline, used))
float lens_float_array(LensFloatArray value, float tail) {
    return value.values[0][1] + value.values[1][0] + tail;
}
extern "C" __attribute__((noinline, used))
float lens_pair_array(LensPairArray value, float tail) {
    return value.pairs[0].second + value.pairs[1].first + tail;
}
extern "C" __attribute__((noinline, used))
LensFloatPair lens_make_float_pair(float first, float second) { return {first + 1, second + 2}; }
extern "C" __attribute__((noinline, used))
LensNestedFloat lens_make_nested(float a, float b, float c, float d) { return {{a, b}, {c, d}}; }
extern "C" __attribute__((noinline, used))
LensPair lens_make_words(uint64_t a, uint64_t b) { return {a + 1, b + 2}; }
extern "C" __attribute__((noinline, used))
LensDoubleQuad lens_make_doubles(double a, double b, double c, double d) { return {a, b, c, d}; }
struct LensMixedReturn { int8_t a; uint8_t b; int16_t c; uint32_t d; uint64_t e; };
extern "C" __attribute__((noinline, used))
LensMixedReturn lens_make_mixed(int8_t a, uint8_t b, int16_t c, uint32_t d, uint64_t e) {
    return {a, b, c, d, e};
}
struct LensSmallRecord { int16_t a; uint8_t b, c; };
struct LensNestedReturn { LensSmallRecord items[2]; uint64_t tail; };
extern "C" __attribute__((noinline, used))
LensNestedReturn lens_make_record_array(int16_t a, uint8_t b, uint8_t c,
                                        int16_t d, uint8_t e, uint8_t f, uint64_t tail) {
    return {{{a, b, c}, {d, e, f}}, tail};
}
extern "C" __attribute__((noinline, used))
int64_t lens_sum_record_array(LensNestedReturn value, int64_t extra) {
    return value.items[0].a + value.items[0].b + value.items[1].a + value.items[1].c
        + static_cast<int64_t>(value.tail) + extra;
}
extern "C" __attribute__((noinline, used))
int64_t lens_forward_record_array(LensNestedReturn value, int64_t extra) {
    return lens_sum_record_array(value, extra) + 1;
}
extern "C" __attribute__((noinline, used))
float lens_forward_float_pair(LensFloatPair value, float tail) {
    return lens_float_pair(value, tail) + 1;
}
extern "C" __attribute__((noinline, used))
LensNestedReturn lens_adjust_record_result(int16_t a, uint8_t b, uint8_t c,
    int16_t d, uint8_t e, uint8_t f, uint64_t tail) {
    LensNestedReturn result = lens_make_record_array(a, b, c, d, e, f, tail);
    result.tail += 1;
    return result;
}
extern "C" __attribute__((noinline, used))
LensFloatPair lens_adjust_float_result(float a, float b) {
    LensFloatPair result = lens_make_float_pair(a, b);
    result.first += 3;
    return result;
}
extern "C" __attribute__((noinline, used))
int64_t lens_stack_record(uint64_t a, uint64_t b, uint64_t c, uint64_t d,
    uint64_t e, uint64_t f, uint64_t g, uint64_t h, LensNestedReturn value, int64_t tail) {
    return static_cast<int64_t>(a + b + c + d + e + f + g + h)
        + value.items[0].a + value.items[1].c + static_cast<int64_t>(value.tail) + tail;
}
extern "C" __attribute__((noinline, used))
int64_t lens_send_stack_record(LensNestedReturn value, int64_t tail) {
    return lens_stack_record(1, 2, 3, 4, 5, 6, 7, 8, value, tail) + 1;
}
extern "C" __attribute__((noinline, used))
float lens_stack_float(float a, float b, float c, float d, float e, float f,
                       float g, float h, LensFloatPair value, float tail) {
    return a + b + c + d + e + f + g + h + value.first + value.second + tail;
}
extern "C" __attribute__((noinline, used))
float lens_send_stack_float(LensFloatPair value, float tail) {
    return lens_stack_float(1, 2, 3, 4, 5, 6, 7, 8, value, tail) + 1;
}

int main() { return 0; }

extern "C" {
__attribute__((used)) volatile int lens_volatile_value;
__attribute__((used)) int * const lens_const_pointer = nullptr;
__attribute__((used)) const volatile int *lens_cv_pointee;
__attribute__((used)) int (* const lens_const_callback)(int) = nullptr;
__attribute__((used)) int (**lens_callback_slot)(int) = nullptr;
__attribute__((used)) const int (**lens_row_slot)[4] = nullptr;
__attribute__((used)) int (* const *lens_const_callback_slot)(int) = nullptr;
__attribute__((used)) int (*lens_callbacks[2][3])(int);
__attribute__((used)) int (* const lens_const_callbacks[2])(int) = {nullptr, nullptr};
__attribute__((used)) int lens_matrix[2][3];
struct LensDeclarators {
    int values[3];
    int (*callback)(int);
    int (*callbacks[3])(int);
    unsigned flags : 3;
};
__attribute__((used)) LensDeclarators lens_declarators;
struct LensNullRecord { decltype(nullptr) value; int number; };
__attribute__((used)) LensNullRecord lens_null_record{nullptr, 3};
enum class LensWide : uint64_t { Low = 1, High = UINT64_C(0x8000000000000000), Max = UINT64_MAX };
__attribute__((used)) LensWide lens_wide = LensWide::Max;
}

extern "C" __attribute__((noinline, used))
int lens_invoke_callback(int (*callback)(int, float), int value, float scale) {
    return callback(value, scale) + 1;
}
extern "C" __attribute__((noinline, used))
float lens_invoke_float_callback(float (*callback)(float, int), float value, int count) {
    return callback(value, count) + 1.0f;
}

extern "C" __attribute__((noinline, used))
float lens_callback_record(float (*callback)(LensFloatPair, float), LensFloatPair value, float tail) {
    return callback(value, tail) + 1;
}
extern "C" __attribute__((noinline, used))
LensPair lens_callback_pair(LensPair (*callback)(uint64_t, uint64_t), uint64_t a, uint64_t b) {
    LensPair result = callback(a, b);
    result.second += 3;
    return result;
}

extern "C" __attribute__((noinline, used))
int lens_callback_tail(int (*callback)(int, float), int value, float scale) {
    return callback(value, scale);
}
extern "C" __attribute__((noinline, used))
float lens_callback_tail_float(float (*callback)(float, int), float value, int count) {
    return callback(value, count);
}

extern "C" __attribute__((noinline, used))
float lens_callback_tail_record(float (*callback)(LensFloatPair, float), LensFloatPair value, float tail) {
    return callback(value, tail);
}

extern "C" __attribute__((noinline, used))
float lens_callback_tail_stack_float(
    float (*callback)(float, float, float, float, float, float, float, float, float),
    float a, float b, float c, float d, float e, float f, float g, float h, float i) {
    return callback(a, b, c, d, e, f, g, h, i);
}
extern "C" __attribute__((noinline, used))
int64_t lens_callback_tail_stack_int(
    int64_t (*callback)(int64_t, int64_t, int64_t, int64_t, int64_t, int64_t, int64_t, int64_t, int64_t),
    int64_t a, int64_t b, int64_t c, int64_t d, int64_t e, int64_t f, int64_t g, int64_t h, int64_t i) {
    return callback(a, b, c, d, e, f, g, h, i);
}

extern "C" __attribute__((noinline, used))
float lens_callback_tail_stack_record(
    float (*callback)(float, float, float, float, float, float, float, float, LensFloatPair),
    float a, float b, float c, float d, float e, float f, float g, float h, LensFloatPair pair) {
    return callback(a, b, c, d, e, f, g, h, pair);
}

extern "C" __attribute__((noinline, used))
float lens_tail_stack_forward(float a, float b, float c, float d, float e, float f,
                              float g, float h, LensFloatPair value, float tail) {
    return lens_stack_float(a, b, c, d, e, f, g, h, value, tail);
}
extern "C" __attribute__((noinline, used))
int64_t lens_tail_record_forward(uint64_t a, uint64_t b, uint64_t c, uint64_t d,
                                uint64_t e, uint64_t f, uint64_t g, uint64_t h,
                                LensNestedReturn value, int64_t tail) {
    return lens_stack_record(a,b,c,d,e,f,g,h,value,tail);
}
