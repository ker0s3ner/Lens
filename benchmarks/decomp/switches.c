#include <stdint.h>

volatile int switch_state;

__attribute__((noinline, used))
int switch_dispatch(int selector, int value) {
    switch (selector) {
    case 3: switch_state = value + 1; return value + 11;
    case 4: switch_state = value + 2; return value + 22;
    case 5: switch_state = value + 3; return value + 33;
    case 6: switch_state = value + 4; return value + 44;
    case 7: switch_state = value + 5; return value + 55;
    case 8: switch_state = value + 6; return value + 66;
    case 9: switch_state = value + 7; return value + 77;
    case 10: switch_state = value + 8; return value + 88;
    default: switch_state = -1; return -99;
    }
}

#include "switch_helpers.h"

__attribute__((noinline, used))
int switch_dense(int selector, int value) {
    switch (selector) {
    case 20: return dense_case_0(value);
    case 21: return dense_case_1(value);
    case 22: return dense_case_2(value);
    case 23: return dense_case_3(value);
    case 24: return dense_case_4(value);
    case 25: return dense_case_5(value);
    case 26: return dense_case_6(value);
    case 27: return dense_case_7(value);
    case 28: return dense_case_8(value);
    case 29: return dense_case_9(value);
    case 30: return dense_case_10(value);
    case 31: return dense_case_11(value);
    case 32: return dense_case_12(value);
    case 33: return dense_case_13(value);
    case 34: return dense_case_14(value);
    case 35: return dense_case_15(value);
    default: return selector;
    }
}

int main(void) { return 0; }
