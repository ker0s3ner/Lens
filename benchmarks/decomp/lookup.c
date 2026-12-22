#include <stdint.h>

__attribute__((noinline, used))
int lookup_signed(unsigned x) {
    switch (x) {
    case 0: return 3; case 1: return 19; case 2: return -5; case 3: return 12;
    case 4: return 8; case 5: return 91; case 6: return 42; case 7: return -9;
    default: return 0;
    }
}

__attribute__((noinline, used))
unsigned lookup_wide(unsigned x) {
    switch (x) {
    case 0: return 0x80000000u; case 1: return 0x12345678u;
    case 2: return 0xdeadbeefu; case 3: return 0x98765432u;
    case 4: return 0x76543210u; case 5: return 0xabcdef01u;
    case 6: return 0x87654321u; case 7: return 0xfedcba98u;
    default: return 0;
    }
}

int main(void) { return 0; }
