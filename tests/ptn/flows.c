// Freestanding. Also builds as C++ and for targets without a C runtime.
typedef unsigned long long Word;
#define NOINLINE __attribute__((noinline))

volatile Word total;
volatile Word sample;
volatile Word slots[8];
Word *cursor;

NOINLINE Word observe(Word n) {
    total = n;
    return total;
}

NOINLINE Word take_pointer(const Word *p) {
    return observe(*p);
}

NOINLINE Word advance(const Word *p) {
    return take_pointer(p + 2);
}

NOINLINE Word probe(const Word *p, int i, Word x) {
    Word local = x;
    observe(p[-3]);
    observe(p[2]);
    observe(p[i]);
    observe((unsigned char)x);
    observe(x + 37);
    observe(x ^ 0xAA);
    observe(1ULL << (x & 63));
    observe(x ? 19 : 23);
#if __SIZEOF_POINTER__ == 8
    observe(100 / (x | 1));
#endif
    observe(x + sample);
    observe(0xFEDCBA9876543210ULL);
    observe(0);
    take_pointer(&local);
    take_pointer(p - 1);
    return advance(p);
}

NOINLINE void write_only(Word value) {
    sample = value;
    slots[2] = value;
    *cursor = value;
}

NOINLINE void update(Word value) {
    sample++;
    total ^= value;
    slots[3] += value;
}

NOINLINE Word branch_a(Word x) {
    volatile Word v = 7;
    return observe(v + x);
}

NOINLINE Word branch_b(Word x) {
    volatile Word v = 7;
    return observe(v ^ x);
}

NOINLINE Word indirect(Word (*cb)(Word), Word x) {
    Word r = cb(x);
    return observe(r);
}

int main(int argc, char **argv) {
    static Word data[16];
    cursor = data;
    write_only(argc);
    update(argc);
    branch_a(argc);
    branch_b(argc);
    indirect(observe, argc);
    return (int)probe(data + 4, argc & 3, (unsigned char)argv[0][0]);
}
