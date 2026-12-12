// Freestanding 64-bit fixture. Build without stripping the function names.
typedef unsigned long long Word;
typedef const unsigned char *Bytes;
#define NOINLINE __attribute__((noinline))

Bytes volatile last;
volatile Word value;

NOINLINE void save(Bytes address) { last = address; value = *address; }
NOINLINE void consume(Word bits) { value = bits; }

NOINLINE void backwards(Bytes p) {
    consume(*p);
    save(p - 1);
    save(p - 12);
    save(p - 65536);
}

NOINLINE void forwards(Bytes p) {
    consume(*p);
    save(p + 0xFFFFFFFFULL);
    save(p + 0x100000000ULL);
}

NOINLINE void pair(const Word *p) {
    Word first = p[-2], second = p[-1];
    consume(first);
    consume(second);
}

NOINLINE void scalar(Word x) {
    consume(0xFFFFFFFD);
    consume(x + 0xFFFFFFFFULL);
}

int main(void) {
    static const Word data[2] = { 1, 2 };
    pair(data + 2);
    scalar(value);
    return 0;
}
