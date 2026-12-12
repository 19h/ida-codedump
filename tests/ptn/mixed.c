/* Mix floating-point and pointer arguments with the known modf prototype. */
#include <math.h>

__attribute__((noinline)) double mixed(double value, double *out) {
    double fraction = modf(value, out);
    return fraction + *out;
}

int main(int argc, char **argv) {
    double whole;
    return (int)mixed((double)argc + 0.25, &whole);
}
