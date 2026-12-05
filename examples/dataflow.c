#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

/* Memory access patterns and values for bxtop's dataflow view (v):
 * a sequential walk, a strided one, pointer chasing, and a division.
 *   usage: dataflow [seconds=60] */

#define N (1 << 20)

static double now(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec + ts.tv_nsec / 1e9;
}

/* hide a value from the optimizer, so -O2 can't fold or hoist the calls */
static long opaque(long x) {
    __asm__ volatile("" : "+r"(x));
    return x;
}

__attribute__((noinline)) long walk(const long *a, long n, long step, long div) {
    long acc = 0;
    for (long i = 0; i < n; i += step) acc += a[i] / div; /* stride: step * 8 bytes */
    return acc;
}

__attribute__((noinline)) long chase(const long *next, long start, long steps) {
    long p = start;
    for (long i = 0; i < steps; i++) p = next[p]; /* random */
    return p;
}

int main(int argc, char **argv) {
    double seconds = argc > 1 ? atof(argv[1]) : 60;
    long *a = malloc(N * sizeof(long)), *next = malloc(N * sizeof(long));
    for (long i = 0; i < N; i++) a[i] = i, next[i] = i;
    srand(1);
    for (long i = N - 1; i > 0; i--) { /* a random cycle */
        long j = rand() % i, t = next[i];
        next[i] = next[j], next[j] = t;
    }
    long sink = 0, rounds = 0;
    double end = now() + seconds;
    while (now() < end) {
        sink += walk(a, opaque(N), opaque(1), opaque(3));
        sink += walk(a, opaque(N), opaque(16), opaque(3));
        sink += chase(next, rounds & 1023, 1 << 16);
        rounds++;
    }
    printf("rounds=%ld (%ld)\n", rounds, sink);
    return 0;
}
