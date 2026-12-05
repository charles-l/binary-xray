#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

/* Three functions with roughly 8:2:1 cost, run from several threads.
 *   usage: hotspots [threads=4] [seconds=60] */

static double now(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec + ts.tv_nsec / 1e9;
}

__attribute__((noinline)) long heavy(long n) {
    long acc = 0;
    for (long i = 0; i < n; i++) {
        if (i % 3 == 0)
            acc += i * 2;
        else
            acc -= 1;
    }
    return acc;
}

__attribute__((noinline)) long medium(long n) {
    long acc = 0;
    for (long i = 0; i < n; i++)
        acc ^= i * 7;
    return acc;
}

__attribute__((noinline)) long light(long n) {
    long acc = 0;
    for (long i = 0; i < n; i++)
        acc += i;
    return acc;
}

static double seconds = 60;
static long calls[3];

/* hide n from the optimizer, so -O2 can neither fold nor hoist the calls */
static long opaque(long n) {
    __asm__ volatile("" : "+r"(n));
    return n;
}

static void *worker(void *arg) {
    long sink = 0;
    double end = now() + seconds;
    while (now() < end) {
        sink += heavy(opaque(8000));
        sink += medium(opaque(2000));
        sink += light(opaque(1000));
        __atomic_add_fetch(&calls[0], 1, __ATOMIC_RELAXED);
    }
    return (void *)sink;
}

int main(int argc, char **argv) {
    int nthreads = argc > 1 ? atoi(argv[1]) : 4;
    if (argc > 2) seconds = atof(argv[2]);
    pthread_t t[64];
    for (int i = 0; i < nthreads; i++) pthread_create(&t[i], NULL, worker, NULL);
    for (int i = 0; i < nthreads; i++) pthread_join(t[i], NULL);
    printf("iterations=%ld (heavy/medium/light calls each)\n", calls[0]);
    return 0;
}
