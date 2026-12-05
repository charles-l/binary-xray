/* A faster heavy() for examples/hotspots.c, to try bxtop's live A/B:
 *   cc -O2 -shared -fPIC examples/hotspots_fast.c -o hotspots_fast.so
 *   bxtop --dump --focus heavy --ab ./hotspots_fast.so:heavy_fast --wait 2
 * Same result as heavy(): the loop in closed form. */
long heavy_fast(long n) {
    if (n <= 0) return 0;
    long k = (n + 2) / 3; /* multiples of 3 below n */
    return 3 * k * (k - 1) - (n - k);
}
