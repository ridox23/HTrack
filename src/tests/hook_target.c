// SPDX-License-Identifier: GPL-2.0-only
/*
 * Target process for the hongfrida integration test.
 *
 * It prints its own hook address, allows any tracer (the Yama equivalent of a
 * debuggable app), then calls the hookable function twice a second and reports
 * the result, so a test can tell whether a "ret=" hook actually replaced the
 * return value. With --idle it never calls the function, which lets the test
 * patch the code bytes without anything executing them.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <time.h>
#include <unistd.h>

__attribute__((noinline, used)) int hong_target_check(int magic)
{
    return magic == 0x41 ? 1 : 0;
}

static double now_ms(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1e6;
}

/*
 * --bench MS: call the function as fast as possible for MS milliseconds and
 * print the achieved rate. This is the denominator for the hook overhead: run
 * it once plain and once with an inline hook installed, and the difference is
 * what the engine costs per call (not per syscall - the whole point of the
 * inline design is that there is no syscall on the hot path).
 *
 * The argument comes from a volatile global on purpose. With a literal
 * argument the compiler proves the callee returns a constant, hoists it out of
 * the loop and the "benchmark" measures an empty loop at 448M calls/s - which
 * is exactly what the first version of this did.
 *
 * `sink` doubles as proof the hook fired: with --ret 1 installed it equals the
 * number of calls, without it stays 0.
 */
static volatile int g_magic = 0x42;

static int bench(int ms)
{
    double t0 = now_ms(), t1;
    unsigned long calls = 0;
    volatile int sink = 0;

    do {
        for (int i = 0; i < 4096; ++i)
            sink += hong_target_check(g_magic);
        calls += 4096;
        t1 = now_ms();
    } while (t1 - t0 < (double)ms);
    printf("bench calls=%lu ms=%.1f rate=%.0f calls/s sink=%d\n", calls, t1 - t0,
           (double)calls / ((t1 - t0) / 1000.0), sink);
    return 0;
}

int main(int argc, char **argv)
{
    struct timespec pause = { 0, 100 * 1000 * 1000 };
    const int idle = argc > 1 && strcmp(argv[1], "--idle") == 0;
    unsigned i;

    setvbuf(stdout, NULL, _IONBF, 0);
#ifdef PR_SET_PTRACER_ANY
    (void)prctl(PR_SET_PTRACER, PR_SET_PTRACER_ANY, 0, 0, 0);
#endif
    if (argc > 2 && strcmp(argv[1], "--bench") == 0)
        return bench(atoi(argv[2]));
    printf("target=0x%llx pid=%d\n", (unsigned long long)(uintptr_t)&hong_target_check,
           (int)getpid());
    for (i = 0; i < 400; ++i) {
        if (!idle)
            printf("result=%d\n", hong_target_check(0x42));
        nanosleep(&pause, NULL);
    }
    return 0;
}