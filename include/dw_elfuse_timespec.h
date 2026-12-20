/*
 * Guest timespec arithmetic, selected functions from elfuse/src/proved/timespec.h.
 * Copyright 2026 elfuse contributors
 * SPDX-License-Identifier: Apache-2.0
 * Adaptation: header excerpt, original function bodies unchanged; proof
 * annotations omitted. See ELFUSE-D2-PROVENANCE.txt and ELFUSE-LICENSE.txt.
 */
#pragma once
#include <stdint.h>
#define TIMESPEC_NSEC_PER_SEC 1000000000LL
#define TIMESPEC_NSEC_PER_MSEC 1000000LL
#define TIMESPEC_SEC_MAX (INT64_MAX / TIMESPEC_NSEC_PER_SEC)
_Static_assert(TIMESPEC_NSEC_PER_SEC == 1000LL * TIMESPEC_NSEC_PER_MSEC,
               "the two scales must agree or the ms conversion drifts");
_Static_assert(TIMESPEC_SEC_MAX > 0,
               "the saturation bound must leave a usable range");
static inline int timespec_valid(int64_t sec, int64_t nsec)
{
    return sec >= 0 && nsec >= 0 && nsec < TIMESPEC_NSEC_PER_SEC;
}
static inline int64_t timespec_to_ns_sat(int64_t sec, int64_t nsec)
{
    if (sec < 0 || nsec < 0)
        return 0;
    if (sec > TIMESPEC_SEC_MAX)
        return INT64_MAX;
    int64_t whole = sec * TIMESPEC_NSEC_PER_SEC;
    if (nsec > INT64_MAX - whole)
        return INT64_MAX;
    return whole + nsec;
}
static inline int timespec_to_poll_ms(int64_t sec, int64_t nsec)
{
    int64_t ns = timespec_to_ns_sat(sec, nsec);
    int64_t ms = ns / TIMESPEC_NSEC_PER_MSEC;
    if (ns % TIMESPEC_NSEC_PER_MSEC != 0)
        ms++;
    if (ms > INT32_MAX)
        return INT32_MAX;
    return (int) ms;
}
