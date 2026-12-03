#ifdef PRINT_EXEC_TIME
#pragma once

#include <stdio.h>
#include <stdint.h>
#include <time.h>
//#ifdef _WIN32
//#include <windows.h>
//#endif

/* microseconds since Unix epoch (wall clock) */
static int64_t now_us(void)
{
#ifdef _WIN32
    FILETIME ft;
    ULARGE_INTEGER u;
    GetSystemTimePreciseAsFileTime(&ft);
    u.LowPart  = ft.dwLowDateTime;
    u.HighPart = ft.dwHighDateTime;
    /* FILETIME: 100ns ticks since 1601 -> us since 1970 */
    return (int64_t)(u.QuadPart / 10ULL) - 11644473600000000LL;
#else
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (int64_t)ts.tv_sec * 1000000LL + ts.tv_nsec / 1000;
#endif
}

////
///// "YYYY-MM-DD HH:MM:SS.uuuuuu" in local time; buf >= 27 bytes
////
//static void fmt_date_time_us(int64_t us, char *buf, size_t n)
//{
//    time_t s = (time_t)(us / 1000000LL);
//    struct tm tm;
//#ifdef _WIN32
//    localtime_s(&tm, &s);
//#else
//    localtime_r(&s, &tm);
//#endif
//    size_t l = strftime(buf, n, "%Y-%m-%d %H:%M:%S", &tm);
//    snprintf(buf + l, n - l, ".%06d", (int)(us % 1000000LL));
//}

//
// "HH:MM:SS.uuuuuu" in local time; buf >= 16 bytes
//
static void fmt_time_us(int64_t us, char *buf, size_t n)
{
    time_t s = (time_t)(us / 1000000LL);
    struct tm tm;
#ifdef _WIN32
    localtime_s(&tm, &s);
#else
    localtime_r(&s, &tm);
#endif
    size_t l = strftime(buf, n, "%H:%M:%S", &tm);
    snprintf(buf + l, n - l, ".%06d", (int)(us % 1000000LL));
}

static int64_t timing_begin(const char *label)
{
    char b[32];
    int64_t t = now_us();
    fmt_time_us(t, b, sizeof(b));
    printf("%sstart: %s\n", label, b);
    return t;
}

static int64_t timing_end(const char *label, int64_t t0)
{
    char b[32];
    int64_t t1 = now_us();
    int64_t d  = t1 - t0;
    fmt_time_us(t1, b, sizeof(b));
    printf("%send: %s\n", label, b);
    printf("%sdelta: %lld.%06lld s\n", label,
           (long long)(d / 1000000LL), (long long)(d % 1000000LL));

    return d;
}
#endif
