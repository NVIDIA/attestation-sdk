/*
 * SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA Attestation SDK contributors
 * SPDX-License-Identifier: Apache-2.0
 */

#pragma once

// Minimal POSIX compatibility layer.
//
// On POSIX systems this header only includes the usual system headers.
// On Windows it provides the handful of POSIX functions the SDK relies on
// (dynamic library loading, thread-safe UTC time conversion, setenv),
// implemented on top of the Win32 / UCRT equivalents.

#ifdef _WIN32

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef NOGDI
#define NOGDI
#endif
#include <windows.h>

#include <cerrno>
#include <cstdlib>
#include <climits>
#include <cstdio>
#include <ctime>
#include <string>
#include <sys/stat.h>
#include <sys/types.h>

#ifndef RTLD_LAZY
#define RTLD_LAZY 0x0001
#endif
#ifndef RTLD_NOW
#define RTLD_NOW 0x0002
#endif
#ifndef RTLD_LOCAL
#define RTLD_LOCAL 0x0000
#endif
#ifndef RTLD_GLOBAL
#define RTLD_GLOBAL 0x0100
#endif

#ifndef S_ISDIR
#define S_ISDIR(mode) (((mode) & _S_IFMT) == _S_IFDIR)
#endif
#ifndef S_ISREG
#define S_ISREG(mode) (((mode) & _S_IFMT) == _S_IFREG)
#endif

#ifndef EOVERFLOW
#define EOVERFLOW 132
#endif

namespace nvattestation {
namespace platform_compat {

inline std::string& last_dl_error() {
    thread_local std::string error;
    return error;
}

inline void set_last_dl_error(const char* what) {
    DWORD code = GetLastError();
    char buffer[512] = {0};
    DWORD len = FormatMessageA(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
                               nullptr, code, 0, buffer, sizeof(buffer), nullptr);
    while (len > 0 && (buffer[len - 1] == '\r' || buffer[len - 1] == '\n')) {
        buffer[--len] = '\0';
    }
    last_dl_error() = std::string(what) + " (error " + std::to_string(code) + "): " + buffer;
}

} // namespace platform_compat
} // namespace nvattestation

inline void* dlopen(const char* filename, int /*flags*/) {
    // LOAD_LIBRARY_SEARCH_DEFAULT_DIRS excludes the current working directory
    // from the search path, which avoids DLL planting.
    HMODULE handle = LoadLibraryExA(filename, nullptr, LOAD_LIBRARY_SEARCH_DEFAULT_DIRS);
    if (handle == nullptr) {
        nvattestation::platform_compat::set_last_dl_error("LoadLibraryEx failed");
    } else {
        nvattestation::platform_compat::last_dl_error().clear();
    }
    return reinterpret_cast<void*>(handle);
}

inline void* dlsym(void* handle, const char* symbol) {
    FARPROC proc = GetProcAddress(reinterpret_cast<HMODULE>(handle), symbol);
    if (proc == nullptr) {
        nvattestation::platform_compat::set_last_dl_error("GetProcAddress failed");
        return nullptr;
    }
    nvattestation::platform_compat::last_dl_error().clear();
    return reinterpret_cast<void*>(proc);
}

// Like POSIX dlerror(): returns the last error once, then nullptr.
inline const char* dlerror() {
    thread_local std::string reported;
    std::string& error = nvattestation::platform_compat::last_dl_error();
    if (error.empty()) {
        return nullptr;
    }
    reported.swap(error);
    error.clear();
    return reported.c_str();
}

inline int dlclose(void* handle) {
    return FreeLibrary(reinterpret_cast<HMODULE>(handle)) ? 0 : -1;
}

// UTC <-> calendar conversions.
//
// The UCRT functions (_mkgmtime, gmtime_s) only support years up to 3000, but
// X.509 certificates commonly use 9999-12-31T23:59:59Z as "no expiration". The
// conversions below use the proleptic Gregorian civil-date algorithms by
// Howard Hinnant (public domain), valid for the full range of time_t.
namespace nvattestation {
namespace platform_compat {

inline long long days_from_civil(long long y, unsigned m, unsigned d) {
    y -= m <= 2;
    const long long era = (y >= 0 ? y : y - 399) / 400;
    const unsigned yoe = static_cast<unsigned>(y - era * 400);
    const unsigned doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
    const unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + static_cast<long long>(doe) - 719468;
}

inline void civil_from_days(long long z, long long& y, unsigned& m, unsigned& d) {
    z += 719468;
    const long long era = (z >= 0 ? z : z - 146096) / 146097;
    const unsigned doe = static_cast<unsigned>(z - era * 146097);
    const unsigned yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    const unsigned doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    const unsigned mp = (5 * doy + 2) / 153;
    d = doy - (153 * mp + 2) / 5 + 1;
    m = mp < 10 ? mp + 3 : mp - 9;
    y = static_cast<long long>(yoe) + era * 400 + (m <= 2);
}

inline long long floor_div(long long a, long long b) {
    return a / b - ((a % b != 0) && ((a < 0) != (b < 0)));
}

} // namespace platform_compat
} // namespace nvattestation

inline struct tm* gmtime_r(const time_t* timep, struct tm* result) {
    using namespace nvattestation::platform_compat;
    if (timep == nullptr || result == nullptr) {
        errno = EINVAL;
        return nullptr;
    }
    const long long t = static_cast<long long>(*timep);
    const long long days = floor_div(t, 86400);
    const long long secs = t - days * 86400;
    long long year = 0;
    unsigned month = 0, day = 0;
    civil_from_days(days, year, month, day);
    if (year - 1900 > INT_MAX || year - 1900 < INT_MIN) {
        errno = EOVERFLOW;
        return nullptr;
    }
    result->tm_year = static_cast<int>(year - 1900);
    result->tm_mon = static_cast<int>(month) - 1;
    result->tm_mday = static_cast<int>(day);
    result->tm_hour = static_cast<int>(secs / 3600);
    result->tm_min = static_cast<int>((secs % 3600) / 60);
    result->tm_sec = static_cast<int>(secs % 60);
    result->tm_wday = static_cast<int>(floor_div(days + 4, 7) * -7 + days + 4); // 1970-01-01 was a Thursday
    result->tm_yday = static_cast<int>(days - days_from_civil(year, 1, 1));
    result->tm_isdst = 0;
    return result;
}

inline time_t timegm(struct tm* tm) {
    using namespace nvattestation::platform_compat;
    // Normalize the month like POSIX timegm(), then let the day/time fields overflow naturally.
    long long year = static_cast<long long>(tm->tm_year) + 1900 + floor_div(tm->tm_mon, 12);
    const long long month0 = tm->tm_mon - floor_div(tm->tm_mon, 12) * 12;
    const long long days = days_from_civil(year, static_cast<unsigned>(month0 + 1), 1) + tm->tm_mday - 1;
    const long long t = days * 86400 + static_cast<long long>(tm->tm_hour) * 3600 +
                        static_cast<long long>(tm->tm_min) * 60 + tm->tm_sec;
    const time_t result = static_cast<time_t>(t);
    gmtime_r(&result, tm); // POSIX timegm() also normalizes the tm fields
    return result;
}

inline FILE* popen(const char* command, const char* mode) {
    return _popen(command, mode);
}

inline int pclose(FILE* stream) {
    return _pclose(stream);
}

inline int setenv(const char* name, const char* value, int overwrite) {
    if (!overwrite) {
        size_t required = 0;
        if (getenv_s(&required, nullptr, 0, name) == 0 && required > 0) {
            return 0;
        }
    }
    return _putenv_s(name, value) == 0 ? 0 : -1;
}

// An empty value removes the variable from the CRT environment.
inline int unsetenv(const char* name) {
    return _putenv_s(name, "") == 0 ? 0 : -1;
}

#ifndef PATH_MAX
#define PATH_MAX _MAX_PATH
#endif

// realpath(): absolute path of an existing file. Like POSIX, fails when the file
// does not exist and allocates the result with malloc() when resolved is null.
// Symbolic links are not resolved.
inline char* realpath(const char* path, char* resolved) {
    char* out = _fullpath(resolved, path, PATH_MAX);
    if (out == nullptr) {
        return nullptr;
    }
    struct _stat64 st;
    if (_stat64(out, &st) != 0) {
        if (resolved == nullptr) {
            free(out);
        }
        errno = ENOENT;
        return nullptr;
    }
    return out;
}

#else // POSIX

#include <dlfcn.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <ctime>
#include <cstdlib>

#endif
