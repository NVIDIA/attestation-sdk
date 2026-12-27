/*
 * SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA Attestation SDK contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Force-included (MSVC only) when compiling zcbor and the generated zcbor decoders.
 * zcbor targets GCC/Clang; this header maps the few GCC-only constructs it uses.
 */

#ifndef NVAT_ZCBOR_MSVC_COMPAT_H
#define NVAT_ZCBOR_MSVC_COMPAT_H

#if defined(_MSC_VER) && !defined(__clang__)

/* __attribute__((used)) and __attribute__((__weak__)) have no MSVC equivalent needed here. */
#define __attribute__(x)

/*
 * zcbor ships a weak fallback strnlen(). Without weak symbols it would clash with the
 * UCRT's dllimport declaration, so keep zcbor's copy under a private name.
 * <string.h> is included first so the UCRT declaration itself is not renamed.
 */
#include <string.h>
#define strnlen nvat_zcbor_strnlen

#endif

#endif /* NVAT_ZCBOR_MSVC_COMPAT_H */
