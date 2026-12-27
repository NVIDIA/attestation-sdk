# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA Attestation SDK contributors
# SPDX-License-Identifier: Apache-2.0
#
# Script mode: cmake -DIN=<generated .c> -DOUT=<copy> -P nvat_zcbor_msvc.cmake
#
# zcbor-generated decoders size their state arrays from a local
#   const size_t num_flags = <constant expression>;
# In C a const variable is not a constant expression, so those arrays are VLAs,
# which MSVC does not support. The copy declares num_flags as an enum constant
# instead: same value, fixed-size arrays. Used for MSVC builds only.

file(READ "${IN}" _content)
string(REGEX REPLACE "const size_t num_flags = ([^;]*);" "enum { num_flags = \\1 };" _content "${_content}")
string(FIND "${_content}" "const size_t num_flags" _left)
if(NOT _left EQUAL -1)
    message(FATAL_ERROR "nvat_zcbor_msvc.cmake: unconverted num_flags declaration in ${IN}")
endif()
file(WRITE "${OUT}" "${_content}")
