# NVIDIA Attestation SDK (NVAT)

[![license](https://img.shields.io/badge/license-Apache%202.0-brightgreen.svg)](./LICENSE)
[![docs](https://img.shields.io/badge/docs-latest-blue.svg)](https://docs.nvidia.com/attestation/nv-attestation-sdk-cpp/latest/overview.html)
[![downloads](https://img.shields.io/badge/downloads-latest-brightgreen.svg)](https://developer.nvidia.com/nvat-downloads)
[![Issues](https://img.shields.io/github/issues/NVIDIA/attestation-sdk.svg)](https://github.com/NVIDIA/attestation-sdk/issues)
[![Pull Requests](https://img.shields.io/github/issues-pr/NVIDIA/attestation-sdk.svg)](https://github.com/NVIDIA/attestation-sdk/pulls)
[![Stars](https://img.shields.io/github/stars/NVIDIA/attestation-sdk?style=social)](https://github.com/NVIDIA/attestation-sdk/stargazers)
[![Forks](https://img.shields.io/github/forks/NVIDIA/attestation-sdk?style=social)](https://github.com/NVIDIA/attestation-sdk/network/members)

NVAT (**NV**IDIA **At**testation SDK)
is an open-source C++ SDK that provides resources for implementing and
validating Trusted Computing Solutions on NVIDIA hardware.
It focuses on attestation, a crucial aspect of ensuring the integrity and 
security of confidential computing environments.

The core SDK is written in C++. It can be used via a C API, a CLI (nvattest), or Rust bindings.

## Project Status

This project is the successor of the Python-based guest tools in [nvTrust](https://github.com/NVIDIA/nvtrust).
NVAT provides utilities suitable for a broader range of environments and use-cases.

## Components

NVAT provides three components for different use cases:

- **CLI (`nvattest`)**: For quick testing, scripts, and getting started. [Documentation](https://docs.nvidia.com/attestation/nv-attestation-sdk-cpp/latest/sdk-cli/introduction.html)
- **C API**: For integrating attestation into C/C++ applications. [Documentation](https://docs.nvidia.com/attestation/nv-attestation-sdk-cpp/latest/sdk-c/introduction.html)
- **Rust bindings**: For integrating attestation into Rust applications. [Documentation](https://docs.nvidia.com/attestation/nv-attestation-sdk-cpp/latest/sdk-rust/introduction.html)

## CoRIM verifier

> **Note:** The CoRIM verifier is experimental. It is the direction for
> NVIDIA's attestation-verification workflow, but its behavior, interfaces,
> supported evidence, and EAR output may change.

Alongside the legacy TCG RIM workflow, NVAT provides a CoRIM verifier that
appraises CMW evidence against CoRIM reference manifests and produces an EAR.
Start with the [CoRIM documentation](https://docs.nvidia.com/attestation/nv-attestation-sdk-cpp/latest/overview.html#corim-verifier).

## Quick Start Guide

### Prerequisites

**For Confidential Computing (CC) attestation:**
- A supported NVIDIA GPU connected to a CVM running Ubuntu 22.04 or 24.04. See [NVIDIA Trusted Computing Solutions](https://docs.nvidia.com/nvtrust/) for deployment guides covering Intel TDX and AMD SNP.

**For general GPU attestation (non-CC):**
- A supported NVIDIA GPU
- Supported architectures: x86-64, aarch64
- Supported operating systems: Ubuntu 22.04, Ubuntu 24.04, and others (see [downloads](https://developer.nvidia.com/nvat-downloads) for full list)

### Installation

1. Install the NVIDIA Management Library (NVML). See [Driver Installation](https://docs.nvidia.com/datacenter/tesla/driver-installation-guide/index.html#ubuntu-installation-common).

2. Install `nvattest`. Navigate to [NVIDIA Attestation SDK Downloads](https://developer.nvidia.com/nvat-downloads) and select your architecture and operating system.

For a source install, refer to the [CLI Introduction](https://docs.nvidia.com/attestation/nv-attestation-sdk-cpp/latest/overview.html).

#### Building from source on Windows (x64)

`nvattest` and the SDK build on Windows with MSVC. This has been tested for verification of evidence read from a file (`--gpu-evidence-source file`), with the local or remote verifier. Requirements: Visual Studio 2022 C++ build tools, CMake, Ninja, Rust, and [vcpkg](https://github.com/microsoft/vcpkg). From a Developer Command Prompt for VS 2022:

```bat
vcpkg install curl[openssl] libxml2 openssl pkgconf xmlsec zlib --triplet x64-windows-static-md
cmake -S nv-attestation-cli -B build -G Ninja -DCMAKE_BUILD_TYPE=Release ^
  -DCMAKE_TOOLCHAIN_FILE=%VCPKG_ROOT%\scripts\buildsystems\vcpkg.cmake ^
  -DVCPKG_TARGET_TRIPLET=x64-windows-static-md -DUSE_SYSTEM_DEPS=ON -DBUILD_SHARED_LIBS=OFF ^
  -DPKG_CONFIG_EXECUTABLE=%VCPKG_ROOT%\installed\x64-windows-static-md\tools\pkgconf\pkgconf.exe
cmake --build build --target nvattest
```

TLS uses the Windows certificate store unless a CA bundle or directory is configured. To build and run the unit tests, use `-DBUILD_TESTING=ON`, and put Git for Windows' `bash` (which includes `openssl`) ahead of `C:\Windows\System32\bash.exe` on `PATH`. Fixture generation (`NVAT_PREPARE_TEST_DATA`, on by default) also needs `cbor-diag` and Python. Alternatively, turn it off and copy in fixtures generated on Linux: they are platform independent.

**Note:** For Confidential Computing attestation, these steps must be performed in a CVM connected to an NVIDIA GPU. See [Prerequisites](#prerequisites) above.

### Attestation

Attest the GPU(s) attached to your CVM with the following command:

```shell
nvattest attest --device gpu --verifier local
```

Use `--help` to view all the options associated with the attest subcommand:

```shell
nvattest attest --help
```

### Using the C API

To get started with the C API, refer to the documentation in the
[SDK introduction](https://docs.nvidia.com/attestation/nv-attestation-sdk-cpp/latest/sdk-c/introduction.html).

## Documentation

- [CLI introduction](https://docs.nvidia.com/attestation/nv-attestation-sdk-cpp/latest/sdk-cli/introduction.html)
- [SDK introduction](https://docs.nvidia.com/attestation/nv-attestation-sdk-cpp/latest/sdk-c/introduction.html)
- [NVIDIA Confidential Computing](https://docs.nvidia.com/confidential-computing/index.html)
- [NVIDIA Attestation Suite](https://docs.nvidia.com/attestation)

## License

This repository is licensed under Apache License v2.0 except where otherwise noted.

This project will download and install additional third-party open source software projects. 
Review the license terms of these open source projects before use.

## Support

For issues or questions, please [raise an issue on GitHub](https://github.com/NVIDIA/attestation-sdk/issues). 
For additional support, contact us at [attestation-support@nvidia.com](mailto:attestation-support@nvidia.com).
