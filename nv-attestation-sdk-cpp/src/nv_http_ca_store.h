/*
 * SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

#pragma once

#include <cstring>
#include <dirent.h>
#include <initializer_list>
#include <memory>
#include <string>
#include <sys/stat.h>
#include <unistd.h>

#include "nv_attestation/log.h"

namespace nvattestation {

struct LinuxCaStore {
    const char* bundle = nullptr;
    const char* directory = nullptr;
};

inline LinuxCaStore with_ca_store_defaults(LinuxCaStore overrides, LinuxCaStore defaults) {
    return {
        overrides.bundle != nullptr ? overrides.bundle : defaults.bundle,
        overrides.directory != nullptr ? overrides.directory : defaults.directory,
    };
}

inline bool is_readable_ca_file(const char* path) {
    // Follow symlinks, which distro CA stores commonly use.
    struct stat info {};
    return stat(path, &info) == 0 && S_ISREG(info.st_mode) &&
           info.st_size > 0 && access(path, R_OK) == 0;
}

inline bool has_hashed_ca_certificates(const char* path) {
    // An existing directory may be empty or lack OpenSSL's hashed entries.
    const auto close_dir = [](DIR* handle) { closedir(handle); };
    std::unique_ptr<DIR, decltype(close_dir)> dir(opendir(path), close_dir);
    if (!dir) {
        LOG_TRACE("Linux CA store: skipping directory " << path << " (could not open)");
        return false;
    }
    while (const auto* entry = readdir(dir.get())) {
        const char* name = entry->d_name;
        // Match <8 lowercase hex digits>.<decimal index>, e.g. 9d04f354.0.
        // OpenSSL checks the hash and validates the certificate during TLS.
        if (std::strspn(name, "0123456789abcdef") == 8 && name[8] == '.' &&
            name[9] != '\0' && name[9 + std::strspn(name + 9, "0123456789")] == '\0' &&
            is_readable_ca_file((std::string(path) + "/" + name).c_str())) {
            return true;
        }
    }
    LOG_TRACE("Linux CA store: skipping directory " << path << " (no readable hashed certificates found)");
    return false;
}

inline LinuxCaStore select_linux_ca_store(std::initializer_list<const char*> bundles,
                                          std::initializer_list<const char*> directories) {
    // Try all bundle locations before falling back to a hashed directory.
    for (const char* path : bundles) {
        if (is_readable_ca_file(path)) {
            LOG_TRACE("Linux CA store: selected bundle " << path);
            return {path, nullptr};
        }
        LOG_TRACE("Linux CA store: skipping bundle " << path << " (not a readable, nonempty regular file)");
    }
    for (const char* path : directories) {
        if (has_hashed_ca_certificates(path)) {
            LOG_TRACE("Linux CA store: selected directory " << path);
            return {nullptr, path};
        }
    }
    LOG_TRACE("Linux CA store: no usable bundle or directory");
    return {};
}

} // namespace nvattestation
