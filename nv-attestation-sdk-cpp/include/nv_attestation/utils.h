/*
 * SPDX-FileCopyrightText: Copyright (c) 2025 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#pragma once
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <curl/urlapi.h>
#include <string>
#include <vector>
#include <fstream>
#include <iterator>
#include <iomanip> // For std::setw, std::setfill, std::hex
#include <algorithm> // For std::copy (if needed by moved functions, though not directly by these)
#include <openssl/evp.h>
#include <openssl/err.h>
#include <openssl/rand.h>
#include <errno.h>
#include <dlfcn.h>
#include "error.h"
#include <sys/types.h>
#include <sys/stat.h>
#include "log.h"
#include <nlohmann/json.hpp>
#include <curl/curl.h>

namespace nvattestation {

const size_t MIN_VALID_NONCE_LEN = 32;

/**
 * @brief Reads the entire content of a file into a string.
 * @param path The path to the file to read.
 * @param out_content The string to store the file content.
 * @return Error::Ok on success, Error::InternalError on failure.
 */
inline bool starts_with(const std::string &str, const std::string &prefix) {
    return str.size() >= prefix.size() &&
           str.compare(0, prefix.size(), prefix) == 0;
}

inline bool starts_with(const std::string &str, const char *prefix) {
    return starts_with(str, std::string(prefix));
}

inline bool ends_with(const std::string &str, const std::string &suffix) {
    return str.size() >= suffix.size() &&
           str.compare(str.size() - suffix.size(), suffix.size(), suffix) == 0;
}

inline Error readFileIntoString(const std::string& path, std::string& out_content) {
    // Binary mode: callers read signatures, CBOR (CoRIM) and other raw bytes.
    // On Windows, text mode rewrites CRLF to LF and stops at byte 0x1A, which
    // silently truncates or alters such files. No effect on POSIX systems.
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs) {
        LOG_ERROR("Could not open file: " << path);
        return Error::InternalError;
    }
    out_content = std::string((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
    return Error::Ok;
}

// TODO(p1): replace all path_* funcs with c++ stdlib in c++17

inline bool path_is_directory(const std::string& path) {
    struct stat path_stat;
    if (stat(path.c_str(), &path_stat) != 0) {
        return false;
    }
    return S_ISDIR(path_stat.st_mode);
}

inline bool path_exists(const std::string& path) {
    struct stat path_stat;
    return stat(path.c_str(), &path_stat) == 0;
}

/**
 * @brief Reads the entire content of a file into a byte vector.
 * @param path The path to the file to read.
 * @param out_bytes The vector to store the file content.
 * @return Error::Ok on success, Error::InternalError on failure.
 */
inline Error readFileIntoBytes(const std::string& path, std::vector<uint8_t>& out_bytes) {
    if (path_is_directory(path)) {
        LOG_ERROR("Path is a directory, not a file: " << path);
        return Error::InternalError;
    }
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs) {
        LOG_ERROR("Could not open file: " << path);
        return Error::InternalError;
    }
    out_bytes.assign(std::istreambuf_iterator<char>(ifs), std::istreambuf_iterator<char>());
    return Error::Ok;
}

inline std::string path_join(const std::string& path1, const std::string& path2) {
    if (path1.empty()) {
        return path2;
    }
    if (path2.empty()) {
        return path1;
    }
    char separator = '/';
    bool needs_separator = (path1.back() != separator && path2.front() != separator);
    std::string result = path1;
    if (needs_separator) {
        result += separator;
    }
    result += path2;
    return result;
}

inline std::string get_openssl_error() {
    unsigned long err = ERR_peek_error();
    if (err == 0) {
        return "[No OpenSSL error on stack]";
    }
    const size_t err_msg_len = 256;
    char buf[err_msg_len] = {0};
    ERR_error_string_n(err, buf, err_msg_len - 1);
    return std::string(buf);
}


inline Error decode_base64(const std::string &base64_data, std::vector<uint8_t>& out_decoded_data) {
    //ref: https://docs.openssl.org/3.0/man3/EVP_EncodeInit/
    int len = base64_data.length();

    std::vector<unsigned char> out(len);
    int outlen = EVP_DecodeBlock(out.data(), reinterpret_cast<const unsigned char*>(base64_data.c_str()), len);
    if (outlen < 0) {
        LOG_ERROR("Failed to decode base64 data");
        return Error::InternalError;
    }

    // Handle base64 padding by adjusting outlen
    // EVP_DecodeBlock doesn't handle padding correctly, we need to remove padding bytes manually
    int padding = 0;
    if (base64_data.length() >= 2) {
        if (base64_data[base64_data.length() - 1] == '=') padding++;
        if (base64_data[base64_data.length() - 2] == '=') padding++;
    }
    outlen -= padding;

    out_decoded_data = std::vector<uint8_t>(out.data(), out.data() + outlen);
    return Error::Ok;
}

inline Error decode_base64(const std::string &base64_data, std::string& out_decoded_data) {
    std::vector<uint8_t> decoded_data;
    Error error = decode_base64(base64_data, decoded_data);
    if (error != Error::Ok) {
        return error;
    }
    out_decoded_data = std::string(decoded_data.begin(), decoded_data.end());
    return Error::Ok;
}

inline Error encode_base64(const std::vector<uint8_t>& data, std::string& out_encoded_data) {
    //ref: https://docs.openssl.org/3.0/man3/EVP_EncodeInit/
    int len = data.size();

    // EVP_EncodeBlock writes 4*ceil(len/3) base64 chars plus a NUL terminator.
    // (len * 2) is too small for len in {1, 2, 4}; cover both by sizing precisely.
    std::vector<unsigned char> out(4 * ((len + 2) / 3) + 1);

    int outlen = EVP_EncodeBlock(out.data(), data.data(), len);
    if (outlen < 0) {
        LOG_ERROR("Failed to encode base64 data. OpenSSL error: " << get_openssl_error());
        return Error::InternalError;
    }

    out_encoded_data = std::string(reinterpret_cast<char*>(out.data()), outlen);
    return Error::Ok;
}

inline Error encode_base64(const std::string &data, std::string& out_encoded_data) {
    std::vector<uint8_t> data_bytes(data.begin(), data.end());
    return encode_base64(data_bytes, out_encoded_data);
}

// base64url (RFC 4648 §5, no padding). Translates to/from the standard
// alphabet and delegates the actual codec to encode_base64/decode_base64.
inline Error encode_base64url(const std::vector<uint8_t> &input, std::string& out_encoded_data) {
    std::string standard;
    Error err = encode_base64(input, standard);
    if (err != Error::Ok) {
        return err;
    }
    out_encoded_data.clear();
    out_encoded_data.reserve(standard.size());
    for (char ch : standard) {
        if (ch == '+') {
            out_encoded_data.push_back('-');
        } else if (ch == '/') {
            out_encoded_data.push_back('_');
        } else if (ch != '=') {
            out_encoded_data.push_back(ch);
        }
    }
    return Error::Ok;
}

inline Error decode_base64url(const std::string &input, std::vector<uint8_t>& out_decoded_data) {
    std::string standard;
    standard.reserve(input.size() + 2);
    for (char ch : input) {
        if (ch == '-') {
            standard.push_back('+');
        } else if (ch == '_') {
            standard.push_back('/');
        } else if ((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') ||
                   (ch >= '0' && ch <= '9')) {
            standard.push_back(ch);
        } else {
            // Rejects '=' (base64url is unpadded) and any non-alphabet byte.
            LOG_ERROR("base64url payload contains an invalid character");
            return Error::BadArgument;
        }
    }
    // A length of 1 (mod 4) cannot arise from any byte string.
    if (standard.size() % 4 == 1) {
        LOG_ERROR("base64url payload has an invalid length");
        return Error::BadArgument;
    }
    while (standard.size() % 4 != 0) {
        standard.push_back('=');
    }
    return decode_base64(standard, out_decoded_data);
}

/**
 * @brief Converts a hexadecimal string to a vector of bytes.
 * @param hex The hexadecimal string to convert.
 * @return A vector of bytes derived from the input hex string.
 */
static std::vector<uint8_t> hex_string_to_bytes(const std::string& hex) {
    std::vector<uint8_t> bytes;
    for (unsigned int i = 0; i < hex.length(); i += 2) {
        std::string byteString = hex.substr(i, 2);
        uint8_t byte = static_cast<uint8_t>(strtol(byteString.c_str(), nullptr, 16));
        bytes.push_back(byte);
    }
    return bytes;
}


/**
 * @brief Converts a vector of bytes to its hexadecimal string representation.
 * @param data The vector of bytes to convert.
 * @param uppercase If true, use uppercase hex digits (A-F) instead of lowercase.
 * @return A string containing the hexadecimal representation of the input data.
 */
static std::string to_hex_string(const std::vector<uint8_t>& data, bool uppercase = false) {
    std::stringstream ss;
    ss << std::hex << std::setfill('0');
    if (uppercase) {
        ss << std::uppercase;
    }
    for (uint8_t byte : data) {
        ss << std::setw(2) << static_cast<unsigned int>(byte);
    }
    return ss.str();
}

/**
 * @brief Converts a single byte to its hexadecimal string representation.
 * @param byte The byte to convert.
 * @return A string containing the two-character hexadecimal representation of the input byte.
 */
static std::string to_hex_string(uint8_t byte) {
    std::stringstream ss;
    ss << std::hex << std::setfill('0') << std::setw(2) << static_cast<unsigned int>(byte);
    return ss.str();
}

/**
 * @brief Converts a 16-bit integer to its hexadecimal string representation.
 * @param value The 16-bit integer to convert.
 * @return A string containing the four-character hexadecimal representation of the input value.
 */
static std::string to_hex_string(uint16_t value) {
    std::stringstream ss;
    ss << std::hex << std::setfill('0') << std::setw(4) << value;
    return ss.str();
}

/**
 * @brief Converts an array of bytes to its hexadecimal string representation.
 * @tparam N The size of the array.
 * @param data The array of bytes to convert.
 * @return A string containing the hexadecimal representation of the input data.
 */
template<size_t N>
std::string to_hex_string(const std::array<uint8_t, N>& data) {
    std::stringstream ss;
    ss << std::hex << std::setfill('0');
    for (uint8_t byte : data) {
        ss << std::setw(2) << static_cast<unsigned int>(byte);
    }
    return ss.str();
}

/**
 * @brief Formats a 16-byte UUID as the standard 8-4-4-4-12 hex string.
 * @param data Pointer to exactly 16 bytes of UUID data.
 * @param len Length of the data buffer (must be 16).
 * @param out_uuid The formatted UUID string.
 * @return Error::Ok on success, Error::BadArgument if len != 16.
 */
static Error uuid_to_string(const uint8_t* data, size_t len, std::string& out_uuid) {
    if (len != 16) {
        LOG_ERROR("Invalid UUID length: " << len << " (expected 16)");
        return Error::BadArgument;
    }
    out_uuid.clear();
    out_uuid.reserve(36);
    for (size_t i = 0; i < 16; i++) {
        if (i == 4 || i == 6 || i == 8 || i == 10) {
            out_uuid += '-';
        }
        out_uuid += to_hex_string(data[i]);
    }
    return Error::Ok;
}

/**
 * @brief Converts a timestamp to human readable string
 * @param timestamp The timestamp to convert
 * @param out_formatted_time The output string containing the formatted time
 * @return Error::Ok on success, Error::InternalError on failure
 */
inline Error format_time(time_t timestamp, std::string& out_formatted_time) {
    if (timestamp <= 0) {
        LOG_ERROR("Invalid timestamp: " << timestamp);
        return Error::InternalError;
    }

    struct tm tm_info {};
    struct tm* tm_result = gmtime_r(&timestamp, &tm_info);
    if (tm_result == nullptr) {
        if (errno == EOVERFLOW) {
            LOG_ERROR("gmtime_r() failed: timestamp too large to represent: " << timestamp);
        } else {
            LOG_ERROR("gmtime_r() failed for timestamp " << timestamp << ". errno: " << errno);
        }
        return Error::InternalError;
    }

    char buffer[80];
    size_t result = strftime(buffer, sizeof(buffer), "%Y-%m-%dT%H:%M:%SZ", &tm_info);
    if (result == 0) {
        LOG_ERROR("strftime() failed to format timestamp: " << timestamp);
        return Error::InternalError;
    }

    out_formatted_time = std::string(buffer);
    return Error::Ok;
}

inline Error remove_null_terminators(std::string& str) {
    size_t null_pos = str.find('\0');
    if (null_pos != std::string::npos) {
        str = str.substr(0, null_pos);
    }
    return Error::Ok;
}

inline Error secure_random_bytes(std::vector<uint8_t>& out_bytes) {
    int result = RAND_bytes(out_bytes.data(), static_cast<int>(out_bytes.size()));
    if (result != 1) {
        LOG_ERROR("Failed to generate secure random bytes. OpenSSL error: " << get_openssl_error());
        return Error::InternalError;
    }
    return Error::Ok;
}

inline Error generate_nonce(std::vector<uint8_t>& out_nonce) {
    size_t num_bytes = out_nonce.size();
    if (num_bytes < MIN_VALID_NONCE_LEN) {
        LOG_ERROR("Requested nonce length " << num_bytes << " is too short. Minimum viable nonce length is " << MIN_VALID_NONCE_LEN << " bytes.");
        return Error::BadArgument;
    }
    return secure_random_bytes(out_nonce);
}

// Random, base64url-encoded token for correlating a single outbound request in logs.
inline Error generate_request_id(std::string& out_request_id) {
    std::vector<uint8_t> bytes(16);
    Error err = secure_random_bytes(bytes);
    if (err != Error::Ok) {
        return err;
    }
    return encode_base64url(bytes, out_request_id);
}

/**
 * @brief Reads a little-endian integer value from a byte buffer.
 * @tparam T The integer type to read (e.g., uint16_t, uint32_t).
 * @param buffer The byte buffer to read from.
 * @param offset The starting offset in the buffer.
 * @param num_bytes The number of bytes to read for the value (e.g., 2 for uint16_t, 3 for a 24-bit value).
 * @param[out] out_value Reference to store the read value.
 * @return True on success, false if the buffer is too small or other errors occur.
 */
template<typename T>
bool read_little_endian(const std::vector<uint8_t>& buffer, size_t offset, size_t num_bytes, T& out_value) {
    if (offset + num_bytes > buffer.size()) {
        // Error should be logged by the caller who has more context.
        return false;
    }
    // Ensure num_bytes is not larger than what T can hold to prevent overflow issues,
    // though standard integer types will typically handle this via truncation if T is smaller.
    // For safety, one might add: if (num_bytes > sizeof(T)) { return false; }
    // However, for specific cases like 3 bytes into uint32_t, this is fine.

    out_value = 0;
    for (size_t i = 0; i < num_bytes; ++i) {
        out_value |= static_cast<T>(buffer[offset + i]) << (i * 8);
    }
    return true;
}

/**
 * @brief Deserializes an optional JSON field to a shared_ptr<T>
 * @tparam T The type to deserialize to
 * @param j The JSON object to read from
 * @param field_name The name of the field to read
 * @return shared_ptr<T> containing the value if field exists and is not null, nullptr otherwise
 */
template<typename T>
std::shared_ptr<T> deserialize_optional_shared_ptr(const nlohmann::json& j, const std::string& field_name) {
    if (j.contains(field_name) && !j.at(field_name).is_null()) {
        return std::make_shared<T>(j.at(field_name).get<T>());
    }
    return nullptr;
}

/**
 * @brief Serializes a shared_ptr<T> to JSON
 * @tparam T The type contained in the shared_ptr
 * @param ptr The shared_ptr to serialize
 * @return nlohmann::json value (null if ptr is nullptr, otherwise the dereferenced value)
 */
template<typename T>
nlohmann::json serialize_optional_shared_ptr(const T* ptr) {
    if (ptr != nullptr) {
        return *ptr;
    }
    return nullptr;
}

// Diagnostic rendering only. Invalid UTF-8 bytes are dropped instead of
// throwing; API and wire serialization must continue to use strict dump().
inline std::string safe_json_dump(const nlohmann::json& value,
                                  int indent = -1) {
    return value.dump(indent, ' ', false,
                      nlohmann::json::error_handler_t::ignore);
}

template<typename T>
inline std::string safe_json_dump(const T& value, int indent = -1) {
    return safe_json_dump(nlohmann::json(value), indent);
}

template<typename T>
inline Error serialize_to_json(T& value, std::string& out_string) {
    try {
        nlohmann::json json = value; // automatic conversion
        out_string = json.dump();
        return Error::Ok;
    } catch (const std::exception& e) {
        LOG_ERROR("Failed to serialize to JSON: " << e.what());
        return Error::InternalError;
    } catch (...) {
        LOG_ERROR("Unknown error occurred during JSON serialization");
        return Error::InternalError;
    }

}

template<typename T>
inline Error deserialize_from_json(const std::string& json_string, T& out_value) {
    try {
        nlohmann::json json = nlohmann::json::parse(json_string);
        out_value = json.get<T>();
        return Error::Ok;
    } catch (const nlohmann::json::exception& e) {
        LOG_ERROR("Failed to deserialize from JSON: " << std::endl << json_string << std::endl << "The exception was: " << e.what());
        return Error::InternalError;
    } catch (...) {
        LOG_ERROR("Unknown error occurred during JSON deserialization");
        return Error::InternalError;
    }
}

template<typename T>
inline Error deserialize_from_json_object(const nlohmann::json& json, T& out_value) {
    try {
        out_value = json.get<T>();
        return Error::Ok;
    } catch (const nlohmann::json::exception& e) {
        LOG_ERROR("Failed to deserialize from JSON: " << std::endl << safe_json_dump(json) << std::endl << "The exception was: " << e.what());
        return Error::InternalError;
    } catch (...) {
        LOG_ERROR("Unknown error occurred during JSON deserialization");
        return Error::InternalError;
    }
}

inline Error copy_string_to_buffer(std::string str, char* buffer, size_t buffer_len) {
    auto size = str.size();
    auto size_null_term = size + 1;
    if (size_null_term > buffer_len) {
        LOG_ERROR("Provided buffer length " << buffer_len << " is not large enough to hold string of size " << size_null_term);
        return Error::BadArgument;
    }
    memcpy(buffer, str.c_str(), size);
    buffer[size] = '\0';
    return Error::Ok;
}

inline Error parse_uri(
    const std::string& url,
    std::string& out_scheme,
    std::string& out_host,
    std::string& out_port,
    std::string& out_path
    ) {
    CURLU *handle = curl_url();
    if (!handle) {
        LOG_ERROR("Failed to create curl URL handle");
        return Error::InternalError;
    }

    CURLUcode result = curl_url_set(handle, CURLUPART_URL, url.c_str(), 0);
    if (result != CURLUE_OK) {
        LOG_ERROR("Failed to parse URL: " << curl_url_strerror(result));
        curl_url_cleanup(handle);
        return Error::BadArgument;
    }

    char *scheme = nullptr;
    result = curl_url_get(handle, CURLUPART_SCHEME, &scheme, 0);
    if (result == CURLUE_OK) {
        out_scheme = scheme;
        curl_free(scheme);
    } else {
        LOG_ERROR("Failed to parse scheme from OCSP URL: " << curl_url_strerror(result));
        curl_url_cleanup(handle);
        return Error::BadArgument;
    }

    char *host = nullptr;
    result = curl_url_get(handle, CURLUPART_HOST, &host, 0);
    if (result == CURLUE_OK) {
        out_host = host;
        curl_free(host);
    } else {
        LOG_ERROR("Failed to parse host from OCSP URL: " << curl_url_strerror(result));
        curl_url_cleanup(handle);
        return Error::BadArgument;
    }

    char *port = nullptr;
    result = curl_url_get(handle, CURLUPART_PORT, &port, CURLU_DEFAULT_PORT);
    if (result == CURLUE_OK) {
        out_port = port;
        curl_free(port);
    } else {
        LOG_ERROR("Failed to parse port from OCSP URL: " << curl_url_strerror(result));
        curl_url_cleanup(handle);
        return Error::BadArgument;
    }

    char *path = nullptr;
    result = curl_url_get(handle, CURLUPART_PATH, &path, CURLU_URLDECODE);
    if (result == CURLUE_OK) {
      out_path = path;
      curl_free(path);
    } else {
      LOG_ERROR("Failed to parse path from OCSP URL: " << curl_url_strerror(result));
      curl_url_cleanup(handle);
      return Error::BadArgument;
    }

    curl_url_cleanup(handle);
    return Error::Ok;
}

inline std::string get_env_or_default(const char* name, const char* default_value) {
    const char* env_val = std::getenv(name);
    if (env_val == nullptr || *env_val == '\0') {
        return std::string(default_value);
    }
    return std::string(env_val);
}

template<typename T>
bool compare_shared_ptr(const std::shared_ptr<T>& lhs, const std::shared_ptr<T>& rhs) {
    if (lhs == nullptr && rhs == nullptr) return true;
    if (lhs == nullptr || rhs == nullptr) return false;
    return *lhs == *rhs;
}

template<typename T>
bool compare_unique_ptr(const std::unique_ptr<T>& lhs, const std::unique_ptr<T>& rhs) {
    if (lhs == nullptr && rhs == nullptr) return true;
    if (lhs == nullptr || rhs == nullptr) return false;
    return *lhs == *rhs;
}

/**
 * @brief Deserializes an optional JSON field to a unique_ptr<T>
 * @tparam T The type to deserialize to
 * @param j The JSON object to read from
 * @param field_name The name of the field to read
 * @return unique_ptr<T> containing the value if field exists and is not null, nullptr otherwise
 */
template<typename T>
std::unique_ptr<T> deserialize_optional_unique_ptr(const nlohmann::json& j, const std::string& field_name) {
    if (j.contains(field_name) && !j.at(field_name).is_null()) {
        return std::unique_ptr<T>(new T(j.at(field_name).get<T>()));
    }
    return nullptr;
}

inline long long time_since_epoch_ms() {
    auto now = std::chrono::system_clock::now();
    auto duration_since_epoch = now.time_since_epoch();
    return std::chrono::duration_cast<std::chrono::milliseconds>(duration_since_epoch).count();
}

/**
 * @brief Checks if a specified number of bytes can be read from a buffer at a given offset.
 *        Logs an error if reading is not possible.
 * @param buffer The byte buffer to check.
 * @param start_offset The starting offset in the buffer.
 * @param bytes_to_read The number of bytes to check for readability.
 * @param field_name The name of the field being parsed, for logging purposes.
 * @return True if the bytes can be read, false otherwise.
 */
static bool can_read_buffer(const std::vector<uint8_t>& buffer, size_t start_offset, size_t bytes_to_read, const char* field_name) {
    if (start_offset + bytes_to_read > buffer.size()) {
        std::stringstream error_msg;
        error_msg << "Insufficient data for parsing field '" << field_name << "'. "
                  << "Attempted to read " << bytes_to_read << " bytes from offset " << start_offset
                  << " but remaining buffer size is only " << (buffer.size() > start_offset ? buffer.size() - start_offset : 0) << ".";
        LOG_ERROR(error_msg.str());
        return false;
    }
    return true;
}

/**
 * @brief Loads a symbol from a dynamically loaded library handle.
 * @tparam T The function pointer type to load.
 * @param handle The dynamic library handle returned from dlopen.
 * @param name The name of the symbol to load.
 * @param func_ptr Reference to the function pointer to populate.
 * @return True on success, false on failure.
 */
template<typename T>
bool load_symbol(void* handle, const char* name, T& func_ptr) {
    dlerror();

    void* symbol = dlsym(handle, name);
    const char* error = dlerror();

    if (error != nullptr || symbol == nullptr) {
        LOG_ERROR("Failed to load symbol '" << name << "': " << (error ? error : "symbol not found"));
        return false;
    }

    func_ptr = reinterpret_cast<T>(symbol);
    return true;
}

Error compute_sha256_hex(const std::string& data, std::string& out_hex);

enum class HashAlgorithm { Sha256, Sha384, Sha512 };

// Maps a hash algorithm to its OpenSSL digest implementation.
Error evp_md_for_hash_algorithm(HashAlgorithm alg, const EVP_MD*& out_md);

// Returns the IANA NI algorithm name ("sha-256", "sha-384", "sha-512").
const char* to_algorithm_name(HashAlgorithm alg);

// Returns the IANA Named Information registry ID (sha-256 = 1, sha-384 = 7,
// sha-512 = 8), as used by CoRIM/CoEV digest records.
int32_t to_ni_algorithm_id(HashAlgorithm alg);

// Resolves a case-sensitive IANA NI name to its assigned numeric ID.
// Names without a known numeric assignment return Error::BadArgument.
Error ni_algorithm_id_from_name(const std::string& name, int32_t& out_id);

// Resolves an NI numeric ID to its registered name; unknown IDs return BadArgument.
Error ni_algorithm_name_from_id(int32_t id, const char*& out_name);

// Maps an IANA NI registry ID (1, 7, 8) to the hash algorithm.
Error hash_algorithm_from_ni_id(int32_t ni_id, HashAlgorithm& out_alg);

// Maps an IANA NI hash name ("sha-256", "sha-384", "sha-512") to the algorithm.
Error hash_algorithm_from_name(const std::string& name, HashAlgorithm& out_alg);

// Maps a digest length in bytes to the hash algorithm that produces it.
// Returns Error::BadArgument when the length matches no supported algorithm.
Error hash_algorithm_from_digest_size(std::size_t size, HashAlgorithm& out_alg);

// Compute a digest of `data` using `alg`. Raw bytes are written to `out_bytes`.
Error compute_digest(const std::vector<uint8_t>& data,
                     HashAlgorithm alg,
                     std::vector<uint8_t>& out_bytes);

/**
 * @brief Trims trailing slashes and requires an https:// scheme.
 *
 * On success writes the normalized URL to @p out_normalized and returns
 * Error::Ok. Logs and returns Error::BadArgument if the URL does not start
 * with "https://".
 *
 * @param url          The raw URL to validate and normalize.
 * @param out_normalized Receives the normalized URL on success.
 */
Error require_https_and_normalize(const std::string& url, std::string& out_normalized);

/**
 * @brief Deep-clone the pointee of a raw pointer into a fresh unique_ptr.
 *        Returns nullptr if @src is null. Useful for copy constructors of
 *        classes holding `unique_ptr<T>` members whose getter exposes a
 *        `const T*`.
 */
template <typename T>
inline std::unique_ptr<T> clone_unique(const T* src) {
    return src ? std::make_unique<T>(*src) : nullptr;
}

/**
 * @brief Deep-clone the pointee of a unique_ptr into a fresh unique_ptr.
 *        Returns nullptr if @src is null. Useful when copying unique_ptr
 *        members in a copy constructor.
 */
template <typename T>
inline std::unique_ptr<T> clone_unique(const std::unique_ptr<T>& src) {
    return src ? std::make_unique<T>(*src) : nullptr;
}

} // namespace nvattestation
