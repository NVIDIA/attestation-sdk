/*
 * SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES.
 * All rights reserved. SPDX-License-Identifier: Apache-2.0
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

#include "local_https_test_server.h"

#include <cstdio>
#include <cstdlib>
#include <iostream>

#ifdef _WIN32

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include <chrono>
#include <thread>
#include <vector>

#pragma comment(lib, "ws2_32.lib")

namespace {

// Quotes one argument the way the C runtime splits a command line back into
// argv: surrounding quotes, escaped inner quotes and the backslashes before them.
std::string quote_arg(const std::string &arg) {
    std::string out = "\"";
    size_t backslashes = 0;
    for (char c : arg) {
        if (c == '\\') {
            ++backslashes;
            continue;
        }
        out.append(c == '"' ? backslashes * 2 + 1 : backslashes, '\\');
        backslashes = 0;
        out.push_back(c);
    }
    out.append(backslashes * 2, '\\');
    out.push_back('"');
    return out;
}

bool file_readable(const std::string &path) {
    FILE *f = std::fopen(path.c_str(), "rb");
    if (f == nullptr) return false;
    std::fclose(f);
    return true;
}

} // namespace

int LocalHttpsTestServer::find_free_port() {
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return -1;
    SOCKET sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    int port = -1;
    if (sock != INVALID_SOCKET) {
        struct sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = 0;
        if (bind(sock, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr)) == 0) {
            int len = sizeof(addr);
            if (getsockname(sock, reinterpret_cast<struct sockaddr *>(&addr), &len) == 0) {
                port = ntohs(addr.sin_port);
            }
        }
        closesocket(sock);
    }
    WSACleanup();
    return port;
}

bool LocalHttpsTestServer::start(const std::string &jwks_file,
                                 const std::string &capture_headers_file,
                                 const std::string &jwks_redirect_url) {
    const std::string cert = m_cert_dir + "/tls_server_cert.pem";
    const std::string key = m_cert_dir + "/tls_server_key.pem";
    if (!file_readable(cert) || !file_readable(key)) {
        std::cerr << "Prepared TLS test certificates are not readable"
                  << std::endl;
        return false;
    }

    m_port = find_free_port();
    if (m_port < 0) {
        std::cerr << "Failed to find free port" << std::endl;
        return false;
    }

    // Pipe for the server's stdout, to read its READY line. Only the write end
    // is inherited by the child.
    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;
    HANDLE read_end = nullptr;
    HANDLE write_end = nullptr;
    if (!CreatePipe(&read_end, &write_end, &sa, 0)) {
        std::cerr << "CreatePipe() failed" << std::endl;
        return false;
    }
    SetHandleInformation(read_end, HANDLE_FLAG_INHERIT, 0);

    // "python3" is usually not a real executable on Windows; "python" is.
    const std::string script = m_cert_dir + "/https_server.py";
    std::string command = "python";
    for (const std::string &arg : {script, std::to_string(m_port), cert, key,
                                   jwks_file, capture_headers_file, jwks_redirect_url}) {
        command += " " + quote_arg(arg);
    }
    std::vector<char> command_line(command.begin(), command.end());
    command_line.push_back('\0');

    STARTUPINFOA si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    si.hStdOutput = write_end;
    si.hStdError = GetStdHandle(STD_ERROR_HANDLE);
    PROCESS_INFORMATION pi{};
    const BOOL created = CreateProcessA(nullptr, command_line.data(), nullptr, nullptr, TRUE,
                                        CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
    CloseHandle(write_end);
    if (!created) {
        std::cerr << "CreateProcess() failed: " << GetLastError() << std::endl;
        CloseHandle(read_end);
        return false;
    }
    CloseHandle(pi.hThread);
    m_process = pi.hProcess;

    // Wait up to 10 seconds for the first line, which must contain READY.
    std::string line;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
    while (std::chrono::steady_clock::now() < deadline) {
        DWORD available = 0;
        if (!PeekNamedPipe(read_end, nullptr, 0, nullptr, &available, nullptr)) {
            break; // server exited
        }
        if (available == 0) {
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
            continue;
        }
        char c = 0;
        DWORD read = 0;
        if (!ReadFile(read_end, &c, 1, &read, nullptr) || read == 0 || c == '\n') {
            break;
        }
        line.push_back(c);
    }
    CloseHandle(read_end);

    if (line.find("READY") == std::string::npos) {
        std::cerr << "HTTPS server did not become ready" << std::endl;
        stop();
        return false;
    }

    return true;
}

void LocalHttpsTestServer::stop() {
    if (m_process != nullptr) {
        TerminateProcess(m_process, 1);
        WaitForSingleObject(m_process, INFINITE);
        CloseHandle(m_process);
        m_process = nullptr;
    }
}

#else

#include <csignal>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

int LocalHttpsTestServer::find_free_port() {
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) return -1;
    struct sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (bind(sock, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
        close(sock);
        return -1;
    }
    socklen_t len = sizeof(addr);
    getsockname(sock, (struct sockaddr*)&addr, &len);
    int port = ntohs(addr.sin_port);
    close(sock);
    return port;
}

bool LocalHttpsTestServer::start(const std::string &jwks_file,
                                 const std::string &capture_headers_file,
                                 const std::string &jwks_redirect_url) {
    const std::string cert = m_cert_dir + "/tls_server_cert.pem";
    const std::string key = m_cert_dir + "/tls_server_key.pem";
    if (access(cert.c_str(), R_OK) != 0 || access(key.c_str(), R_OK) != 0) {
        std::cerr << "Prepared TLS test certificates are not readable"
                  << std::endl;
        return false;
    }

    m_port = find_free_port();
    if (m_port < 0) {
        std::cerr << "Failed to find free port" << std::endl;
        return false;
    }

    // Create pipe so we can read server stdout for READY signal
    int pipefd[2];
    if (pipe(pipefd) < 0) {
        std::cerr << "pipe() failed" << std::endl;
        return false;
    }

    m_pid = fork();
    if (m_pid < 0) {
        std::cerr << "fork() failed" << std::endl;
        close(pipefd[0]);
        close(pipefd[1]);
        return false;
    }

    if (m_pid == 0) {
        // Child: redirect stdout to pipe, exec python server
        close(pipefd[0]);
        dup2(pipefd[1], STDOUT_FILENO);
        close(pipefd[1]);

        std::string port_str = std::to_string(m_port);
        std::string script = m_cert_dir + "/https_server.py";

        execlp("python3", "python3", script.c_str(),
               port_str.c_str(), cert.c_str(), key.c_str(),
               jwks_file.c_str(), capture_headers_file.c_str(),
               jwks_redirect_url.c_str(), nullptr);
        // If exec fails
        _exit(1);
    }

    // Parent: read pipe until READY
    close(pipefd[1]);
    FILE* pipe_stream = fdopen(pipefd[0], "r");
    if (!pipe_stream) {
        std::cerr << "fdopen() failed" << std::endl;
        kill(m_pid, SIGTERM);
        waitpid(m_pid, nullptr, 0);
        return false;
    }

    char buf[256];
    bool ready = false;
    // Wait up to 10 seconds for server to be ready
    fd_set fds;
    struct timeval tv;
    FD_ZERO(&fds);
    FD_SET(pipefd[0], &fds);
    tv.tv_sec = 10;
    tv.tv_usec = 0;
    if (select(pipefd[0] + 1, &fds, nullptr, nullptr, &tv) > 0) {
        if (fgets(buf, sizeof(buf), pipe_stream)) {
            std::string line(buf);
            if (line.find("READY") != std::string::npos) {
                ready = true;
            }
        }
    }
    fclose(pipe_stream);

    if (!ready) {
        std::cerr << "HTTPS server did not become ready" << std::endl;
        kill(m_pid, SIGTERM);
        waitpid(m_pid, nullptr, 0);
        m_pid = -1;
        return false;
    }

    return true;
}

void LocalHttpsTestServer::stop() {
    if (m_pid > 0) {
        kill(m_pid, SIGTERM);
        waitpid(m_pid, nullptr, 0);
        m_pid = -1;
    }
}

#endif // _WIN32

std::string LocalHttpsTestServer::url() const {
    return "https://127.0.0.1:" + std::to_string(m_port) + "/";
}

std::string LocalHttpsTestServer::cert_path(const std::string &filename) const {
    return m_cert_dir + "/" + filename;
}
