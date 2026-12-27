#pragma once

#include <gtest/gtest.h>
#include <cstdlib>
#include <iostream>
#include <vector>
#include "nv_attestation/init.h"
#include "nv_attestation/error.h"
#include "nv_attestation/utils.h"
#include "test_utils.h"

#ifdef _WIN32
#include <cstdio>
#include <mutex>
#include <spdlog/spdlog.h>
#include <spdlog/sinks/base_sink.h>

// spdlog's Windows console sinks write to the Win32 stderr handle captured when
// the logger is created, so testing::internal::CaptureStderr (which redirects
// the CRT's file descriptor 2) never sees SDK logs. Tests that assert on a
// diagnostic would then fail on Windows only. This sink writes through the CRT
// stderr stream on every call, the same path the logs take on Linux.
class CrtStderrSink : public spdlog::sinks::base_sink<std::mutex> {
 protected:
  void sink_it_(const spdlog::details::log_msg& msg) override {
    spdlog::memory_buf_t formatted;
    formatter_->format(msg, formatted);
    std::fwrite(formatted.data(), 1, formatted.size(), stderr);
  }
  void flush_() override { std::fflush(stderr); }
};

static void route_sdk_logs_through_crt_stderr() {
  auto logger = spdlog::get("nvat");
  if (logger == nullptr) {
    return;
  }
  logger->sinks().clear();
  logger->sinks().push_back(std::make_shared<CrtStderrSink>());
  logger->set_pattern("%Y-%m-%d %H:%M:%S.%e [%n] [%@ %!] [%l] %v");
}
#endif

using namespace nvattestation;

class Environment : public ::testing::Environment {
 public:
  std::string test_mode; // "unit" or "integration"
  bool test_device_gpu=false;
  bool test_device_switch=false;
  std::string common_test_data_dir;
  std::string service_key = "";
  ~Environment() override {
  }

  // Override this to define how to set up the environment.
  void SetUp() override {
    // Fixtures are produced by the `prepare-test-data-for-unit-tests` custom
    // target in unit-tests/CMakeLists.txt (runs before this binary is built).
    // No runtime side-effects here.

    std::shared_ptr<SdkOptions> options = std::make_shared<SdkOptions>();
    options -> logger = std::make_shared<SpdLogLogger>(LogLevel::TRACE);

    // read env variables used to configure the tests
    test_mode = get_env_or_default("TEST_MODE", "unit");
    std::string test_devices_env = get_env_or_default("TEST_DEVICES", "");
    std::stringstream ss(test_devices_env);
    std::string device;
    std::cout << "TEST_MODE: " << test_mode << std::endl;
    if (test_mode != "integration" && test_mode != "unit") {
      std::cerr << "Invalid test mode: " << test_mode << std::endl;
      exit(1);
    }

    while (std::getline(ss, device, ',')) {
      std::cout << "TEST_DEVICE: " << device << std::endl;
      if (test_mode == "integration" && (device != "gpu" && device != "nvswitch")) {
        std::cerr << "Invalid test device: " << device << std::endl;
        exit(1);
      }
      if (device == "gpu") {
        test_device_gpu = true;
        std::cout << "Initializing NVML" << std::endl;
      }
      if (device == "nvswitch") {
        test_device_switch = true;
        std::cout << "Initializing NSCQ" << std::endl;
      }
    }

    if (init(options) != Error::Ok) {
      std::cerr << "Failed to initialize SDK" << std::endl;
      exit(1);
    }
#ifdef _WIN32
    route_sdk_logs_through_crt_stderr();
#endif

    std::string git_repo_root;
    if (get_git_repo_root(git_repo_root) != Error::Ok) {
      std::cerr << "Failed to get git repository root" << std::endl;
      exit(1);
    }
    common_test_data_dir = git_repo_root + "/common-test-data";

    
    service_key = get_env_or_default("NVAT_C_SDK_TEST_SERVICE_KEY", "");
    const bool require_service_key =
        get_env_or_default("NVAT_TEST_REQUIRE_SERVICE_KEY", "1") != "0";
    if (require_service_key && service_key.empty()) {
      std::cerr << "Service key is empty, please set NVAT_C_SDK_TEST_SERVICE_KEY environment variable" << std::endl;
      exit(1);
    }
  }

  // Override this to define how to tear down the environment.
  void TearDown() override {
    shutdown();
  }
};

extern Environment* g_env;