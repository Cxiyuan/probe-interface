#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <exception>
#include <mutex>
#include <string>
#include <thread>
#include <utility>

#include "test_support.h"

namespace {

// ctest captures stdout and only prints it on failure, so a hung test would
// otherwise burn the whole CI job timeout without naming the culprit. Print
// each test before it runs and abort with a non-zero status if one exceeds a
// generous per-test limit (the slowest test is a few seconds).
constexpr int kPerTestTimeoutSeconds = 120;

class Watchdog {
public:
    explicit Watchdog(std::string name) : name_(std::move(name)) {
        thread_ = std::thread([this] {
            std::unique_lock<std::mutex> lock(mu_);
            if (cv_.wait_for(lock, std::chrono::seconds(kPerTestTimeoutSeconds),
                             [this] { return done_; })) {
                return;
            }
            std::printf("HUNG %s (limit %ds)\n", name_.c_str(), kPerTestTimeoutSeconds);
            std::fflush(stdout);
            std::_Exit(2);
        });
    }

    ~Watchdog() {
        {
            std::lock_guard<std::mutex> lock(mu_);
            done_ = true;
        }
        cv_.notify_all();
        if (thread_.joinable()) {
            thread_.join();
        }
    }

    Watchdog(const Watchdog&) = delete;
    Watchdog& operator=(const Watchdog&) = delete;

private:
    std::string name_;
    std::mutex mu_;
    std::condition_variable cv_;
    bool done_ = false;
    std::thread thread_;
};

}  // namespace

int main() {
    int failed = 0;
    const auto& tests = test::registry();
    for (const auto& test_case : tests) {
        std::printf("RUN %s\n", test_case.name.c_str());
        std::fflush(stdout);
        {
            Watchdog watchdog(test_case.name);
            try {
                test_case.fn();
                std::printf("PASS %s\n", test_case.name.c_str());
            } catch (const test::Failure& failure) {
                ++failed;
                std::printf("FAIL %s: %s\n", test_case.name.c_str(), failure.what());
            } catch (const std::exception& exception) {
                ++failed;
                std::printf("FAIL %s: unexpected exception: %s\n", test_case.name.c_str(),
                            exception.what());
            } catch (...) {
                ++failed;
                std::printf("FAIL %s: unknown exception\n", test_case.name.c_str());
            }
        }
        std::fflush(stdout);
    }
    std::printf("%zu test(s), %d failed\n", tests.size(), failed);
    return failed == 0 ? 0 : 1;
}
