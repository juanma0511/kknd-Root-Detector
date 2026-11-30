#include "../../main/cpp/native_scan_state.h"
#include <cassert>
#include <chrono>
#include <stdexcept>
#include <thread>

int main() {
    runNativeTask("legacy", "Legacy read failure", [] {});
    assert(g_task_results.back().status == "SKIPPED");
    runNativeTask("read", "Read failure", [] { return NativeProbeStatus::ERROR; });
    assert(g_task_results.back().status == "ERROR");
    runNativeTask("read", "Successful read", [] { return NativeProbeStatus::NOT_DETECTED; });
    assert(g_task_results.back().status == "NOT_DETECTED");
    runNativeTask("read", "Unsupported", [] { return NativeProbeStatus::UNSUPPORTED; });
    assert(g_task_results.back().status == "UNSUPPORTED");
    runNativeTask("throws", "Exception", [] { throw std::runtime_error("read failed"); });
    assert(g_task_results.back().status == "ERROR");
    runNativeTask("positive", "Finding", [] { g_results.push_back({"signal", "Signal", "Evidence"}); });
    assert(g_task_results.back().status == "DETECTED");
    assert(g_task_results.back().signals.size() == 1);

    auto scan = [](const char* id) {
        for (int i = 0; i < 100; ++i) {
            withNativeScan([id] {
                runNativeTask(id, id, [id] {
                    std::this_thread::sleep_for(std::chrono::microseconds(50));
                    g_results.push_back({id, id, id});
                });
                assert(g_task_results.size() == 1);
                assert(g_task_results[0].signals[0].id == id);
            });
        }
    };
    std::thread first(scan, "first"), second(scan, "second");
    first.join();
    second.join();
}
