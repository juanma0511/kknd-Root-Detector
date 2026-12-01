#pragma once

#include <exception>
#include <functional>
#include <mutex>
#include <set>
#include <string>
#include <type_traits>
#include <vector>

struct Detection { std::string id, name, desc; };
struct NativeTaskResult {
    std::string id, name, status, detail;
    std::vector<Detection> signals;
};
enum class NativeProbeStatus { NOT_DETECTED, ERROR, UNSUPPORTED };

// The JNI entry point holds this lock through collection and serialization.
static std::mutex g_scan_mutex;
static std::vector<Detection> g_results;
static std::vector<NativeTaskResult> g_task_results;
static std::set<std::string> g_seen;

template <typename F>
static auto withNativeScan(F&& collectAndSerialize) {
    const std::lock_guard<std::mutex> lock(g_scan_mutex);
    g_results.clear();
    g_task_results.clear();
    g_seen.clear();
    return collectAndSerialize();
}

template <typename F>
static void runNativeTask(const char* id, const char* name, F&& fn) {
    const size_t before = g_results.size();
    NativeTaskResult task;
    task.id = id;
    task.name = name;
    task.status = "SKIPPED";
    task.detail = "Legacy probe produced no signal; successful completion cannot be verified";
    try {
        if constexpr (std::is_same_v<std::invoke_result_t<F>, NativeProbeStatus>) {
            switch (fn()) {
                case NativeProbeStatus::NOT_DETECTED:
                    task.status = "NOT_DETECTED";
                    task.detail = "Native check completed without detections";
                    break;
                case NativeProbeStatus::ERROR:
                    task.status = "ERROR";
                    task.detail = "Native check could not read or validate required data";
                    break;
                case NativeProbeStatus::UNSUPPORTED:
                    task.status = "UNSUPPORTED";
                    task.detail = "Native check is unsupported on this device";
                    break;
            }
        } else {
            fn();
        }
        if (g_results.size() > before) {
            task.status = "DETECTED";
            task.detail = std::to_string(g_results.size() - before) + " native signal(s) detected";
            task.signals.assign(g_results.begin() + before, g_results.end());
        }
    } catch (const std::exception& error) {
        task.status = "ERROR";
        task.detail = error.what();
    } catch (...) {
        task.status = "ERROR";
        task.detail = "Native check threw an unknown exception";
    }
    g_task_results.push_back(task);
}
