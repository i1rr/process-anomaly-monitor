#include "snapshot.hpp"

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <tlhelp32.h>

#include <memory>
#include <stdexcept>
#include <string_view>
#include <system_error>

namespace monitor {
namespace {
struct Close {
    void operator()(HANDLE handle) const { CloseHandle(handle); }
};
using Handle = std::unique_ptr<void, Close>;

std::uint64_t ticks(FILETIME time) {
    return (static_cast<std::uint64_t>(time.dwHighDateTime) << 32) | time.dwLowDateTime;
}

std::string utf8(std::wstring_view value) {
    const auto length = static_cast<int>(value.size());
    std::string result(value.size() * 3, '\0');
    const int written = WideCharToMultiByte(CP_UTF8, 0, value.data(), length, result.data(),
                                            static_cast<int>(result.size()), nullptr, nullptr);
    if (written <= 0) throw std::runtime_error("could not convert process name");
    result.resize(static_cast<std::size_t>(written));
    return result;
}
}

Snapshot collect() {
    Snapshot data;
    FILETIME before{};
    GetSystemTimeAsFileTime(&before);
    const auto raw = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (raw == INVALID_HANDLE_VALUE) {
        throw std::system_error(static_cast<int>(GetLastError()), std::system_category(), "snapshot");
    }
    Handle snapshot(raw);
    PROCESSENTRY32W entry{};
    entry.dwSize = sizeof(entry);
    std::wstring path(32768, L'\0');
    for (BOOL ok = Process32FirstW(snapshot.get(), &entry); ok; ok = Process32NextW(snapshot.get(), &entry)) {
        if (entry.th32ProcessID == 0) continue;
        Process p;
        p.pid = entry.th32ProcessID;
        p.ppid = entry.th32ParentProcessID;
        p.name = utf8(entry.szExeFile);
        Handle process(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, p.pid));
        if (process) {
            FILETIME start{}, exit_time{}, kernel{}, user{};
            if (GetProcessTimes(process.get(), &start, &exit_time, &kernel, &user)) {
                // A PID can be reused between enumeration and OpenProcess.
                if (ticks(start) > ticks(before)) {
                    ++data.skipped;
                    continue;
                }
                p.start = ticks(start);
                p.cpu_us = (ticks(kernel) + ticks(user)) / 10;
            }
            auto length = static_cast<DWORD>(path.size());
            if (QueryFullProcessImageNameW(process.get(), 0, path.data(), &length)) {
                p.path = utf8(std::wstring_view(path.data(), length));
            }
        }
        data.processes.push_back(std::move(p));
    }
    const auto error = GetLastError();
    if (error != ERROR_NO_MORE_FILES) {
        throw std::system_error(static_cast<int>(error), std::system_category(), "process enumeration");
    }
    return data;
}
}
