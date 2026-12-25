// Windows service host. Only the monitor processes created in our private
// job are subject to crash cleanup. No handles to observed processes exist here.
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <string>
#include <string_view>
#include <type_traits>
#include <vector>

namespace {
using View = std::wstring_view;
namespace fs = std::filesystem;
constexpr DWORD shutdown_ms = 15000;
struct Failure { DWORD code; };
struct Close {
    void operator()(HANDLE handle) const { CloseHandle(handle); }
};
using Handle = std::unique_ptr<void, Close>;

Handle checked(HANDLE handle) {
    if (!handle || handle == INVALID_HANDLE_VALUE) throw Failure{GetLastError()};
    return Handle(handle);
}

fs::path module_path() {
    std::wstring path(32768, L'\0');
    const auto size = GetModuleFileNameW(nullptr, path.data(), static_cast<DWORD>(path.size()));
    if (!size || size >= path.size()) throw Failure{ERROR_BAD_PATHNAME};
    path.resize(size);
    return fs::path(path);
}

// CreateProcessW passes a single string. Protect empty arguments, quotes
// and runs of backslashes before both literal and closing quotes.
void argument(std::wstring& command, View value) {
    if (!command.empty()) command += L' ';
    command += L'"';
    std::size_t slashes = 0;
    for (const wchar_t c : value) {
        if (c == L'\\') {
            ++slashes;
            continue;
        }
        command.append(c == L'"' ? 2 * slashes + 1 : slashes, L'\\');
        command += c;
        slashes = 0;
    }
    command.append(2 * slashes, L'\\');
    command += L'"';
    if (command.size() >= 32767) throw Failure{ERROR_BAD_LENGTH};
}

Handle create_job() {
    auto job = checked(CreateJobObjectW(nullptr, nullptr));
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE |
                                             JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
    if (!SetInformationJobObject(job.get(), JobObjectExtendedLimitInformation, &limits, sizeof(limits)))
        throw Failure{GetLastError()};
    return job;
}

Handle child_event(HANDLE event, DWORD access, const wchar_t* variable) {
    HANDLE duplicate{};
    if (!DuplicateHandle(GetCurrentProcess(), event, GetCurrentProcess(), &duplicate, access, TRUE, 0))
        throw Failure{GetLastError()};
    auto owner = checked(duplicate);
    const auto value = std::to_wstring(reinterpret_cast<std::uintptr_t>(duplicate));
    if (!SetEnvironmentVariableW(variable, value.c_str())) throw Failure{GetLastError()};
    return owner;
}

Handle launch(const fs::path& executable, std::wstring command, HANDLE job, HANDLE stop, HANDLE health) {
    auto wait_stop = child_event(stop, SYNCHRONIZE, L"PAM_STOP_HANDLE");
    auto signal_health = child_event(health, EVENT_MODIFY_STATE, L"PAM_HEALTH_HANDLE");
    SECURITY_ATTRIBUTES security{sizeof(SECURITY_ATTRIBUTES), nullptr, TRUE};
    auto null_device = checked(CreateFileW(L"NUL", GENERIC_READ | GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE, &security, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
    HANDLE inherited[]{wait_stop.get(), signal_health.get(), null_device.get()};

    // Assign the job atomically during creation so a host crash cannot leave
    // behind an unowned helper. The job handle itself must not be inherited.
    SIZE_T size{};
    InitializeProcThreadAttributeList(nullptr, 2, 0, &size);
    if (!size) throw Failure{GetLastError()};
    std::vector<std::byte> storage(size);
    auto* attributes = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(storage.data());
    if (!InitializeProcThreadAttributeList(attributes, 2, 0, &size)) throw Failure{GetLastError()};
    std::unique_ptr<std::remove_pointer_t<LPPROC_THREAD_ATTRIBUTE_LIST>, decltype(&DeleteProcThreadAttributeList)>
        cleanup(attributes, &DeleteProcThreadAttributeList);
    if (!UpdateProcThreadAttribute(attributes, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, inherited,
                                   sizeof(inherited), nullptr, nullptr) ||
        !UpdateProcThreadAttribute(attributes, 0, PROC_THREAD_ATTRIBUTE_JOB_LIST, &job,
                                   sizeof(job), nullptr, nullptr)) throw Failure{GetLastError()};

    STARTUPINFOEXW startup{};
    startup.StartupInfo.cb = sizeof(startup);
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    startup.StartupInfo.hStdInput = null_device.get();
    startup.StartupInfo.hStdOutput = null_device.get();
    startup.StartupInfo.hStdError = null_device.get();
    startup.lpAttributeList = attributes;
    PROCESS_INFORMATION info{};
    const auto root = module_path().parent_path();
    if (!CreateProcessW(executable.c_str(), command.data(), nullptr, nullptr, TRUE,
                        EXTENDED_STARTUPINFO_PRESENT | CREATE_NO_WINDOW, nullptr, root.c_str(),
                        &startup.StartupInfo, &info)) throw Failure{GetLastError()};
    Handle thread(info.hThread);
    return Handle(info.hProcess);
}

DWORD supervise(HANDLE process, HANDLE stop, HANDLE health, DWORD watchdog_ms, const auto& stopping) {
    HANDLE waits[]{stop, process, health};
    for (;;) {
        const auto result = WaitForMultipleObjects(3, waits, FALSE, watchdog_ms);
        if (result == WAIT_OBJECT_0 + 2) continue;  // auto-reset event, one fresh period
        if (result == WAIT_OBJECT_0 + 1) return ERROR_PROCESS_ABORTED;
        if (result == WAIT_FAILED) return GetLastError();
        stopping();
        if (!SetEvent(stop)) return GetLastError();
        const auto ended = WaitForSingleObject(process, shutdown_ms);
        if (ended == WAIT_FAILED) return GetLastError();
        if (ended == WAIT_TIMEOUT || result == WAIT_TIMEOUT) return ERROR_TIMEOUT;
        DWORD code{};
        if (!GetExitCodeProcess(process, &code)) return GetLastError();
        return code == 0 ? ERROR_SUCCESS : ERROR_PROCESS_ABORTED;
    }
}

#ifndef MONITOR_SERVICE_TEST
wchar_t service_name[] = L"ProcessAnomalyMonitor";
std::vector<std::wstring> arguments;
Handle stop_event;

DWORD WINAPI control(DWORD code, DWORD, void*, void*) {
    if (code == SERVICE_CONTROL_INTERROGATE) return NO_ERROR;
    if (code != SERVICE_CONTROL_SHUTDOWN && code != SERVICE_CONTROL_STOP) return ERROR_CALL_NOT_IMPLEMENTED;
    return SetEvent(stop_event.get()) ? NO_ERROR : GetLastError();
}

bool report(SERVICE_STATUS_HANDLE service, DWORD state, DWORD error = 0) {
    SERVICE_STATUS status{};
    status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    status.dwCurrentState = state;
    status.dwWin32ExitCode = error;
    if (state == SERVICE_RUNNING) status.dwControlsAccepted = SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN;
    if (state == SERVICE_START_PENDING || state == SERVICE_STOP_PENDING) {
        status.dwWaitHint = shutdown_ms + 2000;
        status.dwCheckPoint = 1;
    }
    return SetServiceStatus(service, &status) != FALSE;
}

DWORD run(SERVICE_STATUS_HANDLE service) {
    if (!report(service, SERVICE_START_PENDING)) return GetLastError();
    if (arguments.empty() || !fs::path(arguments.front()).is_absolute()) return ERROR_BAD_ARGUMENTS;
    const auto root = module_path().parent_path();
    const auto python = root / L"python" / L"python.exe";
    std::wstring command;
    argument(command, python.native());
    argument(command, L"-I");
    argument(command, L"-B");
    argument(command, (root / L"scripts" / L"agent.py").native());
    argument(command, L"run");
    argument(command, L"--state");
    argument(command, arguments.front());
    argument(command, L"--collector");
    argument(command, (root / L"process-anomaly-monitor.exe").native());
    for (std::size_t i = 1; i < arguments.size(); ++i) argument(command, arguments[i]);

    auto job = create_job();
    auto health = checked(CreateEventW(nullptr, FALSE, FALSE, nullptr));
    auto process = launch(python, command, job.get(), stop_event.get(), health.get());
    if (!report(service, SERVICE_RUNNING)) return GetLastError();
    return supervise(process.get(), stop_event.get(), health.get(), 60000,
                     [service] { report(service, SERVICE_STOP_PENDING); });
}

void WINAPI service_main(DWORD, wchar_t**) {
    const auto service = RegisterServiceCtrlHandlerExW(service_name, control, nullptr);
    if (!service) return;
    DWORD result{};
    try {
        result = run(service);
    } catch (Failure failure) {
        result = failure.code;
    } catch (...) {
        result = ERROR_UNHANDLED_EXCEPTION;
    }
    // All resources owned by run(), including the job, have been released.
    report(service, SERVICE_STOPPED, result);
}
#else
HANDLE event_from_environment(const wchar_t* name) {
    std::array<wchar_t, 32> value{};
    const auto size = GetEnvironmentVariableW(name, value.data(), static_cast<DWORD>(value.size()));
    if (!size || size >= value.size()) throw Failure{ERROR_INVALID_HANDLE};
    return reinterpret_cast<HANDLE>(static_cast<std::uintptr_t>(std::stoull(value.data())));
}

constexpr View test_argument = L"two words\\\"中\\\\";
int test_child(int argc, wchar_t** argv) {
    if (argc != 4 || View(argv[2]) != test_argument || !View(argv[3]).empty()) return 1;
    const auto stop = event_from_environment(L"PAM_STOP_HANDLE");
    const auto health = event_from_environment(L"PAM_HEALTH_HANDLE");
    // Children may signal progress but cannot clear or request a service stop.
    if (SetEvent(stop) || !SetEvent(health)) return 2;
    return WaitForSingleObject(stop, 30000) == WAIT_OBJECT_0 ? 0 : 3;
}

int test_host() {
    const auto executable = module_path();
    std::wstring command;
    argument(command, executable.native());
    argument(command, L"child");
    argument(command, test_argument);
    argument(command, L"");
    for (int mode = 0; mode < 3; ++mode) {
        auto job = create_job();
        auto stop = checked(CreateEventW(nullptr, TRUE, FALSE, nullptr));
        auto health = checked(CreateEventW(nullptr, FALSE, FALSE, nullptr));
        auto process = launch(executable, command, job.get(), stop.get(), health.get());
        if (WaitForSingleObject(health.get(), 10000) != WAIT_OBJECT_0) return 4;
        if (mode == 2) {
            job.reset();
            if (WaitForSingleObject(process.get(), 5000) != WAIT_OBJECT_0) return 5;
            continue;
        }
        if (mode == 0 && !SetEvent(stop.get())) return 6;
        bool stopping = false;
        const auto result = supervise(process.get(), stop.get(), health.get(), 100, [&] { stopping = true; });
        const DWORD expected = mode == 0 ? ERROR_SUCCESS : ERROR_TIMEOUT;
        if (!stopping || result != expected) return 7;
    }
    return 0;
}
#endif
}

int wmain(int argc, wchar_t** argv) try {
#ifndef MONITOR_SERVICE_TEST
    arguments.assign(argv + 1, argv + argc);
    stop_event = checked(CreateEventW(nullptr, TRUE, FALSE, nullptr));
    SERVICE_TABLE_ENTRYW table[]{{service_name, service_main}, {nullptr, nullptr}};
    return StartServiceCtrlDispatcherW(table) ? 0 : 1;
#else
    return argc > 1 ? test_child(argc, argv) : test_host();
#endif
} catch (...) {
    return 1;
}
