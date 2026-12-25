#include "snapshot.hpp"

#include <chrono>
#include <fstream>
#include <iostream>
#include <sstream>
#include <stdexcept>
#ifdef _WIN32
#define NOMINMAX
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#endif

namespace fs = std::filesystem;

namespace {
void require(bool condition, const char* what) {
    if (!condition) throw std::runtime_error(what);
}

std::size_t resource_count() {
#ifdef _WIN32
    DWORD handles = 0;
    require(GetProcessHandleCount(GetCurrentProcess(), &handles) != 0, "GetProcessHandleCount");
    return handles;
#else
    std::size_t count = 0;
    for ([[maybe_unused]] const auto& entry : fs::directory_iterator("/proc/self/fd")) ++count;
    return count;
#endif
}

void check_resources() {
    require(!monitor::collect().processes.empty(), "collector warmup");
    const auto before = resource_count();
    const auto start = std::chrono::steady_clock::now();
    std::size_t rows = 0;
    for (int i = 0; i < 100; ++i) {
        const auto data = monitor::collect();
        require(!data.processes.empty(), "live process scan");
        rows += data.processes.size();
        std::ostringstream line;
        monitor::write_snapshot(line, data, i);
        require(line.good(), "serialize live snapshot");
    }
    const auto after = resource_count();
    const auto elapsed = std::chrono::steady_clock::now() - start;
    std::cout << "100 scans, " << rows << " process rows, "
              << std::chrono::duration_cast<std::chrono::milliseconds>(elapsed).count()
              << " ms, handles or descriptors " << before << " -> " << after << '\n';
    require(after <= before + 2, "handle or descriptor count grew across 100 scans");
}

struct Fixture {
    fs::path root = fs::temp_directory_path() /
        ("monitor-proc-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    Fixture() {
        if (!fs::create_directory(root)) throw std::runtime_error("cannot create fixture");
    }
    ~Fixture() {
        std::error_code ec;
        fs::remove_all(root, ec);
    }
    void add(const std::string& pid, const std::string& stat) const {
        fs::create_directory(root / pid);
        std::ofstream(root / pid / "stat", std::ios::binary) << pid << ' ' << stat;
    }
};
}

int main() try {
    Fixture proc;
    proc.add("72", "(two ) names\n) R 20 0 0 0 -1 0 0 0 0 0 24 6 0 0 20 0 1 0 991 99");
    std::ofstream(proc.root / "72/status") << "Name:\ttest\nUid:\t1000\t42\t42\t42\n";
#ifdef __linux__
    fs::create_symlink("/opt/a b", proc.root / "72/exe");
#endif
    proc.add("73", "(broken) R");
    proc.add("74", "(kernel) S 0 0 0 0 -1 2097152 0 0 0 0 1 0 0 0 20 0 1 0 8");
    proc.add("75", "(exited) Z 1 0 0 0 -1 0 0 0 0 0 1 0 0 0 20 0 1 0 8");
    proc.add("self", "");
    auto data = monitor::read_proc(proc.root, 100);
    require(data.processes.size() == 1 && data.skipped == 3, "unexpected process count");
    auto& p = data.processes.front();
    require(p.name == "two ) names\n" && p.pid == 72 && p.ppid == 20, "stat identity");
    require(p.start == 991u && p.cpu_us == 300000u && p.euid == 42u, "stat counters");
#ifdef __linux__
    require(p.path == "/opt/a b", "exe symlink");
#else
    require(p.path.empty(), "missing exe");
#endif
    p.path = "a\"b\\c\n\xff" "é";
    p.euid.reset();
    std::ostringstream json;
    monitor::write_snapshot(json, data, 100);
    const auto line = json.str();
    require(line.find('\n') == std::string::npos, "frame injection");
    require(line.find("a\\\"b\\\\c\\u000a\\ufffdé") != std::string::npos, "path escaping");
    require(line.find("\"euid\":null") != std::string::npos, "missing counter");
    check_resources();
    return 0;
} catch (const std::exception& e) {
    std::cerr << e.what() << '\n';
    return 1;
}
