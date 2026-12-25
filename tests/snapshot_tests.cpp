#include "snapshot.hpp"

#include <algorithm>
#include <chrono>
#include <fstream>
#include <iostream>
#include <sstream>
#include <stdexcept>
#ifdef _WIN32
#define NOMINMAX
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#elif defined(__linux__)
#include <unistd.h>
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
    const auto initial = monitor::collect();
#ifdef _WIN32
    const auto self = GetCurrentProcessId();
#else
    const auto self = static_cast<std::uint32_t>(::getpid());
#endif
    const auto match = std::find_if(initial.processes.begin(), initial.processes.end(),
                                    [self](const auto& process) { return process.pid == self; });
    require(match != initial.processes.end(), "collector visible to itself");
    require(match->start && match->threads && *match->threads && match->rss_bytes &&
            match->read_bytes && match->write_bytes && match->handles, "live resource counters");
#ifdef _WIN32
    require(match->account && match->account->starts_with("S-1-"), "collector SID");
#endif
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

void check_bounds() {
    monitor::Endpoints addresses;
    require(monitor::add_endpoint(addresses, "tcp:[::1]:80"), "first endpoint");
    require(monitor::add_endpoint(addresses, "tcp:[::1]:80") && addresses->size() == 1,
            "duplicate endpoint");
    for (std::size_t i = 1; i < monitor::max_endpoints; ++i)
        require(monitor::add_endpoint(addresses, "udp:127.0.0.1:" + std::to_string(i)), "endpoint capacity");
    require(!monitor::add_endpoint(addresses, "udp:[::1]:9999"), "endpoint limit");

    monitor::Snapshot burst;
    for (std::uint32_t i = 1; i <= 48; ++i) {
        monitor::Process p;
        p.pid = i;
        p.path.assign(32768, '\n');
        require(burst.append(std::move(p)), "before escaping");
    }
    std::ostringstream output;
    monitor::write_snapshot(output, burst, 5000, 17);
    require(output.view().size() + 2 <= monitor::max_frame &&
            output.view().ends_with("],\"truncated\":true}"), "bounded complete frame");
    require(output.view().find("\"seq\":17") != std::string::npos, "sequence number");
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

#ifdef __linux__
void check_sockets(Fixture& proc) {
    fs::create_directories(proc.root / "net");
    fs::create_directories(proc.root / "self/ns");
    fs::create_directories(proc.root / "72/ns");
    fs::create_directories(proc.root / "72/fd");
    fs::create_symlink("net:[11]", proc.root / "self/ns/net");
    fs::create_symlink("net:[11]", proc.root / "72/ns/net");
    fs::create_symlink("socket:[123]", proc.root / "72/fd/4");
    fs::create_symlink("socket:[123]", proc.root / "72/fd/5");
    fs::create_symlink("socket:[456]", proc.root / "72/fd/6");
    fs::create_symlink("socket:[789]", proc.root / "72/fd/7");
    fs::create_symlink("/not-opened", proc.root / "72/fd/8");
    for (const auto* protocol : {"tcp", "udp", "tcp6", "udp6"})
        std::ofstream(proc.root / "net" / protocol) << " sl local_address rem_address st ... inode\n";
    std::ofstream(proc.root / "net/tcp", std::ios::app)
        << " 0: 00000000:1F90 00000000:0000 0A 0:0 0:0 0 10 0 123\n"
        << " 1: 00000000:1234 00000000:01BB 01 0:0 0:0 0 10 0 456\n"
        << " 2: 00000000:0050 00000000:0000 0A 0:0 0:0 0 20 0 777\n";
    std::ofstream(proc.root / "net/udp6", std::ios::app)
        << " 2: 00000000000000000000000000000000:0035 00000000000000000000000000000000:0000 07 "
        << "0:0 0:0 0 10 0 789\n";
    auto data = monitor::read_proc(proc.root, 100);
    require(data.processes.size() == 1 && !data.net_limited, "complete network tables");
    require(data.tcp_listeners && data.tcp_listeners->size() == 2 &&
            data.tcp_listeners->front() == "tcp:0.0.0.0:80", "namespace includes unattributed TCP listeners");
    std::ostringstream frame;
    monitor::write_snapshot(frame, data, 1);
    require(frame.str().find("\"tcp_listeners\":[\"tcp:0.0.0.0:80\",\"tcp:0.0.0.0:8080\"]")
            != std::string::npos, "namespace listener serialization");
    const auto& p = data.processes.front();
    require(p.handles == 5 && p.listeners && p.listeners->size() == 2, "descriptor count and sharing");
    require(std::find(p.listeners->begin(), p.listeners->end(), "tcp:0.0.0.0:8080") != p.listeners->end(),
            "TCP listener");
    require(std::find(p.listeners->begin(), p.listeners->end(), "udp:[::]:53") != p.listeners->end(),
            "UDP bind");
    require(p.peers && p.peers->size() == 1 && p.peers->front() == "tcp:0.0.0.0:443", "TCP peer");
    fs::remove(proc.root / "72/ns/net");
    fs::create_symlink("net:[12]", proc.root / "72/ns/net");
    std::ofstream(proc.root / "net/tcp6", std::ios::app) << "invalid row\n";
    const auto limited = monitor::read_proc(proc.root, 100);
    require(limited.net_limited && !limited.processes.at(0).listeners &&
            !limited.processes.at(0).peers, "namespace and malformed input");
    fs::create_directories(proc.root / "1/ns");
    for (const auto* kind : {"pid", "mnt"}) {
        fs::create_symlink(std::string(kind) + ":[1]", proc.root / "1/ns" / kind);
        fs::create_symlink(std::string(kind) + ":[2]", proc.root / "72/ns" / kind);
    }
    std::ofstream(proc.root / "72/cgroup") << "0::/system.slice/docker-test.scope\n";
    fs::create_directories(proc.root / "72/net");
    for (const auto* protocol : {"tcp", "udp", "tcp6", "udp6"})
        std::ofstream(proc.root / "72/net" / protocol) << " sl local_address rem_address st ... inode\n";
    std::ofstream(proc.root / "72/net/tcp", std::ios::app)
        << " 0: 0100007F:0050 00000000:0000 0A 0:0 0:0 0 10 0 123\n";
    const auto isolated = monitor::read_proc(proc.root, 100);
    const auto& peer = isolated.processes.at(0);
    require(peer.isolation && peer.isolation->starts_with("docker ") && peer.listeners &&
            peer.listeners->size() == 1 && peer.listeners->front() == "tcp:127.0.0.1:80",
            "same inode in another namespace is resolved only there");
    fs::remove(proc.root / "72/net/tcp6");
    require(!monitor::read_proc(proc.root, 100).processes.at(0).peers, "incomplete container network stays unknown");
}
#endif
}

int main() try {
    Fixture proc;
    proc.add("72", "(two ) names\n) R 20 0 0 0 -1 0 0 0 0 0 24 6 0 0 20 0 1 0 991 99");
    std::ofstream(proc.root / "72/status") << "Name:\ttest\nUid:\t1000\t42\t42\t42\nVmRSS:\t23 kB\nCapEff:\t000000000000000a\n";
    std::ofstream(proc.root / "72/io") << "read_bytes: 1234\nwrite_bytes: 5678\n";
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
    require(p.privilege == "caps:10", "effective capability mask");
    require(p.threads == 1 && p.rss_bytes == 23 * 1024 && p.read_bytes == 1234 && p.write_bytes == 5678,
            "process resource counters");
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
    require(line.find("\"version\":2") != std::string::npos &&
            line.find("\"listeners\":null,\"peers\":null") != std::string::npos,
            "unavailable network state");
#ifdef __linux__
    check_sockets(proc);
#endif
    check_bounds();
    check_resources();
    return 0;
} catch (const std::exception& e) {
    std::cerr << e.what() << '\n';
    return 1;
}
