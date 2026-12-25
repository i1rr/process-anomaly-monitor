#include "snapshot.hpp"

#include <fstream>
#include <iterator>
#include <sstream>
#include <stdexcept>
#include <utility>

#ifdef __linux__
#include <unistd.h>
#endif

namespace monitor {
namespace fs = std::filesystem;
namespace {
std::optional<Process> read_stat(const fs::path& path, std::uint64_t hz) try {
    std::ifstream file(path, std::ios::binary);
    const std::string stat{std::istreambuf_iterator<char>(file), {}};
    // Field 2 (comm) may itself contain spaces, newlines and parentheses.
    const auto open = stat.find('(');
    const auto close = stat.rfind(')');
    if (close == std::string::npos || open >= close) return {};

    Process p;
    if (!(std::istringstream(stat.substr(0, open)) >> p.pid)) return {};
    p.name = stat.substr(open + 1, close - open - 1);
    std::istringstream fields(stat.substr(close + 1));
    char state;
    std::string skip;
    std::uint64_t flags, user, kernel, start;
    // Fields 3-9, 10-15 and 16-22 of proc_pid_stat(5).
    if (!(fields >> state >> p.ppid >> skip >> skip >> skip >> skip >> flags
                 >> skip >> skip >> skip >> skip >> user >> kernel
                 >> skip >> skip >> skip >> skip >> skip >> skip >> start)) return {};
    constexpr auto kernel_thread = 0x00200000u;
    if (state == 'Z' || state == 'X' || (flags & kernel_thread)) return {};
    const auto total = user + kernel;
    p.cpu_us = (total / hz) * 1000000 + (total % hz) * 1000000 / hz;
    p.start = start;
    return p;
} catch (const std::ios_base::failure&) {
    // The process can disappear while the kernel is producing its stat record.
    return {};
}

std::optional<std::uint32_t> effective_uid(const fs::path& path) {
    std::ifstream status(path);
    for (std::string line; std::getline(status, line);) {
        if (!line.starts_with("Uid:")) continue;
        std::uint32_t real, effective;
        if (std::istringstream(line.substr(4)) >> real >> effective) return effective;
        break;
    }
    return {};
}
}

Snapshot read_proc(const fs::path& root, std::uint64_t ticks_per_second) {
    if (!ticks_per_second) throw std::invalid_argument("invalid clock tick rate");
    Snapshot result;
    for (const auto& item : fs::directory_iterator(root)) {
        const auto& dir = item.path();
        const auto name = dir.filename().string();
        if (name.find_first_not_of("0123456789") != std::string::npos) continue;
        auto p = read_stat(dir / "stat", ticks_per_second);
        if (!p) {
            ++result.skipped;
            continue;
        }
        std::error_code error;
        const auto exe = fs::read_symlink(dir / "exe", error);
        if (!error) p->path = exe.string();
        p->euid = effective_uid(dir / "status");
        const auto check = read_stat(dir / "stat", ticks_per_second);
        if (!check || check->start != p->start || check->pid != p->pid || check->name != p->name) {
            ++result.skipped;
            continue;
        }
        result.processes.push_back(std::move(*p));
    }
    return result;
}

#ifdef __linux__
Snapshot collect() {
    const auto hz = sysconf(_SC_CLK_TCK);
    if (hz < 1) throw std::runtime_error("cannot read clock tick rate");
    return read_proc("/proc", static_cast<std::uint64_t>(hz));
}
#endif
}
