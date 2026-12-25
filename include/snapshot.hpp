#pragma once

#include <cstdint>
#include <filesystem>
#include <iosfwd>
#include <optional>
#include <string>
#include <vector>

namespace monitor {
struct Process {
    std::uint32_t pid{};
    std::uint32_t ppid{};
    std::string name;
    std::string path;
    std::optional<std::uint64_t> start;
    std::optional<std::uint64_t> cpu_us;
    std::optional<std::uint32_t> euid;
};

struct Snapshot {
    std::vector<Process> processes;
    std::size_t skipped{};
};

Snapshot collect();
Snapshot read_proc(const std::filesystem::path& root, std::uint64_t ticks_per_second);
void write_snapshot(std::ostream& out, const Snapshot& data, std::int64_t monotonic_ms);
}
