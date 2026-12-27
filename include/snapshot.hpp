#pragma once

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <iosfwd>
#include <optional>
#include <string>
#include <vector>

namespace monitor {
inline constexpr std::size_t max_frame = 8 * 1024 * 1024;
inline constexpr std::size_t max_processes = 32768;
inline constexpr std::size_t max_endpoints = 64;
using Endpoints = std::optional<std::vector<std::string>>;

struct Process {
    std::uint32_t pid{};
    std::uint32_t ppid{};
    std::string name;
    std::string path;
    std::optional<std::uint64_t> start;
    std::optional<std::uint64_t> cpu_us;
    std::optional<std::uint32_t> euid;
    std::optional<std::uint64_t> rss_bytes;
    std::optional<std::uint64_t> threads;
    std::optional<std::uint64_t> handles;
    std::optional<std::uint64_t> read_bytes;
    std::optional<std::uint64_t> write_bytes;
    std::optional<std::string> account;
    std::optional<std::string> privilege;
    std::optional<std::string> file_id;
    std::optional<std::string> isolation;
    std::optional<std::string> service;
    Endpoints listeners;
    Endpoints peers;
};

struct Snapshot {
    std::vector<Process> processes;
    std::size_t skipped{};
    std::optional<std::string> boot_id;
    Endpoints tcp_listeners;
    bool net_limited{};
    bool truncated{};

    // Bound the live row storage as well as the eventual JSON frame.
    bool append(Process&& process);
private:
    std::size_t text_bytes{};
};

bool add_endpoint(Endpoints& group, const std::string& endpoint);
Snapshot collect();
#ifdef __linux__
void start_socket_reader();
#endif
Snapshot read_proc(const std::filesystem::path& root, std::uint64_t ticks_per_second);
void write_snapshot(std::ostream& out, const Snapshot& data, std::int64_t monotonic_ms,
                    std::uint64_t sequence = 1);
}
