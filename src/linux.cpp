#include "snapshot.hpp"

#include <array>
#include <charconv>
#include <fstream>
#include <limits>
#include <stdexcept>
#include <string_view>
#include <utility>

#ifdef __linux__
#include <arpa/inet.h>
#include <cerrno>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <memory>
#include <set>
#include <sys/stat.h>
#include <unistd.h>
#include <unordered_map>
#include <unordered_set>
#endif

namespace monitor {
namespace fs = std::filesystem;
namespace {
using View = std::string_view;
constexpr auto max_counter = std::numeric_limits<std::uint64_t>::max();

template<typename T>
bool parse(View text, T& number, int base = 10) {
    if (text.empty()) return false;
    const auto end = text.data() + text.size();
    const auto parsed = std::from_chars(text.data(), end, number, base);
    return parsed.ec == std::errc{} && parsed.ptr == end;
}

View token(View& fields) {
    const auto begin = fields.find_first_not_of(" \t\n\r");
    if (begin == View::npos) return {};
    fields.remove_prefix(begin);
    const auto value = fields.substr(0, fields.find_first_of(" \t\n\r"));
    fields.remove_prefix(value.size());
    return value;
}

// Reads only the bounded prefix needed for the documented proc fields.
template<std::size_t N>
View read_prefix(const fs::path& path, std::array<char, N>& buffer) {
    std::ifstream input(path, std::ios::binary);
    input.read(buffer.data(), static_cast<std::streamsize>(buffer.size()));
    if (input.bad()) return {};
    return {buffer.data(), static_cast<std::size_t>(input.gcount())};
}

View field(View contents, View name) {
    while (!contents.empty()) {
        const auto end = contents.find('\n');
        const auto line = contents.substr(0, end);
        if (line.starts_with(name)) return line.substr(name.size());
        if (end == View::npos) break;
        contents.remove_prefix(end + 1);
    }
    return {};
}

std::optional<Process> read_stat(const fs::path& path, std::uint64_t hz) {
    std::array<char, 4096> buffer;
    const auto stat = read_prefix(path, buffer);
    // Field 2 (comm) may itself contain spaces, newlines and parentheses.
    const auto open = stat.find('(');
    const auto close = stat.rfind(')');
    if (close == View::npos || open >= close || stat.size() == buffer.size()) return {};

    Process p;
    auto id = stat.substr(0, open);
    if (!parse(token(id), p.pid) || !p.pid || !token(id).empty()) return {};
    p.name = stat.substr(open + 1, close - open - 1);
    auto fields = stat.substr(close + 1);
    std::array<View, 20> columns;
    for (auto& value : columns) value = token(fields);
    // Fields 3..22 in proc_pid_stat(5).
    std::uint64_t flags{}, user{}, kernel{}, threads{}, start{};
    if (!parse(columns[1], p.ppid) || !parse(columns[6], flags) ||
        !parse(columns[11], user) || !parse(columns[12], kernel) ||
        !parse(columns[17], threads) || !parse(columns[19], start)) return {};
    constexpr auto kernel_thread = 0x00200000u;
    if (columns[0] == "Z" || columns[0] == "X" || (flags & kernel_thread)) return {};
    p.threads = threads;
    p.start = start;
    if (user <= max_counter - kernel) {
        const auto total = user + kernel;
        const auto fraction = (total % hz) * 1000000 / hz;
        if (total / hz <= (max_counter - fraction) / 1000000)
            p.cpu_us = (total / hz) * 1000000 + fraction;
    }
    return p;
}

void read_counters(const fs::path& dir, Process& p) {
    std::array<char, 8192> buffer;
    const auto status = read_prefix(dir / "status", buffer);
    auto ids = field(status, "Uid:");
    token(ids);
    std::uint32_t effective{};
    if (parse(token(ids), effective)) p.euid = effective;
    std::uint64_t caps{};
    auto mask = field(status, "CapEff:");
    if (parse(token(mask), caps, 16)) p.privilege = "caps:" + std::to_string(caps);
    auto rss = field(status, "VmRSS:");
    std::uint64_t value{};
    if (parse(token(rss), value) && token(rss) == "kB" && value <= max_counter / 1024)
        p.rss_bytes = value * 1024;
    const auto counters = read_prefix(dir / "io", buffer);
    auto input = field(counters, "read_bytes:");
    auto output = field(counters, "write_bytes:");
    if (parse(token(input), value)) p.read_bytes = value;
    if (parse(token(output), value)) p.write_bytes = value;
}

std::string link_text(const fs::path& path) {
    std::error_code error;
    const auto link = fs::read_symlink(path, error);
    return error ? std::string{} : link.string();
}

#ifdef __linux__
std::optional<std::string> read_boot(const fs::path& root) {
    std::array<char, 64> buffer;
    const auto raw = read_prefix(root / "sys/kernel/random/boot_id", buffer);
    const auto id = raw.substr(0, raw.find('\n'));
    if (id.size() != 36 || id.find_first_not_of("abcdef0123456789-") != View::npos) return {};
    return std::string(id);
}

struct FileDescriptor {
    int fd;
    ~FileDescriptor() { if (fd >= 0) ::close(fd); }
};

using Mounts = std::unordered_set<std::uint64_t>;

void add_local_mounts(Mounts& result, const char* table) {
    std::ifstream input(table);
    std::array<char, 8192> buffer;
    for (int i = 0; i < 4096 && input.getline(buffer.data(), static_cast<std::streamsize>(buffer.size())); ++i) {
        View line(buffer.data());
        const auto separator = line.find(" - ");
        if (separator == View::npos) continue;
        auto details = line.substr(separator + 3);
        const auto type = token(details);
        std::uint64_t id{};
        if ((type == "ext4" || type == "xfs" || type == "btrfs" || type == "tmpfs" ||
             type == "f2fs" || type == "ext3" || type == "ext2" || type == "squashfs") &&
            parse(token(line), id)) result.insert(id);
    }
}

Mounts local_mounts() {
    Mounts result;
    add_local_mounts(result, "/proc/self/mountinfo");
    // A sandboxed sampler has its own mount IDs. An O_PATH handle for a
    // host executable still refers to the mount in the host namespace.
    if (link_text("/proc/self/ns/mnt") != link_text("/proc/1/ns/mnt"))
        add_local_mounts(result, "/proc/1/mountinfo");
    return result;
}

// /proc/<pid>/exe is a kernel-generated magic link. It pins the actual
// executable, including an unlinked one. Never resolve its text as a path.
// Reject unknown mounts before requesting filesystem metadata.
std::optional<std::string> image_identity(const fs::path& dir, const Mounts& local, View expected) {
    if (local.empty() || expected.empty()) return {};
    FileDescriptor image{::open((dir / "exe").c_str(), O_PATH | O_CLOEXEC)};
    if (image.fd < 0) return {};
    const auto id = std::to_string(image.fd);
    std::array<char, 512> buffer;
    auto mount = field(read_prefix("/proc/self/fdinfo/" + id, buffer), "mnt_id:");
    std::uint64_t number{};
    if (!parse(token(mount), number) || !local.contains(number) ||
        link_text("/proc/self/fd/" + id) != expected) return {};
    struct stat info{};
    if (::fstat(image.fd, &info) != 0 || !S_ISREG(info.st_mode)) return {};
    return std::to_string(info.st_dev) + ":" + std::to_string(info.st_ino) + ":" +
        std::to_string(info.st_size) + ":" + std::to_string(info.st_mtim.tv_sec) + ":" +
        std::to_string(info.st_mtim.tv_nsec);
}

struct Endpoint {
    bool peer;
    std::string address;
};

std::string endpoint(View address, bool ipv6, bool tcp) {
    const auto digits = ipv6 ? 32u : 8u;
    std::uint16_t port{};
    if (address.size() != digits + 5 || address[digits] != ':' ||
        !parse(address.substr(digits + 1), port, 16)) return {};
    // proc formats IPv4/IPv6 as one or four native-endian 32-bit words.
    std::array<std::uint32_t, 4> words{};
    for (unsigned i = 0; i < digits; i += 8) {
        if (!parse(address.substr(i, 8), words[i / 8], 16)) return {};
    }
    char text[INET6_ADDRSTRLEN]{};
    if (!::inet_ntop(ipv6 ? AF_INET6 : AF_INET, words.data(), text, sizeof(text))) return {};
    std::string result(tcp ? "tcp:" : "udp:");
    if (ipv6) result += '[';
    result += text;
    if (ipv6) result += ']';
    result += ':';
    result += std::to_string(port);
    return result;
}

struct CloseDirectory {
    void operator()(DIR* directory) const { ::closedir(directory); }
};

struct Network {
    std::unordered_map<std::uint64_t, Endpoint> sockets;
    std::set<std::string> tcp_listeners;
    std::string current_ns;
    std::size_t remaining_rows{32768};
    std::size_t remaining_fds{65536};
    bool available{};
    bool limited{};

    void read_table(const fs::path& path, bool tcp, bool ipv6) {
        std::ifstream table(path);
        std::array<char, 1024> buffer;
        const auto length = static_cast<std::streamsize>(buffer.size());
        if (!table.getline(buffer.data(), length) || View(buffer.data()).find("inode") == View::npos) {
            limited = true;
            return;
        }
        available = true;
        while (table.getline(buffer.data(), length)) {
            if (!remaining_rows) {
                limited = true;
                return;
            }
            --remaining_rows;
            View line(buffer.data());
            token(line);
            const auto local = token(line);
            const auto remote = token(line);
            const auto state = token(line);
            for (int i = 0; i < 5; ++i) token(line);
            std::uint64_t inode{};
            if (!parse(token(line), inode)) {
                limited = true;
                continue;
            }
            const bool peer = state == "01";
            // TCP listening, unconnected UDP bound sockets and established peers.
            if (!inode || (!peer && state != (tcp ? "0A" : "07"))) continue;
            auto value = endpoint(peer ? remote : local, ipv6, tcp);
            if (value.empty()) limited = true;
            else {
                if (tcp && !peer) {
                    if (tcp_listeners.size() < 512) tcp_listeners.insert(value);
                    else if (!tcp_listeners.contains(value)) limited = true;
                }
                sockets.emplace(inode, Endpoint{peer, std::move(value)});
            }
        }
        if (!table.eof()) limited = true;
    }

    explicit Network(const fs::path& root) : current_ns(link_text(root / "self/ns/net")) {
        if (current_ns.empty()) {
            limited = true;
            return;
        }
        read_table(root / "net/tcp", true, false);
        read_table(root / "net/tcp6", true, true);
        read_table(root / "net/udp", false, false);
        read_table(root / "net/udp6", false, true);
    }

    void attach(const fs::path& dir, Process& p) {
        std::unique_ptr<DIR, CloseDirectory> fd(::opendir((dir / "fd").c_str()));
        if (!fd) {
            // Linux 6.2+ exposes an aggregate count even when per-descriptor
            // enumeration is denied. Older kernels report zero for unknown.
            struct stat info{};
            if (::lstat((dir / "fd").c_str(), &info) == 0 && S_ISDIR(info.st_mode) && info.st_size > 0)
                p.handles = static_cast<std::uint64_t>(info.st_size);
            return;
        }
        const int directory = ::dirfd(fd.get());
        const bool visible = available && current_ns == link_text(dir / "ns/net");
        if (visible) {
            p.listeners.emplace();
            p.peers.emplace();
        }
        std::uint64_t count = 0;
        for (;;) {
            errno = 0;
            const auto* entry = ::readdir(fd.get());
            if (!entry) {
                if (!errno) p.handles = count;
                else limited = true;
                return;
            }
            if (entry->d_name[0] == '.') continue;
            if (!remaining_fds || count >= 4096) {
                limited = true;
                // Recent kernels expose the descriptor count in the fd directory size.
                struct stat info{};
                if (::fstat(directory, &info) == 0 && info.st_size > 0)
                    p.handles = static_cast<std::uint64_t>(info.st_size);
                return;
            }
            --remaining_fds;
            ++count;
            if (!visible || sockets.empty()) continue;
            // Inspect the link itself only. Never open another process's descriptors.
            std::array<char, 40> buffer;
            const auto size = ::readlinkat(directory, entry->d_name, buffer.data(), buffer.size());
            if (size < 0) {
                if (errno != ENOENT) limited = true;
                continue;
            }
            const View value(buffer.data(), static_cast<std::size_t>(size));
            std::uint64_t inode{};
            if (!value.starts_with("socket:[") || !value.ends_with(']') ||
                !parse(value.substr(8, value.size() - 9), inode)) continue;
            if (const auto found = sockets.find(inode); found != sockets.end()) {
                const auto& socket = found->second;
                if (!add_endpoint(socket.peer ? p.peers : p.listeners, socket.address)) limited = true;
            }
        }
    }
};
#endif
}

Snapshot read_proc(const fs::path& root, std::uint64_t ticks_per_second) {
    if (!ticks_per_second || ticks_per_second > max_counter / 1000000)
        throw std::invalid_argument("invalid clock tick rate");
    Snapshot result;
#ifdef __linux__
    result.boot_id = read_boot(root);
    Network network(root);
    if (network.available)
        result.tcp_listeners.emplace(network.tcp_listeners.begin(), network.tcp_listeners.end());
    const auto local = root == "/proc" ? local_mounts() : Mounts{};
#endif
    for (const auto& item : fs::directory_iterator(root)) {
        const auto& dir = item.path();
        const auto name = dir.filename().string();
        std::uint32_t pid{};
        if (!parse(name, pid)) continue;
        auto p = read_stat(dir / "stat", ticks_per_second);
        if (!p || p->pid != pid) {
            ++result.skipped;
            continue;
        }
        p->path = link_text(dir / "exe");
        read_counters(dir, *p);
#ifdef __linux__
        p->file_id = image_identity(dir, local, p->path);
        network.attach(dir, *p);
#endif
        const auto check = read_stat(dir / "stat", ticks_per_second);
        if (!check || check->start != p->start || check->pid != p->pid || check->name != p->name ||
            link_text(dir / "exe") != p->path) {
            ++result.skipped;
            continue;
        }
        if (!result.append(std::move(*p))) break;
    }
#ifdef __linux__
    result.net_limited = network.limited;
#endif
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
