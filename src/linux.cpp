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
#include <algorithm>
#include <linux/capability.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <memory>
#include <set>
#include <sys/stat.h>
#include <sys/syscall.h>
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

void add_local_mounts(Mounts& result, const char* table, bool container = false) {
    std::ifstream input(table);
    std::array<char, 8192> buffer;
    for (int i = 0; i < 4096 && input.getline(buffer.data(), static_cast<std::streamsize>(buffer.size())); ++i) {
        View line(buffer.data());
        const auto separator = line.find(" - ");
        if (separator == View::npos) continue;
        auto details = line.substr(separator + 3);
        const auto type = token(details);
        std::uint64_t id{};
        if (((container && type == "overlay") ||
             type == "ext4" || type == "xfs" || type == "btrfs" || type == "tmpfs" ||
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

// A single-purpose child lists descriptor directories. It has no command
// language, path input, network connection or access to the output stream.
struct DirectoryRequest { std::uint32_t pid, limit; };
struct DirectoryReply {
    std::uint32_t handles{}, sockets{};
    std::uint32_t complete{};
    std::array<std::uint64_t, 4096> inodes{};
};

bool transfer(int fd, void* data, std::size_t bytes, bool send) {
    auto* chunk = static_cast<char*>(data);
    while (bytes) {
        const auto n = send ? ::write(fd, chunk, bytes) : ::read(fd, chunk, bytes);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        const auto count = static_cast<std::size_t>(n);
        bytes -= count;
        chunk += count;
    }
    return true;
}

int request_pipe = -1, reply_pipe = -1;

void enumerate(const fs::path& dir, std::size_t budget, DirectoryReply& reply) {
    std::unique_ptr<DIR, CloseDirectory> fd(::opendir((dir / "fd").c_str()));
    if (!fd) return;
    for (;;) {
        errno = 0;
        const auto* entry = ::readdir(fd.get());
        if (!entry) {
            reply.complete = errno == 0 ? 1u : 0u;
            return;
        }
        if (entry->d_name[0] == '.') continue;
        if (reply.handles >= std::min(budget, reply.inodes.size())) return;
        ++reply.handles;
        std::array<char, 40> buffer;
        const auto size = ::readlinkat(::dirfd(fd.get()), entry->d_name, buffer.data(), buffer.size());
        if (size < 0) return;
        const View value(buffer.data(), static_cast<std::size_t>(size));
        std::uint64_t inode{};
        if (value.starts_with("socket:[") && value.ends_with(']') &&
            parse(value.substr(8, value.size() - 9), inode))
            reply.inodes[reply.sockets++] = inode;
    }
}

void reader(int input, int output) {
    // Stack a second filter on the service's existing syscall allowlist.
    // No open of a regular file, even through procfs magic links. No more
    // children or capability changes. The only data channel is the pipe.
    sock_filter rules[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, nr)),
#ifdef SYS_open
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_open, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_clone, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_capset, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_openat, 0, 4),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, args[2])),
        BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, O_WRONLY | O_RDWR | O_CREAT | O_TRUNC | O_PATH, 1, 0),
        BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, O_DIRECTORY, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)
    };
    sock_fprog program{static_cast<unsigned short>(std::size(rules)), rules};
    if (::syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &program) != 0) ::_exit(1);
    // Fail closed if an ordinary open is possible or the restriction is absent.
    if (::open("/proc/self/stat", O_RDONLY | O_CLOEXEC) != -1 || errno != EPERM) ::_exit(1);
    DirectoryRequest req{};
    while (transfer(input, &req, sizeof(req), false)) {
        if (!req.pid || req.limit > 4096) ::_exit(1);
        DirectoryReply reply{};
        enumerate(fs::path("/proc") / std::to_string(req.pid), req.limit, reply);
        if (!transfer(output, &reply, offsetof(DirectoryReply, inodes), true) ||
            !transfer(output, reply.inodes.data(), reply.sockets * sizeof(std::uint64_t), true)) ::_exit(1);
    }
    ::_exit(0);
}

void descriptors(const fs::path& dir, Process& p, std::size_t budget, DirectoryReply& reply) {
    if (request_pipe < 0) {
        enumerate(dir, budget, reply);
        return;
    }
    DirectoryRequest req{p.pid, static_cast<std::uint32_t>(std::min<std::size_t>(budget, 4096))};
    if (!transfer(request_pipe, &req, sizeof(req), true) ||
        !transfer(reply_pipe, &reply, offsetof(DirectoryReply, inodes), false) ||
        reply.handles > req.limit || reply.sockets > reply.handles || reply.complete > 1 ||
        !transfer(reply_pipe, reply.inodes.data(), reply.sockets * sizeof(std::uint64_t), false))
        throw std::runtime_error("descriptor reader unavailable");
}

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

    Network(const fs::path& root, std::string ns, std::size_t budget = 32768)
        : current_ns(std::move(ns)), remaining_rows(budget) {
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
        DirectoryReply reply{};
        descriptors(dir, p, remaining_fds, reply);
        remaining_fds -= reply.handles;
        if (!reply.complete) {
            struct stat info{};
            if (::lstat((dir / "fd").c_str(), &info) == 0 && S_ISDIR(info.st_mode) && info.st_size > 0)
                p.handles = static_cast<std::uint64_t>(info.st_size);
            if (!remaining_fds || reply.handles >= 4096) limited = true;
            return;
        }
        p.handles = reply.handles;
        if (!available || limited || current_ns != link_text(dir / "ns/net")) return;
        p.listeners.emplace();
        p.peers.emplace();
        for (std::size_t i = 0; i < reply.sockets; ++i) {
            if (const auto found = sockets.find(reply.inodes[i]); found != sockets.end()) {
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
    Network network(root, link_text(root / "self/ns/net"));
    if (network.available)
        result.tcp_listeners.emplace(network.tcp_listeners.begin(), network.tcp_listeners.end());
    const auto local = root == "/proc" ? local_mounts() : Mounts{};
    const auto host_pid = link_text(root / "1/ns/pid");
    const auto host_mnt = link_text(root / "1/ns/mnt");
    std::unordered_map<std::string, Network> networks;
    std::unordered_map<std::string, Mounts> mounts;
    std::size_t extra_rows = 32768;
    std::size_t extra_fds = 65536;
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
        const auto net = link_text(dir / "ns/net");
        const auto mnt = link_text(dir / "ns/mnt");
        const auto pidns = link_text(dir / "ns/pid");
        const auto scoped = !net.empty() && !mnt.empty() && !pidns.empty() &&
                            !host_pid.empty() && !host_mnt.empty() && !network.current_ns.empty();
        std::array<char, 2048> cg{};
        const auto group = read_prefix(dir / "cgroup", cg);
        const bool docker = group.find("/docker/") != View::npos || group.find("/docker-") != View::npos;
        const bool isolated = docker || net != network.current_ns || pidns != host_pid || mnt != host_mnt;
        p->isolation = !scoped ? "unknown" : !isolated ? "host" :
            (docker ? "docker " : "isolated ") + pidns + " " + mnt + " " + net;
        // A bounded, static system unit name only. Avoid user slices,
        // templated instances, container IDs and command lines.
        constexpr View prefix = "0::/system.slice/";
        if (scoped && !isolated && group.substr(0, prefix.size()) == prefix) {
            auto unit = group.substr(prefix.size());
            if (!unit.empty() && unit.back() == '\n') unit.remove_suffix(1);
            constexpr View alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-";
            if (unit.size() > 8 && unit.size() <= 80 && unit.substr(unit.size() - 8) == ".service" &&
                unit.find_first_not_of(alphabet) == View::npos)
                p->service = std::string(unit);
        }
        const Mounts* allowed = &local;
        if (root == "/proc" && scoped && mnt != host_mnt && (docker || pidns != host_pid) &&
            (mounts.contains(mnt) || mounts.size() < 32)) {
            auto [it, added] = mounts.try_emplace(mnt);
            if (added) add_local_mounts(it->second, (dir / "mountinfo").c_str(), true);
            allowed = &it->second;
        }
        p->file_id = image_identity(dir, *allowed, p->path);
        // Read the kernel's tables for the target namespace, never enter it.
        // A missing, over-budget or changing table is unknown, never empty.
        Network* table = &network;
        if (!net.empty() && net != network.current_ns) {
            table = nullptr;
            if (networks.contains(net) || (extra_rows && networks.size() < 32)) {
                auto [it, added] = networks.try_emplace(net, dir, net, extra_rows);
                if (added) {
                    extra_rows = it->second.remaining_rows;
                    if (link_text(dir / "ns/net") != net) it->second.limited = true;
                }
                table = &it->second;
            }
        }
        if (table) {
            if (table != &network) table->remaining_fds = extra_fds;
            table->attach(dir, *p);
            if (table != &network) extra_fds = table->remaining_fds;
            if (table->limited && p->listeners && p->listeners->empty() && p->peers && p->peers->empty()) {
                p->listeners.reset();
                p->peers.reset();
            }
        }
        if (net != link_text(dir / "ns/net") || mnt != link_text(dir / "ns/mnt") ||
            pidns != link_text(dir / "ns/pid")) {
            ++result.skipped;
            continue;
        }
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
void start_socket_reader() {
    int requests[2]{}, replies[2]{};
    if (::pipe2(requests, O_CLOEXEC) || ::pipe2(replies, O_CLOEXEC))
        throw std::runtime_error("descriptor pipes unavailable");
    const auto child = ::fork();
    if (child < 0) throw std::runtime_error("descriptor reader unavailable");
    if (child == 0) {
        ::close(requests[1]);
        ::close(replies[0]);
        ::close(STDIN_FILENO);
        ::close(STDOUT_FILENO);
        ::close(STDERR_FILENO);
        reader(requests[0], replies[1]);
        ::_exit(1);
    }
    ::close(requests[0]);
    ::close(replies[1]);
    // Drop the directory override permanently in the sampler before reading
    // metadata. Never add any right that was absent in the calling process.
    __user_cap_header_struct header{_LINUX_CAPABILITY_VERSION_3, 0};
    __user_cap_data_struct caps[2]{};
    if (::syscall(SYS_capget, &header, caps)) throw std::runtime_error("capability query failed");
    constexpr auto keep = 1u << CAP_SYS_PTRACE;
    caps[0].effective &= keep;
    caps[0].permitted &= keep;
    caps[0].inheritable &= keep;
    caps[1] = {};
    if (::syscall(SYS_capset, &header, caps)) throw std::runtime_error("capability drop failed");
    request_pipe = requests[1];
    reply_pipe = replies[0];
}

Snapshot collect() {
    const auto hz = sysconf(_SC_CLK_TCK);
    if (hz < 1) throw std::runtime_error("cannot read clock tick rate");
    return read_proc("/proc", static_cast<std::uint64_t>(hz));
}
#endif
}
