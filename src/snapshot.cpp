#include "snapshot.hpp"

#include <algorithm>
#include <ostream>
#include <sstream>
#include <utility>
#include <string_view>

namespace monitor {
namespace {
// Linux names can contain arbitrary bytes. Never let a name break a JSON frame.
void write_string(std::ostream& out, std::string_view text) {
    constexpr char hex[] = "0123456789abcdef";
    out << '"';
    while (!text.empty()) {
        const auto c = static_cast<unsigned char>(text.front());
        text.remove_prefix(1);
        if (c == '"' || c == '\\') {
            out << '\\' << static_cast<char>(c);
        } else if (c < 0x20) {
            out << "\\u00" << hex[c / 16] << hex[c % 16];
        } else if (c < 0x80) {
            out << static_cast<char>(c);
        } else {
            const std::size_t n = c < 0xe0 ? 1u : (c < 0xf0 ? 2u : 3u);
            bool valid = c >= 0xc2 && c <= 0xf4 && text.size() >= n;
            for (std::size_t i = 0; valid && i < n; ++i) {
                const auto b = static_cast<unsigned char>(text[i]);
                valid = b >= 0x80 && b <= 0xbf;
                if (i == 0 && ((c == 0xe0 && b < 0xa0) || (c == 0xed && b >= 0xa0) ||
                               (c == 0xf0 && b < 0x90) || (c == 0xf4 && b >= 0x90))) {
                    valid = false;
                }
            }
            if (valid) {
                out << static_cast<char>(c) << text.substr(0, n);
                text.remove_prefix(n);
            } else {
                out << "\\ufffd";
            }
        }
    }
    out << '"';
}

template<typename T>
void number(std::ostream& out, std::optional<T> value) {
    if (value) out << *value;
    else out << "null";
}

void optional_text(std::ostream& out, const std::optional<std::string>& value) {
    if (value) write_string(out, *value);
    else out << "null";
}

void endpoints(std::ostream& out, const Endpoints& group) {
    if (!group) {
        out << "null";
        return;
    }
    out << '[';
    bool first = true;
    for (const auto& address : *group) {
        if (!first) out << ',';
        first = false;
        write_string(out, address);
    }
    out << ']';
}

void write_process(std::ostream& out, const Process& p) {
    out << "{\"pid\":" << p.pid << ",\"ppid\":" << p.ppid << ",\"name\":";
    write_string(out, p.name);
    out << ",\"path\":";
    write_string(out, p.path);
    out << ",\"start\":";
    number(out, p.start);
    out << ",\"cpu_us\":";
    number(out, p.cpu_us);
    out << ",\"euid\":";
    number(out, p.euid);
    out << ",\"rss_bytes\":";
    number(out, p.rss_bytes);
    out << ",\"threads\":";
    number(out, p.threads);
    out << ",\"handles\":";
    number(out, p.handles);
    out << ",\"read_bytes\":";
    number(out, p.read_bytes);
    out << ",\"write_bytes\":";
    number(out, p.write_bytes);
    out << ",\"account\":";
    optional_text(out, p.account);
    out << ",\"privilege\":";
    optional_text(out, p.privilege);
    out << ",\"file_id\":";
    optional_text(out, p.file_id);
    if (p.service) {
        out << ",\"service\":";
        write_string(out, *p.service);
    }
    if (p.isolation) {
        out << ",\"isolation\":";
        write_string(out, *p.isolation);
    }
    out << ",\"listeners\":";
    endpoints(out, p.listeners);
    out << ",\"peers\":";
    endpoints(out, p.peers);
    out << '}';
}
}

bool add_endpoint(Endpoints& group, const std::string& endpoint) {
    if (!group) group.emplace();
    if (std::find(group->begin(), group->end(), endpoint) != group->end()) return true;
    if (group->size() >= max_endpoints) return false;
    group->push_back(endpoint);
    return true;
}

bool Snapshot::append(Process&& process) {
    auto bytes = process.name.size() + process.path.size();
    if (process.file_id) bytes += process.file_id->size();
    if (process.service) bytes += process.service->size();
    if (process.isolation) bytes += process.isolation->size();
    if (process.account) bytes += process.account->size();
    if (process.privilege) bytes += process.privilege->size();
    for (const auto* group : {&process.listeners, &process.peers}) {
        if (*group) {
            for (const auto& endpoint : **group) bytes += sizeof(std::string) + endpoint.size();
        }
    }
    if (processes.size() >= max_processes || bytes > max_frame - text_bytes) {
        truncated = true;
        return false;
    }
    text_bytes += bytes;
    processes.push_back(std::move(process));
    return true;
}

void write_snapshot(std::ostream& out, const Snapshot& data, std::int64_t monotonic_ms,
                    std::uint64_t sequence) {
#ifdef _WIN32
    constexpr auto platform = "windows";
#else
    constexpr auto platform = "linux";
#endif
    std::ostringstream row;
    row.exceptions(std::ios::badbit | std::ios::failbit);
    row << "{\"version\":2,\"platform\":\"" << platform << "\",\"time_ms\":" << monotonic_ms
        << ",\"seq\":" << sequence << ",\"boot_id\":";
    optional_text(row, data.boot_id);
    if (data.tcp_listeners) {
        row << ",\"tcp_listeners\":";
        endpoints(row, data.tcp_listeners);
    }
    row << ",\"skipped\":" << data.skipped << ",\"net_limited\":" << (data.net_limited ? "true" : "false")
        << ",\"processes\":[";
    out << row.view();
    // Reserve the closing fields and the newline (CRLF on Windows).
    std::size_t used = row.view().size() + 32;
    bool truncated = data.truncated;
    std::size_t written = 0;
    for (const auto& p : data.processes) {
        row.str("");
        if (written) row << ',';
        write_process(row, p);
        if (written >= max_processes || used + row.view().size() > max_frame) {
            truncated = true;
            break;
        }
        used += row.view().size();
        out << row.view();
        ++written;
    }
    out << "],\"truncated\":" << (truncated ? "true" : "false") << '}';
}
}
