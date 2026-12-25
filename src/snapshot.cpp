#include "snapshot.hpp"

#include <ostream>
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
}

void write_snapshot(std::ostream& out, const Snapshot& data, std::int64_t monotonic_ms) {
#ifdef _WIN32
    constexpr auto platform = "windows";
#else
    constexpr auto platform = "linux";
#endif
    out << "{\"version\":1,\"platform\":\"" << platform << "\",\"time_ms\":" << monotonic_ms
        << ",\"skipped\":" << data.skipped << ",\"processes\":[";
    bool first = true;
    for (const auto& p : data.processes) {
        if (!first) out << ',';
        first = false;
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
        out << '}';
    }
    out << "]}";
}
}
