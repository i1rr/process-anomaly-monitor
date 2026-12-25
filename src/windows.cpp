#include "snapshot.hpp"

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <psapi.h>
#include <sddl.h>
#include <tlhelp32.h>
#include <winternl.h>

#include <array>
#include <cstring>
#include <limits>
#include <memory>
#include <stdexcept>
#include <string_view>
#include <system_error>
#include <unordered_map>
#include <utility>

namespace monitor {
namespace {
struct Close {
    void operator()(HANDLE handle) const { CloseHandle(handle); }
};
using Handle = std::unique_ptr<void, Close>;

std::uint64_t ticks(FILETIME time) {
    return (static_cast<std::uint64_t>(time.dwHighDateTime) << 32) | time.dwLowDateTime;
}

std::string utf8(std::wstring_view value) {
    const auto length = static_cast<int>(value.size());
    std::string result(value.size() * 3, '\0');
    const int written = WideCharToMultiByte(CP_UTF8, 0, value.data(), length, result.data(),
                                            static_cast<int>(result.size()), nullptr, nullptr);
    if (written <= 0) throw std::runtime_error("could not convert process name");
    result.resize(static_cast<std::size_t>(written));
    return result;
}

std::optional<std::string> account_sid(HANDLE process, Process& row) {
    HANDLE raw{};
    if (!OpenProcessToken(process, TOKEN_QUERY, &raw)) return {};
    Handle token(raw);
    alignas(TOKEN_USER) std::array<std::byte, sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE> user{};
    DWORD size{};
    TOKEN_ELEVATION elevation{};
    if (GetTokenInformation(token.get(), TokenElevation, &elevation, sizeof(elevation), &size))
        row.privilege = elevation.TokenIsElevated ? "elevated" : "standard";
    if (!GetTokenInformation(token.get(), TokenUser, user.data(), static_cast<DWORD>(user.size()), &size))
        return {};
    const auto sid = reinterpret_cast<const TOKEN_USER*>(user.data())->User.Sid;
    wchar_t* text{};
    if (!IsValidSid(sid) || !ConvertSidToStringSidW(sid, &text)) return {};
    std::unique_ptr<wchar_t, decltype(&LocalFree)> owner(text, &LocalFree);
    return utf8(text);
}

// Only query attributes on local disk devices. NT object parsing must fail
// closed on a reparse anywhere in the path, including a parent junction.
// This identifies the on-disk entry, not the mapped bytes of a running image.
std::optional<std::string> disk_identity(HANDLE process, std::wstring& buffer) {
    auto size = static_cast<DWORD>(buffer.size());
    if (!QueryFullProcessImageNameW(process, PROCESS_NAME_NATIVE, buffer.data(), &size)) return {};
    std::wstring_view path(buffer.data(), size);
    constexpr std::wstring_view prefix = L"\\Device\\HarddiskVolume";
    if (!path.starts_with(prefix) || path.size() > std::numeric_limits<USHORT>::max() / sizeof(wchar_t))
        return {};
    path.remove_prefix(prefix.size());
    const auto end = path.find_first_not_of(L"0123456789");
    if (end == 0 || end == path.npos || path[end] != L'\\' || path.find(L':') != path.npos) return {};

    const auto bytes = static_cast<USHORT>(size * sizeof(wchar_t));
    UNICODE_STRING name{bytes, bytes, buffer.data()};
    OBJECT_ATTRIBUTES attributes{};
    InitializeObjectAttributes(&attributes, &name, OBJ_DONT_REPARSE, nullptr, nullptr);
    IO_STATUS_BLOCK status{};
    HANDLE raw{};
    const auto result = NtOpenFile(&raw, FILE_READ_ATTRIBUTES, &attributes, &status,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        FILE_NON_DIRECTORY_FILE | FILE_OPEN_NO_RECALL | FILE_COMPLETE_IF_OPLOCKED);
    if (result < 0) return {};
    Handle file(raw);
    BY_HANDLE_FILE_INFORMATION info{};
    FILE_ID_INFO id{};
    if (result != 0 || !GetFileInformationByHandle(file.get(), &info) ||
        (info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_OFFLINE)) ||
        !GetFileInformationByHandleEx(file.get(), FileIdInfo, &id, sizeof(id))) return {};
    std::string key = std::to_string(id.VolumeSerialNumber);
    key += ':';
    constexpr char hex[] = "0123456789abcdef";
    for (const auto byte : id.FileId.Identifier) {
        key += hex[byte >> 4];
        key += hex[byte & 15];
    }
    const auto length = (static_cast<std::uint64_t>(info.nFileSizeHigh) << 32) | info.nFileSizeLow;
    return key + ":" + std::to_string(length) + ":" + std::to_string(ticks(info.ftLastWriteTime));
}

void read_counters(HANDLE handle, Process& p) {
    DWORD count{};
    if (GetProcessHandleCount(handle, &count)) p.handles = count;
    PROCESS_MEMORY_COUNTERS memory{};
    if (GetProcessMemoryInfo(handle, &memory, sizeof(memory))) p.rss_bytes = memory.WorkingSetSize;
    IO_COUNTERS io{};
    if (GetProcessIoCounters(handle, &io)) {
        p.read_bytes = io.ReadTransferCount;
        p.write_bytes = io.WriteTransferCount;
    }
}

struct Connections {
    Endpoints listeners;
    Endpoints peers;
};

struct Network {
    std::unordered_map<DWORD, Connections> owners;
    bool limited{};
    bool available{};

    void record(DWORD pid, bool tcp, bool peer, int family, const void* bytes, DWORD port) {
        if (!pid) return;
        char address[INET6_ADDRSTRLEN]{};
        if (!InetNtopA(family, bytes, address, sizeof(address))) {
            limited = true;
            return;
        }
        std::string text = tcp ? "tcp:" : "udp:";
        if (family == AF_INET6) text += '[';
        text += address;
        if (family == AF_INET6) text += ']';
        text += ':';
        text += std::to_string(ntohs(static_cast<u_short>(port)));
        auto& owner = owners[pid];
        if (!add_endpoint(peer ? owner.peers : owner.listeners, text)) limited = true;
    }

    template<class Table, class Row>
    bool read(ULONG family, bool tcp, const auto& emit) {
        constexpr DWORD limit = 2 * 1024 * 1024;
        DWORD size = 16 * 1024;
        std::vector<std::byte> buffer;
        for (int retry = 0; retry < 3 && size <= limit; ++retry) {
            buffer.resize(size);
            const auto result = tcp
                ? GetExtendedTcpTable(buffer.data(), &size, FALSE, family, TCP_TABLE_OWNER_PID_ALL, 0)
                : GetExtendedUdpTable(buffer.data(), &size, FALSE, family, UDP_TABLE_OWNER_PID, 0);
            if (result == ERROR_INSUFFICIENT_BUFFER) continue;
            constexpr auto offset = offsetof(Table, table);
            if (result != NO_ERROR || buffer.size() < offset) return false;
            DWORD count{};
            std::memcpy(&count, buffer.data(), sizeof(count));
            if (count > (buffer.size() - offset) / sizeof(Row) || count > max_processes) return false;
            for (std::size_t i = 0; i < count; ++i) {
                Row item{};
                std::memcpy(&item, buffer.data() + offset + i * sizeof(Row), sizeof(Row));
                emit(item);
            }
            available = true;
            return true;
        }
        return false;
    }

    Network() {
        // Keep partial positive evidence if any one address family is unavailable.
        if (!read<MIB_TCPTABLE_OWNER_PID, MIB_TCPROW_OWNER_PID>(AF_INET, true, [&](const auto& r) {
                if (r.dwState == MIB_TCP_STATE_LISTEN)
                    record(r.dwOwningPid, true, false, AF_INET, &r.dwLocalAddr, r.dwLocalPort);
                if (r.dwState == MIB_TCP_STATE_ESTAB)
                    record(r.dwOwningPid, true, true, AF_INET, &r.dwRemoteAddr, r.dwRemotePort);
            })) limited = true;
        if (!read<MIB_TCP6TABLE_OWNER_PID, MIB_TCP6ROW_OWNER_PID>(AF_INET6, true, [&](const auto& r) {
                if (r.dwState == MIB_TCP_STATE_LISTEN)
                    record(r.dwOwningPid, true, false, AF_INET6, r.ucLocalAddr, r.dwLocalPort);
                if (r.dwState == MIB_TCP_STATE_ESTAB)
                    record(r.dwOwningPid, true, true, AF_INET6, r.ucRemoteAddr, r.dwRemotePort);
            })) limited = true;
        if (!read<MIB_UDPTABLE_OWNER_PID, MIB_UDPROW_OWNER_PID>(AF_INET, false, [&](const auto& r) {
                record(r.dwOwningPid, false, false, AF_INET, &r.dwLocalAddr, r.dwLocalPort);
            })) limited = true;
        if (!read<MIB_UDP6TABLE_OWNER_PID, MIB_UDP6ROW_OWNER_PID>(AF_INET6, false, [&](const auto& r) {
                record(r.dwOwningPid, false, false, AF_INET6, r.ucLocalAddr, r.dwLocalPort);
            })) limited = true;
    }

    void attach(Process& p) {
        if (!available || !p.start) return;
        if (auto found = owners.find(p.pid); found != owners.end()) {
            p.listeners = std::move(found->second.listeners);
            p.peers = std::move(found->second.peers);
        }
        if (!p.listeners) p.listeners.emplace();
        if (!p.peers) p.peers.emplace();
    }
};
}

Snapshot collect() {
    Snapshot data;
    FILETIME before{};
    GetSystemTimeAsFileTime(&before);
    const auto raw = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (raw == INVALID_HANDLE_VALUE) {
        throw std::system_error(static_cast<int>(GetLastError()), std::system_category(), "snapshot");
    }
    Handle snapshot(raw);
    // Sample sockets between enumeration and PID creation-time validation.
    Network network;
    data.net_limited = network.limited;
    PROCESSENTRY32W entry{};
    entry.dwSize = sizeof(entry);
    std::wstring path(32768, L'\0');
    for (BOOL ok = Process32FirstW(snapshot.get(), &entry); ok; ok = Process32NextW(snapshot.get(), &entry)) {
        if (entry.th32ProcessID == 0) continue;
        Process p;
        p.pid = entry.th32ProcessID;
        p.ppid = entry.th32ParentProcessID;
        p.name = utf8(entry.szExeFile);
        p.threads = entry.cntThreads;
        Handle process(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, p.pid));
        if (process) {
            FILETIME start{}, exit_time{}, kernel{}, user{};
            if (GetProcessTimes(process.get(), &start, &exit_time, &kernel, &user)) {
                if (ticks(start) > ticks(before) || ticks(exit_time) != 0) {
                    ++data.skipped;
                    continue;
                }
                p.start = ticks(start);
                p.cpu_us = (ticks(kernel) + ticks(user)) / 10;
                read_counters(process.get(), p);
                p.account = account_sid(process.get(), p);
                network.attach(p);
                auto length = static_cast<DWORD>(path.size());
                if (QueryFullProcessImageNameW(process.get(), 0, path.data(), &length)) {
                    p.path = utf8(std::wstring_view(path.data(), length));
                    p.file_id = disk_identity(process.get(), path);
                }
            }
        }
        if (!data.append(std::move(p))) return data;
    }
    const auto error = GetLastError();
    if (error != ERROR_NO_MORE_FILES) {
        throw std::system_error(static_cast<int>(error), std::system_category(), "process enumeration");
    }
    return data;
}
}
