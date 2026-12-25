#include "snapshot.hpp"

#include <charconv>
#include <chrono>
#include <cstdlib>
#include <iostream>
#include <stdexcept>
#include <string_view>
#include <thread>

int main(int argc, char** argv) try {
    using namespace std::chrono;
    std::ios::sync_with_stdio(false);
    unsigned interval = 5;
    const bool once = argc == 2 && std::string_view(argv[1]) == "--once";
    if (argc == 3 && std::string_view(argv[1]) == "--interval") {
        const std::string_view value(argv[2]);
        const auto end = value.data() + value.size();
        const auto [ptr, err] = std::from_chars(value.data(), end, interval);
        if (err != std::errc{} || ptr != end || interval < 1 || interval > 3600) {
            throw std::invalid_argument("interval must be 1 to 3600 seconds");
        }
    } else if (argc != 1 && !once) {
        std::cerr << "Usage: process-anomaly-monitor [--once | --interval SECONDS]\n";
        return argc == 2 && std::string_view(argv[1]) == "--help" ? 0 : 2;
    }

#ifdef __linux__
    if (std::getenv("MONITOR_SOCKET_READER")) monitor::start_socket_reader();
#endif
    std::uint64_t sequence = 0;
    do {
        const auto now = steady_clock::now();
        const auto snapshot = monitor::collect();
        if (snapshot.processes.empty()) {
            throw std::runtime_error("no processes visible");
        }
        monitor::write_snapshot(std::cout, snapshot, duration_cast<milliseconds>(now.time_since_epoch()).count(),
                                ++sequence);
        std::cout << std::endl;
        if (!std::cout) return 1;
        if (!once) std::this_thread::sleep_until(now + seconds(interval));
    } while (!once);
} catch (const std::exception& error) {
    std::cerr << "Collector error: " << error.what() << '\n';
    return 1;
}
