# Candidate test report

These are measurements from the 1.0.0-rc.1 development cycle. Results describe specific runs. The [roadmap](../ROADMAP.md) lists release targets and open verification. Private operational data is excluded.

## Automated checks

The [hosted workflow](https://github.com/i1rr/process-anomaly-monitor/actions/workflows/test.yml) runs strict builds, native sampling, Python unit and integration suites, OS-specific service checks, loopback delivery and package smoke tests. The [failure catalogue](failure-modes.md) maps fixtures to recovery behavior. The Windows local strict Release run passed all 13 CTest entries. On the [intermediate build](https://github.com/i1rr/process-anomaly-monitor/actions/runs/51769376221) the following individual jobs passed. Ubuntu 24.04 exposed a separate service activation failure in that run.

| Hosted job | CTest | Rows across 100 native scans | Elapsed | Initial → final handles or descriptors |
| --- | ---: | ---: | ---: | ---: |
| [Ubuntu 26.04 Release](https://github.com/i1rr/process-anomaly-monitor/actions/runs/51769376221/job/160042821954) | 12/12 | 3,900 | 524 ms | 7 → 7 |
| [Windows x64 Release](https://github.com/i1rr/process-anomaly-monitor/actions/runs/51769376221/job/160042822087) | 13/13 | 15,200 | 1,245 ms | 59 → 59 |

Native scans include serialization and exclude Python, storage and providers. The same Ubuntu Release job tested private-key SSH with a pinned host, a local HTTPS receiver, queue retry and replay, a disposable ordinary service and the separate Linux system sampler. The sampler increased readable images from 2 to 43 out of 43 visible rows on that VM. The Windows job installed, upgraded, rolled back and uninstalled the package on a clean hosted VM. The sanitizer job exercised Linux address, leak and undefined behavior checks. The GCC 16.2 container exercised native code with no build-time network.

## Workload replay

Run from the source root using Python 3.11 or later. The harness creates temporary state, checks assertions on each pass and emits aggregate JSON. Use the same interpreter and optimization flags when comparing changes.

~~~sh
python3 -I -B tests/benchmark.py --ci
python3 -I -B tests/benchmark.py --frames 51840
python3 -I -B tests/benchmark.py --seconds 259200
~~~

The first runs a short mixed test. The second replays 72 hours of five-second observations as fast as possible. The last paces those observations for three elapsed days. All use synthetic frames. Run a separate full-service soak with real collection on each platform. Do not expose or upload the state directory.

These results were collected on Windows x64 with CPython 3.15.3 and SQLite 3.53.4. They cover JSON decode, detection and SQLite, excluding native sampling and transport. Resident memory includes the runtime, fixtures and test harness. CPU is averaged over the replay. The percentages estimate one logical core at five-second cadence.

| Rows | Frames | CPU ms/frame | Estimated CPU | Wall time p95 | Resident p95 |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 100 | 153 | 1.940 | 0.039% | 4.399 ms | 31.78 MiB |
| 500 | 35 | 8.929 | 0.179% | 11.138 ms | 33.13 MiB |
| 2,000 | 24 | 35.156 | 0.703% | 38.712 ms | 38.18 MiB |
| 500 mixed | 51,840 | 9.516 | 0.190% | 12.443 ms | 40.10 MiB |

The accelerated mixed run took 537.35 seconds and completed 2,160 high-load and recovery cycles. The percentile window covered the final 4,096 frames. Warm-to-final steady median resident change was +0.246 MiB, handle change −1 and the final queue was empty. The harness detected the sustained CPU increase after 15 simulated seconds and gradual growth after 60. An isolated spike produced no finding.

In 20 batches of 500, all 10,000 distinct findings were retained. Net growth was 4,096,000 bytes. After restart and a simulated 24-hour outage, 20 summaries totaling 1,537 serialized bytes were retried and acknowledged. In one deliberately oversized batch, 512 findings were retained and 9,488 explicitly omitted. Whole-process peak memory to that point was 52.48 MiB. Queue payload size excludes encryption and protocol overhead.

## Repeating the checks

Follow [build instructions](release.md). For an independent Linux sanitizer run use a separate directory.

~~~sh
cmake -S . -B build-san -DCMAKE_BUILD_TYPE=RelWithDebInfo -DMONITOR_STRICT=ON -DMONITOR_SANITIZERS=ON -DCMAKE_REQUIRE_FIND_PACKAGE_Python3=ON
cmake --build build-san --parallel 2
ASAN_OPTIONS=detect_leaks=1 ctest --test-dir build-san --output-on-failure
~~~

For service measurements include the entire service tree and optional sampler. Sample CPU deltas against elapsed monotonic time, process and thread counts, resident and private memory, handles or descriptors, checkpoint age and disk I/O. Separate start cost, idle and burst windows. On Linux use systemd cgroup accounting. On Windows include the service host, interpreter and native collector in Performance Monitor. Use equivalent start and end windows and investigate continuing growth. Measure payload and wire bytes separately if any route is enabled.

## Limits of the evidence

- The replay and scan counts cannot establish three days of elapsed production stability or a seven-day false-alarm rate. The 30-minute reference budget, start latency distribution, physical write and wire budgets still require field measurement.
- A 10,000-record synthetic Linux Audit fixture checks parser behavior. Live provider recall under load, OS audit overhead, cross-namespace attribution and a labeled accuracy corpus remain unqualified.
- HTTPS and SSH are tested on loopback. Mocked provider responses cannot establish external mailbox or Telegram delivery. No third-party account is required for local operation.
- Actual power loss, a reboot during upgrade, sleep and resume, physical disk exhaustion, a compromised administrator and prolonged independent-host failure were not exercised on operational machines. No destructive test is part of normal installation.
