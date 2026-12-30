# Candidate test report

These are measurements from the 1.0.0 candidate cycle. Results describe specific runs. The [release records](https://github.com/i1rr/process-anomaly-monitor/tree/main/docs/releases) contain per-build evidence. The [roadmap](../ROADMAP.md) lists release targets and open verification. Private operational data is excluded.

## Automated checks

The [subsequent qualification build](https://github.com/i1rr/process-anomaly-monitor/actions/runs/51770134380) passed all five jobs. In particular, the [Ubuntu 24.04 service test](https://github.com/i1rr/process-anomaly-monitor/actions/runs/51770134380/job/160045258386) passed after using a private read-only runtime mount compatible with systemd 255. The job recorded 12/12 CTest entries, 3,900 process rows in 211 ms over 100 scans, 7 descriptors before and after, and 43/43 resolved images with the optional sampler. The service and socket tests verify capability limits, separate identities, a second learning stream, scope removal, rollback and uninstall.

The local MSVC static analysis pass on the four Windows translation units produced no diagnostics in project code. It reported C6101 in two unused inline SDK functions in ws2tcpip.h (WSAGetIPUserMtu and WSAGetRecvIPEcn). The local Windows loopback tests passed against an implicit-TLS SMTP fixture and an HTTPS endpoint, including rejection of a certificate outside the configured trust store.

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

## Measuring journal writes

Run `python -I -B tests/bench_writes.py` on the same filesystem before and after a change. Each temporary journal receives a warm-up frame and three simulated minutes at five-second intervals. The quiet case uses learned workers. The repeat case keeps the same workers and one shell alert. The churn case changes one worker every other frame. The script checks counts and reports application I/O, commits, CPU time, report bytes and file growth separately.

Windows process transfer counters include non-disk I/O. Linux also reports storage bytes attributed to the process and canceled writes. Measure whole-device traffic separately during normal use. Neither process counters nor a short device sample establish flash wear or the cause of a system freeze. Keep physical failure tests on disposable machines.

## Field qualification

Run the installed `trends` command as each state owner. The agent checkpoints the current run with normal health updates. It measures elapsed time using both wall and monotonic clocks. An agent restart starts a new run. A coverage failure, clock jump or interval longer than twice the configured cadence breaks continuity. Never join runs, discard failed weeks to select a quiet one or substitute a replay for elapsed time. Record interruptions and version changes in the private review history. Keep the executable, configuration, baseline and workload protocol frozen during a held-out week.

On a paired Windows installation, run the private runtime's `python.exe -I -B review_hosts.py --field` from the personal installation directory. This optional command needs read access to the fixed Linux `trends` command over the existing authenticated SSH connection. It writes one aggregate file per UTC day to a 60-slot ring in the private reports directory. Exit 3 indicates unavailable evidence, 4 indicates a hold and 0 means only the paired field checks cleared. Other errors block qualification too. Never publish the files.

- Compare ten-minute median RSS, thread count and handles for the agent after five minutes of warm-up and at the latest checkpoint. Measure the full service tree and sampler separately against the [resource budgets](../ROADMAP.md). Investigate growth, interruptions and scope limitations. Restricted socket or file attribution is counted separately from missed sampling.
- Count distinct high incidents opened during the first seven days of the uninterrupted run, including those outside the inbox display limit. A manually marked **Expected this time** counts conservatively against the false-high budget. An **Investigate** decision with an explicit `Confirmed: ` prefix and explanation records a human-verified true finding. Plain investigations, missing labels and undone decisions remain unresolved. Rules, repeat frequency and AI suggestions cannot label the test. Each incident counts once overall and once for every matching reported rule.
- Require at most one false high per host-week, no missing or unresolved highs, intact review history and at least 72 hours of continuous stability on each platform. Compare this operational measure with independently labeled critical and benign scenarios. Verify recall and review volume by rule. An empty week cannot establish sensitivity.
- Keep qualification separate from publication. Both reports must be fresh and match the exact candidate. The remaining [release gates](../ROADMAP.md), including all enabled profiles, still require evidence. Repeat affected qualification after a runtime change. Keep the event records, classifications and host identifiers private.

## Limits of the evidence

- The replay and scan counts cannot establish three days of elapsed production stability or a seven-day false-alarm rate. The 30-minute reference budget, start latency distribution, physical write and wire budgets still require field measurement.
- A 10,000-record synthetic Linux Audit fixture checks parser behavior. Live provider recall under load, OS audit overhead, cross-namespace attribution and a labeled accuracy corpus remain unqualified.
- SMTP over TLS, HTTPS and SSH are tested on loopback. These checks cannot establish external mailbox or Telegram delivery. No third-party account is required for local operation.
- Actual power loss, a reboot during upgrade, sleep and resume, physical disk exhaustion, a compromised administrator and prolonged independent-host failure were not exercised on operational machines. No destructive test is part of normal installation.

## RC14 restart coverage

The journal regression test reopens a temporary database across three unclean starts within ten minutes. Two starts share the same last progress time. The test checks independent incident times, checkpoints, high counts and queued notices, including attribution across a daily reporting boundary. No notification leaves the fixture.

## RC13 review coverage

The journal regression suite keeps over 1,000 matching launches, a separate network signal and a health event. It traverses the group using exclusive ID pages, checks exact lookup, changed job evidence, rejection of malformed requests and manual-only decisions. The Windows package smoke test opens an individual result through the read-only client. Test shell evidence transitions separately from the number of rows displayed. A grouped high must still count once per underlying incident during field qualification.
