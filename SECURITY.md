# Security and test guide

## Trust boundaries

Keep the observer on a trusted machine that stays awake. A process with enough privilege on the monitored machine can forge snapshots or omit activity. The observer can detect a broken stream, but a plausible forged stream may look healthy. The collector is deliberately visible, opens no network listener and requests no administrative privileges.

| Component | Data and permissions |
| --- | --- |
| Linux collector | Reads process stat fields, effective UID and the executable link from the visible procfs namespace. It skips kernel threads, zombies and entries that disappear during collection. |
| Windows collector | Uses Tool Help and limited query handles for process paths and CPU times. Protected processes may expose only a name. |
| SSH transport | Uses the observer's OpenSSH client and known host keys. Disables agent, X11 and port forwarding. Non-interactive authentication is required. |
| Observer | Stores executable identities, parent identities, Linux user IDs and CPU thresholds in its baseline. Event files can include paths, usernames embedded in paths, IDs, source labels and times. |
| Optional ntfy client | Sends predefined categories and counts to one HTTPS topic. It verifies certificates and refuses redirects. The observer removes its ntfy variables from collector and SSH subprocess environments. |

Use a dedicated account with the minimum access needed. Keep the executable, Python scripts and SSH configuration in trusted directories. For remote monitoring, restrict the SSH account to the collector where practical. Verify the host key separately before first use. Never grant broad debugging privileges simply to improve the coverage count.

## Operating safely

- Choose a private, local directory for the baseline and log. On Linux, use an owner-only directory and files. On Windows, set a private directory ACL. Learning publishes a new file only after all samples arrive. A Linux filesystem must support hard links for this step.
- Check the health event's limited and skipped counts against expected coverage. Absence of a path leaves only a weaker name-based identity. Containers and process visibility policies can restrict coverage without producing an explicit error.
- Check the baseline for suspicious entries before trusting it. Save a reviewed copy separately. Use one observer per log file. Forward or archive events separately if the rotation window is too short.
- Use an authenticated, private ntfy topic. Give the observer only publish access. Protect its environment and do not paste tokens in command arguments, files tracked by Git, or incident reports. The endpoint can observe the sender and notification timing.
- Keep an independent uptime check for the observer. Network outages may simultaneously interrupt SSH and phone delivery. Check local logs for missed reports and failed deliveries.
- The observer has input and history limits. Each frame is capped at 8 MiB and 32,768 processes. The baseline is capped at 32 MiB and 16,384 executable identities, with up to 512 parents and 512 effective users per identity. Over-limit learning fails. Oversized or malformed frames interrupt monitoring and trigger reconnection.
- Invalid UTF-8 bytes in process names become replacement characters. Case normalization on Windows, limited visibility and name reuse can merge unrelated programs. Paths and names do not verify executable contents.

## Dependencies and updates

The collector links to the platform C++ runtime and OS APIs. The observer has no pip dependencies. Keep the OS, C++ runtime, Python distribution and its TLS implementation patched. Keep OpenSSH patched on both hosts when using SSH. Review the service and mobile client separately when enabling ntfy.

Record the actual versions on the deployment machine. Compare vendor package revisions as well as upstream version numbers, since operating systems can backport security fixes.

```sh
cmake --version
c++ --version
python3 -c "import sys, ssl; print(sys.version, ssl.OPENSSL_VERSION)"
ssh -V
```

On Windows use `cl /Bv` in a Visual Studio developer shell and `python` in place of `python3`. Check [Python releases](https://www.python.org/downloads/), [OpenSSL advisories](https://openssl-library.org/news/vulnerabilities/), [OpenSSH security notices](https://www.openssh.com/security.html), [Visual Studio servicing](https://learn.microsoft.com/en-us/visualstudio/releases/2026/release-history), [GCC releases](https://gcc.gnu.org/releases.html) and [CMake releases](https://github.com/Kitware/CMake/releases).

The [test workflow](.github/workflows/test.yml) uses read-only repository permissions and pins actions by commit. Dependabot checks action versions weekly. Review update pull requests before merging. For a new CMake release, verify the official Kitware archives and update the version and both SHA-256 digests in [the setup script](.github/setup-cmake.ps1). Refresh the official GCC container digest and Python release line in the workflow as new releases become available. CI does not update deployment machines.

## Verification

Run the release checks in the [README](README.md). Require the observer tests with `-DCMAKE_REQUIRE_FIND_PACKAGE_Python3=ON` and enable warnings as errors with `-DMONITOR_STRICT=ON`.

For Linux address, leak and undefined behavior checks, use a compiler with the sanitizer runtimes installed.

```sh
cmake -S . -B build-check -DCMAKE_BUILD_TYPE=RelWithDebInfo \
  -DMONITOR_SANITIZERS=ON -DMONITOR_STRICT=ON -DCMAKE_REQUIRE_FIND_PACKAGE_Python3=ON
cmake --build build-check --parallel
ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 \
  ctest --test-dir build-check --output-on-failure
ctest --test-dir build-check -R '^snapshots$' --verbose
```

The native suite checks 100 repeated scans for handle or descriptor growth and tolerates two extra handles for runtime initialization. The Python tests check process churn with traced allocations, PID reuse, CPU thresholds, missing metadata, private files, timeouts, malformed data, notification filtering and an actual new executable. The Ubuntu integration job runs disposable localhost SSH and HTTPS endpoints, verifies host keys and certificates, and checks that redirects fail.

A passing run covers the exercised builds and scenarios. Before production use, verify your host's visibility, representative workloads, disconnect and recovery behavior, log retention and end-to-end phone delivery. Keep sensitive snapshots and credentials out of public bug reports.
