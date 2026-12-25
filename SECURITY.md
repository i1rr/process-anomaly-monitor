# Security and updates

The monitor observes activity. It cannot certify host integrity. Read the [threat model](docs/threat-model.md), [failure catalogue](docs/failure-modes.md) and [source limitations](docs/event-sources.md). Report suspected defects privately to the maintainer through GitHub private vulnerability reporting where enabled. Exclude secrets, raw reports, host addresses, user names and unredacted logs from public issues.

## Safe defaults

- Start with local monitoring. No remote service, credential, extra event policy or incoming network port is required. Use the [Linux](docs/linux.md) or [Windows](docs/windows.md) installer to separate runtime files and private state. For foreground operation choose a private local directory with protected ancestors and an owner-only ACL.
- The detector needs no administrator or debug privileges. The optional Linux system sampler has a separate identity with CAP_SYS_PTRACE and a restricted syscall set. The additional [socket ownership mode](docs/linux.md#optional-socket-ownership) grants CAP_DAC_READ_SEARCH to this helper and requires a directory-only worker with an additional seccomp filter. Cross-user procfs access carries significant residual risk. Review the active units and coverage before enabling it. Never grant capabilities directly to the executable or Python.
- Protect all state, including reports, rejected candidates and prior versions. The monitor does not encrypt local files. Do not collect command-line arguments, process environments or packet contents for troubleshooting. Keep synthetic fixtures separate from operational history.
- Protect configuration and backups. Create a separate revocable credential for each optional route. Stop delivery or drain pending work before changing recipients. Rotate any exposed credential at its provider. Protect the OpenSSH configuration, known hosts and private key of an optional independent observer. See [operations](docs/operations.md).
- Back up a stopped service's complete state directory privately. Restore a reviewed reference together with its matching receipt. Test recovery outside the live service. Restart the monitor and verify advancing progress. Retain evidence of any gap.

## Publishing changes

Keep machine-specific evidence outside the checkout and use invented examples in tests. Set a GitHub no-reply identity before committing. Run `python -I -B tools/public_check.py --local` against the staged index and scan staged changes with `gitleaks git --staged --redact=100 --ignore-gitleaks-allow`. CI also checks the index and reachable Git history. A clean scan cannot establish that every value is safe to publish. Review changed files, messages, generated archives and logs before sharing.

## Dependency review

The application uses C++20, platform APIs and the Python standard library. There is no pip dependency tree. The Linux host supplies libc, libstdc++, Python 3.11 or later, SQLite and TLS. Windows packages include an isolated [CPython 3.15.3 x64 runtime](https://www.python.org/downloads/release/python-3153/) checked against the upstream SHA-256. The reference embedded runtime reports SQLite 3.53.4 and OpenSSL 3.5.10. Windows uses the static MSVC runtime for the native executables. Refresh the package when bundled components need security fixes.

Record the actual runtime at deployment and after upgrades. Use the installed private python.exe on Windows. Use distribution security revisions on Linux, which may include backports absent from the upstream version string.

~~~sh
/usr/bin/python3 -I -c 'import sys,ssl,sqlite3; print(sys.version,ssl.OPENSSL_VERSION,sqlite3.sqlite_version)'
dpkg-query -W python3 python3.12 libsqlite3-0 libssl3t64 libstdc++6 openssh-client systemd
ssh -V
~~~

The December 2026 review checked upstream [Python maintenance status](https://devguide.python.org/versions/), [OpenSSL advisories](https://openssl-library.org/news/vulnerabilities/), [SQLite security reports](https://sqlite.org/cves.html) and [OpenSSH security notices](https://www.openssh.com/security.html). Examples of Ubuntu 24.04 backport checks include [Python](https://ubuntu.com/security/notices/USN-9851-1), [OpenSSL](https://ubuntu.com/security/notices/USN-9466-1), [SQLite](https://ubuntu.com/security/notices/USN-9259-2) and [OpenSSH](https://ubuntu.com/security/notices/USN-8928-1). Recheck [current Ubuntu notices](https://ubuntu.com/security/notices) or the applicable OS vendor before deployment. An individual notice only covers the issues it lists.

CI uses strict warnings, Windows control-flow protection and Linux stack, relocation and executable-memory hardening. Check [Visual Studio servicing](https://learn.microsoft.com/en-us/visualstudio/releases/2026/release-history), [GCC releases](https://gcc.gnu.org/releases.html) and [CMake releases](https://github.com/Kitware/CMake/releases) before building. Review action updates proposed by Dependabot weekly. Manually review the pinned compiler container, CMake hashes, embedded Python distribution and OS updates. Regenerate the [package inventory](docs/release.md) and rerun CI after any change. The SBOM covers packaged files and selected runtime components. Transitive platform libraries, optional SSH and providers require a separate vendor review. No automatic in-place updater runs on the monitored host.
