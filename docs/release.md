# Building and verifying release packages

Windows packaging compiles the personal review client with the x64 .NET Framework C# compiler. The release contains the desktop executable under `packaging/windows`. Run `tests/test_windows_user.py` against the extracted archive to check the private sign-in launcher, hidden client, search, detail selection and clean shutdown before deployment.

Use a trusted checkout of the exact commit recorded with the artifact. The [build workflow](https://github.com/i1rr/process-anomaly-monitor/actions/workflows/test.yml) publishes archives for 30 days on qualifying main builds. Select a completed, successful run by commit and platform. Retain the artifact and the expected checksums in a trusted place. A download from a failed or untrusted workflow is unsuitable for installation.

## Build inputs

Use patched x64 Windows with Visual Studio 2026 C++ tools or a supported x86-64 Ubuntu release with g++, libc development headers and systemd for a system service. CMake 3.24 or newer and supported Python 3.11+ with SSL and SQLite are required to run the complete suite and packager. The workflow pins CMake 4.5.2 by hash and checks Python 3.15.3 or later in the 3.15 line. See the [security guide](../SECURITY.md). Use a clean build directory for each toolchain.

~~~sh
# Linux
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DMONITOR_STRICT=ON -DCMAKE_REQUIRE_FIND_PACKAGE_Python3=ON
cmake --build build --parallel 2
ctest --test-dir build --output-on-failure
python3 -I -B packaging/package.py --build build
~~~

~~~powershell
# Windows x64 Developer PowerShell, Visual Studio generator
cmake -S . -B build -A x64 -DMONITOR_STRICT=ON -DCMAKE_REQUIRE_FIND_PACKAGE_Python3=ON
cmake --build build --config Release --parallel 2
ctest --test-dir build -C Release --output-on-failure
python -I -B packaging/package.py --build build/Release
~~~

The Windows packager downloads the exact embedded runtime from python.org and verifies its pinned digest. For offline packaging pass `--python-archive PATH` with the same distributor archive. For a single-configuration generator such as NMake set CMAKE_BUILD_TYPE to Release and use `--build build`. The package step runs the extracted runtime against temporary private state, tests version and report generation and writes only allowlisted files to `out/release`. The version in VERSION must match the CLI. The Linux binaries depend on the build distribution's ABI. Keep artifacts for different Ubuntu versions in separate directories.

The procedure is repeatable. Archive ordering and timestamps are normalized. Compiler revisions, object metadata, library revisions and hosted runner updates can affect bytes. Record the commit, OS, architecture, generator, compiler, CMake, runtime revisions and hashes for each build. Reproduction across different hosts is not guaranteed to be byte-identical.

## Verify a download

1. Verify the run's repository, commit, event, checks and artifact digest on GitHub. Compare the **outer ZIP** digest with GitHub's artifact digest. Extract into a private, empty directory.
2. Check the **inner archive** against its .sha256 file and the digest in the successful job log. An adjacent checksum detects damage but does not authenticate an untrusted publisher. Verify GitHub build provenance for the exact archive and source commit as described below. The executables do not have a project Authenticode signature.
3. Extract only the verified archive. Inspect SHA256SUMS and sbom.cdx.json. The manifest covers package members except itself. It contains no private state. Restrict write access throughout extraction and installation.

~~~sh
# Linux, in a directory with a single extracted artifact
sha256sum -c *.tar.gz.sha256
mkdir -m 700 verified
tar -xzf process-anomaly-monitor-*-linux-x86_64.tar.gz -C verified
(cd verified && sha256sum -c SHA256SUMS)
~~~

~~~powershell
# Windows, in a directory with a single extracted artifact
$zip = Get-Item .\process-anomaly-monitor-*-windows-x86_64.zip
$expected = (Get-Content -LiteralPath ($zip.FullName + '.sha256') -Raw).Split(' ')[0]
if ((Get-FileHash -LiteralPath $zip.FullName).Hash -ne $expected) { throw 'Digest mismatch' }
Expand-Archive -LiteralPath $zip.FullName -DestinationPath .\verified
.\verified\install.ps1 -Action Validate
~~~

Use the [Linux](linux.md) or [Windows](windows.md) lifecycle instructions. Keep the previous package and a consistent private backup. Check status and advancing progress after upgrading. Restore the previous matching state as well as the runtime if a future release changes the storage schema.

## Verify build provenance

The main workflow's final job checks the three archive digests and signs build provenance for the extracted packages and SHA256SUMS. The stable publishing job checks these attestations again. Verify an archive before installing it. Use a trusted GitHub CLI, the actual archive path and the full successful main commit.

~~~sh
gh attestation verify "$archive" --repo i1rr/process-anomaly-monitor \
  --signer-workflow i1rr/process-anomaly-monitor/.github/workflows/test.yml \
  --source-ref refs/heads/main --source-digest "$commit" --deny-self-hosted-runners
~~~

A verification failure blocks promotion. Check that the workflow ran on the intended repository and commit. Signed build provenance identifies the producing workflow and content. It cannot establish detection quality or operational safety.

## Promoting a candidate

Review [release checks](../ROADMAP.md) and [test evidence](testing.md), inspect generated contents and resolve outstanding blockers before declaring v1.0.0. Assign a new immutable version for any changed install payload. Rebuild, repeat qualification, archive the packages and publish checksums through a trusted release channel. No workflow automatically deploys a build to an operational machine.
