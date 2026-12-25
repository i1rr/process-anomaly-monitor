# Use the current Kitware release in CI. Leave the runner's system installation alone.
$ErrorActionPreference = 'Stop'
$version = '4.5.2'
if ($IsWindows) {
    $name = "cmake-$version-windows-x86_64"
    $archive = "$name.zip"
    $expected = '146cb18047db605762c0ac1297fc52236d6d03ac0b866a40bbd680534d96d01d'
} else {
    $name = "cmake-$version-linux-x86_64"
    $archive = "$name.tar.gz"
    $expected = '0a00a79ae6bf9f829d9b88a9b1a770db7a5d6fc188cc18cdec698916ec9c257a'
}
$path = Join-Path $env:RUNNER_TEMP $archive
$ProgressPreference = 'SilentlyContinue'
Invoke-WebRequest "https://github.com/Kitware/CMake/releases/download/v$version/$archive" -OutFile $path -MaximumRetryCount 2
if ((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ne $expected) {
    throw 'Unexpected CMake archive digest'
}
tar -xf $path -C $env:RUNNER_TEMP
if ($LASTEXITCODE -ne 0) { throw 'Cannot extract CMake' }
Join-Path $env:RUNNER_TEMP "$name/bin" | Out-File -FilePath $env:GITHUB_PATH -Encoding utf8 -Append
