# RuyiUnifiedBrowser

Unified Qt control console plus Go MITM/uTLS proxy for the Ruyi fingerprint browser workflow.

## What Is Included

- Qt control console source under `src/`
- Go MITM/uTLS proxy under `proxy-go/`
- CMake build files and `build.bat`
- Fingerprint presets and backup library under `fingerprints/`
- Runtime support assets under `resources/`, `real/`, and `scripts/`

Generated build output, browser binaries, certificates, user data, and local Codex session files are intentionally not committed.

## Build

On the current Windows development machine:

```bat
build.bat
```

The build produces:

```text
build\msvc-release\bin\RuyiUnifiedBrowser.exe
build\msvc-release\bin\proxy.exe
```

If a patched browser runtime should be packaged into the build output, provide a directory containing:

```text
Chrome-bin\chrome.exe
```

Either place it at:

```text
chrome\Chrome-bin\chrome.exe
```

or pass `RUYI_CHROME_SOURCE_DIR` to CMake.

## Current Limits

The Go proxy parses `tls.http2_fingerprint`, but full HTTP/2 frame-level re-emission is not complete yet. Do not treat HTTP/2 SETTINGS, header order, WINDOW_UPDATE, priority behavior, or exact JA3/JA4 parity as fully verified.
