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

The Go proxy replays outbound HTTP/2 instead of byte-copying browser HTTP/2 frames when the upstream and browser side negotiate `h2`. It expands the active TLS/browser profile into a Chrome-style HTTP/2 profile and controls client preface, SETTINGS order, pseudo-header order, regular header order, and connection WINDOW_UPDATE. Set `tls.http2_fingerprint.mode = "disabled"` to temporarily fall back to the previous byte-forwarding behavior.

Remaining protocol work: exact HPACK indexing parity, priority behavior, long-lived connection reuse tuning, and packet-capture JA3/JA4 validation against the target Chromium runtime.
