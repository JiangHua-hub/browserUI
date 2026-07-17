# RuyiUnifiedBrowser Integration Notes

## Current Scope

This project combines the Qt browser-control console and the Go MITM/uTLS proxy
under one CMake-managed build.

The browser fingerprint JSON contract remains split by responsibility:

- The Qt console generates and writes `configs/userFingerprint.json`.
- The patched Chromium browser consumes the non-`tls` fingerprint fields through
  `--ruyi-file`.
- The Go proxy consumes the `tls` section and provides the local MITM/uTLS
  protocol component.

## Build

Use:

```bat
build.bat
```

Outputs:

- `build/msvc-release/bin/RuyiUnifiedBrowser.exe`
- `build/msvc-release/bin/proxy.exe`

Runtime data copied by CMake:

- `fingerprints/`
- `configs/userFingerprint.json`
- `real/`

## Preserved Certificate Names

The certificate names are intentionally kept compatible with the existing
browser-side expectations:

- Root CA common name: `AntidetectProxyCA`
- Organization: `Antidetect Proxy System`
- Persisted files:
  - `certs/AntidetectProxyCA.pem`
  - `certs/AntidetectProxyCA.key`

Do not rename these without coordinating the Chromium-side certificate usage.

## Completed Low-Risk Fixes

- Added one CMake project that builds both the Qt executable and Go proxy.
- Extracted Qt proxy process lifecycle into `ProxyManager`.
- Added HTTP CONNECT upstream proxy support in addition to SOCKS5.
- Default upstream ports remain aligned with the deployment convention:
  - SOCKS5: `10808`
  - HTTP: `10809`
- Bound the Go proxy default listen address to `127.0.0.1`.
- Made `tls.enable_mitm=false` stop the proxy instead of silently running MITM.
- Persisted the Root CA under the original certificate name.
- Preserved `tls.http2_fingerprint` during Qt JSON load/save.
- Aligned main built-in fingerprints and defaults to Chrome 119.
- Added a Chrome 119 custom uTLS ClientHello path. `Chrome_119` now uses
  `HelloCustom` with a project-owned spec instead of falling back to
  `HelloChrome_120`.
- Added HTTP/2 replay in the Go proxy for browser-side MITM connections that
  negotiate `h2`. The proxy re-emits outbound HTTP/2 with an automatically
  resolved Chrome-style profile for SETTINGS order, pseudo-header order,
  common header order, DATA forwarding, and WINDOW_UPDATE. Set
  `tls.http2_fingerprint.mode = "disabled"` to temporarily fall back to the
  previous byte-forwarding behavior.

## Remaining Protocol Work

The current HTTP/2 replay path covers the first practical layer of frame-level
control, but exact browser parity still needs packet-capture validation and
more detailed behavior matching.

The Chrome 119 ClientHello now has a custom spec path, but exact JA3/JA4 parity
should still be verified against packet captures from the target Chromium 119
runtime before treating it as a final fingerprint fixture.

The next protocol-engine phase should refine HPACK dynamic table behavior,
priority behavior, long-lived upstream connection reuse, large upload flow
control, and frame-level comparison tests against captured Chromium traffic.
