# Ruyi Backup Fingerprint Library

This directory contains 1000 deterministic backup fingerprints for common VPN countries and regions.

Structure:
- `index.json`: searchable metadata and launch hints.
- `profiles/<country-code>/*.json`: fingerprint files using the current RuyiBrowserUI JSON schema.

Important usage note:
- The `webrtc.public` values are documentation placeholder IPs. Before launch, enable IP auto-align so the app replaces IP, timezone, language, and location fields with the real proxy/VPN exit where appropriate.
- For best compatibility with the current desktop Chrome launcher, prefer profiles where `deviceClass` is `desktop`.

Suggested search flow:
1. Match proxy/VPN exit country or region first.
2. Prefer desktop Chrome profiles unless the controlled browser can really behave like Android.
3. Keep timezone, language, geolocation, UA, Client Hint, hardware, screen, and TLS profile internally consistent.
4. Score and show 5-10 recommended profiles instead of exposing all 1000 at once.
