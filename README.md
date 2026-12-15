# tattoo_tunnels

Flutter bindings for Tattoo's app-scoped NTUT campus tunnel. Supported targets are arm64 Android (API 24+) and arm64 iOS (15+, including Apple Silicon simulators).

Add `tattoo_tunnels` to your Flutter dependencies. A normal Flutter build downloads SHA-256-pinned native release assets. The Android plugin initializes platform certificate validation, and the iOS build hook links the selected archive. Consumers do not need Go or a separate tunnel installer.

The API exposes `CampusTunnelFfi.isSupported`, `start`, and `stop`. The caller supplies the approved campus hosts and is responsible for authorizing VPN credential use, routing requests, and managing session lifetime. The library does not install a system VPN. Follow NTUT's VPN usage requirements before enabling it for users.

Native sources and build inputs are in `native/` and `tool/build_native.sh`. The **Native release** GitHub Actions workflow publishes the Android `.so`, both iOS `.a` and `.dylib` variants (device and simulator), and their SHA-256 checksums.
