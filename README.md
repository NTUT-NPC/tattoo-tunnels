# tattoo_tunnels

Flutter bindings for Tattoo's app-scoped NTUT campus tunnel. Supported targets are arm64 Android (API 24+) and arm64 iOS (15+, including Apple Silicon simulators).

Add `tattoo_tunnels` to your Flutter dependencies. A normal Flutter build downloads SHA-256-pinned native release assets. The Android plugin initializes platform certificate validation. iOS builds download a prebuilt dynamic library for the selected SDK. Consumers do not need Go or a separate tunnel installer.

The API exposes `CampusTunnelFfi.isSupported`, `start`, and `stop`. The caller supplies the approved campus hosts and is responsible for authorizing VPN credential use, routing requests, and managing session lifetime. The library does not install a system VPN. Follow NTUT's VPN usage requirements before enabling it for users.

Native sources and build inputs are in `native/` and `tool/build_native.sh`. Push a new `vMAJOR.MINOR.PATCH` tag pointing at a commit on `main` whose `pubspec.yaml` version matches. The **Native release** workflow publishes under that tag: the Android `.so`, both iOS `.a` and `.dylib` variants (device and simulator), and `SHA256SUMS`. To retry an unpublished tag, run the workflow manually from `main` and supply that tag.

The Flutter build hook uses a separately pinned, already published native release. When adopting newly built binaries, update the hook's native tag and SHA-256 pins from that release in the next package version. This avoids requiring a release to exist before its own tag can be built.
