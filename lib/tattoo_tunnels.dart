import 'dart:ffi';
import 'dart:io';
import 'dart:isolate';

import 'package:ffi/ffi.dart';

typedef CampusTunnelStartRequest = ({
  String username,
  String password,
  String proxySecret,
  String allowedHosts,
});

class CampusTunnelFfi {
  const CampusTunnelFfi();

  /// The package ships a native tunnel for arm64 Android and iOS.
  static bool get isSupported => switch (Abi.current()) {
    .androidArm64 || .iosArm64 => true,
    _ => false,
  };

  /// Returns the native port/status, or null if the ABI is unavailable.
  /// The app must authorize use of the saved credentials and host reporting.
  Future<int?> start(CampusTunnelStartRequest request) => isSupported
      ? Isolate.run(_StartCampusTunnel(request).call)
      : Future.value();

  Future<void> stop() => isSupported ? Isolate.run(_nativeStop) : Future.value();
}

typedef _CString = Pointer<Utf8>;
typedef _NativeStart = Int32 Function(
  _CString,
  _CString,
  _CString,
  _CString,
  _CString,
);
const _nativeAssetId = 'package:tattoo_tunnels/tattoo_tunnels.dart';

@Native<_NativeStart>(symbol: 'TattooCampusStartV2', assetId: _nativeAssetId)
external int _nativeStart(
  _CString username,
  _CString password,
  _CString proxySecret,
  _CString osRelease,
  _CString allowedHosts,
);

@Native<Void Function()>(symbol: 'TattooCampusStop', assetId: _nativeAssetId)
external void _nativeStop();

// A bound method sends only the request, not a closure's enclosing context.
class _StartCampusTunnel {
  final CampusTunnelStartRequest request;

  const _StartCampusTunnel(this.request);

  int? call() {
    try {
      return using(
        (arena) => _nativeStart(
          request.username.toNativeUtf8(allocator: arena),
          request.password.toNativeUtf8(allocator: arena),
          request.proxySecret.toNativeUtf8(allocator: arena),
          _osRelease(arena),
          request.allowedHosts.toNativeUtf8(allocator: arena),
        ),
      );
    } on ArgumentError {
      return null;
    }
  }
}

_CString _osRelease(Arena arena) {
  if (Platform.isAndroid) {
    // The Dart VM reports ro.build.display.id. Read the release property used
    // by Android's Build.VERSION.RELEASE instead of guessing from a build ID.
    try {
      final getProperty = DynamicLibrary.open('libc.so')
          .lookupFunction<
            Int Function(_CString, _CString),
            int Function(_CString, _CString)
          >('__system_property_get');
      final release = arena<Uint8>(92).cast<Utf8>(); // Bionic PROP_VALUE_MAX
      final property = 'ro.build.version.release'.toNativeUtf8(
        allocator: arena,
      );
      return getProperty(property, release) > 0 ? release : nullptr;
    } on ArgumentError {
      return nullptr;
    }
  }
  try {
    return iosCampusReleaseFromRuntime(Platform.operatingSystemVersion)
            ?.toNativeUtf8(allocator: arena) ??
        nullptr;
  } on OSError {
    return nullptr;
  }
}

final _iosVersionString = RegExp(
  r'^Version ([0-9]+(?:\.[0-9]+){0,2}(?: \([a-z]\))?) \(Build [A-Za-z0-9]+\)$',
);

// The iOS Dart VM returns NSProcessInfo.operatingSystemVersionString. Unknown
// formats yield no HIP facts rather than guessing from the build identifier.
String? iosCampusReleaseFromRuntime(String version) =>
    _iosVersionString.firstMatch(version)?.group(1);
