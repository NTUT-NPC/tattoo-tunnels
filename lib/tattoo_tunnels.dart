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

  /// Returns the native port/status, or null if the complete ABI is unlinked.
  /// Call only after local consent to tunnel access and on-demand host reporting.
  Future<int?> start(CampusTunnelStartRequest request) =>
      Isolate.run(_StartCampusTunnel(request).call);

  Future<void> stop() => Isolate.run(_stopCampusTunnel);
}

typedef _CString = Pointer<Utf8>;
typedef _NativeStart = Int32 Function(
  _CString,
  _CString,
  _CString,
  _CString,
  _CString,
);
typedef _DartStart = int Function(
  _CString,
  _CString,
  _CString,
  _CString,
  _CString,
);

({_DartStart start, void Function() stop})? _loadBindings() {
  try {
    final library = switch (Platform.operatingSystem) {
      'android' => DynamicLibrary.open('libtattoo_campus_tunnel.so'),
      'ios' => DynamicLibrary.process(),
      _ => null,
    };
    if (library == null) return null;
    return (
      start: library.lookupFunction<_NativeStart, _DartStart>(
        'TattooCampusStartV2',
      ),
      stop: library.lookupFunction<Void Function(), void Function()>(
        'TattooCampusStop',
      ),
    );
  } on ArgumentError {
    return null;
  }
}

// A bound method sends only the request, not a closure's enclosing context.
class _StartCampusTunnel {
  final CampusTunnelStartRequest request;

  const _StartCampusTunnel(this.request);

  int? call() {
    final bindings = _loadBindings();
    if (bindings == null) return null;
    return using((arena) {
      return bindings.start(
        request.username.toNativeUtf8(allocator: arena),
        request.password.toNativeUtf8(allocator: arena),
        request.proxySecret.toNativeUtf8(allocator: arena),
        _osRelease(arena),
        request.allowedHosts.toNativeUtf8(allocator: arena),
      );
    });
  }
}

void _stopCampusTunnel() => _loadBindings()?.stop();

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
