import 'dart:io';

import 'package:code_assets/code_assets.dart';
import 'package:crypto/crypto.dart';
import 'package:hooks/hooks.dart';

const _nativeTag = 'v0.2.0';
const _release =
    'https://github.com/NTUT-NPC/tattoo-tunnels/releases/download/'
    '$_nativeTag';
const _library = 'libtattoo_campus_tunnel';
const _pins = {
  'android-arm64.so':
      '5330fd0496f4ecd361220cd3863016f85fb0083ede49080eee7eeae6bd979ef7',
  'iphoneos-arm64.dylib':
      'f72af97f9768ba85bcd8dc6bd877619260996ac63186f091eaf467f2c73ea692',
  'iphonesimulator-arm64.dylib':
      '2a4cf43c2adacd55b7a2246e65b7724f8baaca3455a41cfeed4eee41e2069618',
};

Future<void> main(List<String> args) => build(args, (input, output) async {
  if (!input.config.buildCodeAssets) return;
  final config = input.config.code;
  if (config.targetArchitecture != Architecture.arm64) return;

  final String asset;
  final String fileName;
  switch (config.targetOS) {
    case OS.android:
      asset = 'android-arm64.so';
      fileName = '$_library.so';
    case OS.iOS:
      final ios = config.iOS;
      if (ios.targetVersion < 15) {
        throw StateError('The Tattoo tunnel requires iOS 15 or later.');
      }
      final sdk = ios.targetSdk == IOSSdk.iPhoneSimulator
          ? 'iphonesimulator'
          : 'iphoneos';
      asset = '$sdk-arm64.dylib';
      fileName = '$_library.dylib';
    default:
      return;
  }

  final binary = await _releaseAsset(
    input.outputDirectoryShared,
    asset,
    fileName,
  );
  output.dependencies.add(binary.uri);
  output.assets.code.add(
    CodeAsset(
      package: input.packageName,
      name: 'tattoo_tunnels.dart',
      linkMode: DynamicLoadingBundled(),
      file: binary.uri,
    ),
  );
});

Future<File> _releaseAsset(Uri cache, String asset, String fileName) async {
  final pin = _pins[asset]!;
  final directory = await Directory.fromUri(
    cache.resolve('$_nativeTag/$asset/'),
  ).create(recursive: true);
  final file = File.fromUri(directory.uri.resolve(fileName));
  if (await file.exists() && await _matchesPin(file, pin)) return file;

  final temporary = await directory.createTemp('.download-');
  try {
    final download = File.fromUri(temporary.uri.resolve(fileName));
    final url = Uri.parse('$_release/$asset');
    final client = HttpClient()
      ..connectionTimeout = const Duration(seconds: 30);
    try {
      final request = await client.getUrl(url);
      final response = await request.close();
      if (response.statusCode != HttpStatus.ok) {
        throw HttpException('HTTP ${response.statusCode}', uri: url);
      }
      final sink = download.openWrite();
      try {
        await sink.addStream(response);
      } finally {
        await sink.close();
      }
    } finally {
      client.close(force: true);
    }
    if (!await _matchesPin(download, pin)) {
      throw StateError('SHA-256 mismatch for $url (expected $pin).');
    }
    return await download.rename(file.path);
  } finally {
    await temporary.delete(recursive: true);
  }
}

Future<bool> _matchesPin(File file, String pin) async =>
    (await sha256.bind(file.openRead()).single).toString() == pin;
