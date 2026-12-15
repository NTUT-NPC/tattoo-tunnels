import 'dart:io';

import 'package:code_assets/code_assets.dart';
import 'package:crypto/crypto.dart';
import 'package:hooks/hooks.dart';

const _revision = '4bc44e375003639ab5b581e9cfac0da06bd81689';
const _release = 'https://github.com/NTUT-NPC/tattoo-tunnels/releases/download/'
    'native-$_revision';
const _library = 'libtattoo_campus_tunnel';
const _pins = {
  'android-arm64.so':
      'ae6dcae6cf9331545e142db9ed7a8c91cfc5f843c05924fc80f55f37107d4734',
  'iphoneos-arm64.a':
      '8e1cc4147e09740a041ca4a9ab4825832af6cc51da71a1d70623054a38348f23',
  'iphonesimulator-arm64.a':
      'cb61bf0d5cce1540ff6e3b095c6661e9b42314f46027bd8cbcb3582daabe835f',
};

Future<void> main(List<String> args) => build(args, (input, output) async {
  if (!input.config.buildCodeAssets) return;
  final config = input.config.code;
  if (config.targetArchitecture != Architecture.arm64) return;

  final Uri library;
  switch (config.targetOS) {
    case OS.android:
      final binary = await _releaseAsset(
        input.outputDirectoryShared,
        'android-arm64.so',
        '$_library.so',
      );
      output.dependencies.add(binary.uri);
      library = binary.uri;
    case OS.iOS:
      final ios = config.iOS;
      if (ios.targetVersion < 15) {
        throw StateError('The Tattoo tunnel requires iOS 15 or later.');
      }
      final simulator = ios.targetSdk == IOSSdk.iPhoneSimulator;
      final sdk = simulator ? 'iphonesimulator' : 'iphoneos';
      final archiveName = '$sdk-arm64.a';
      final archive = await _releaseAsset(
        input.outputDirectoryShared,
        archiveName,
        archiveName,
      );
      output.dependencies.add(archive.uri);
      library = input.outputDirectory.resolve('$_library.dylib');
      await _linkDylib(
        archive: archive,
        output: File.fromUri(library),
        sdk: sdk,
        target: 'arm64-apple-ios${ios.targetVersion}.0'
            '${simulator ? '-simulator' : ''}',
      );
    default:
      return;
  }

  output.assets.code.add(
    CodeAsset(
      package: input.packageName,
      name: 'tattoo_tunnels.dart',
      linkMode: DynamicLoadingBundled(),
      file: library,
    ),
  );
});

Future<File> _releaseAsset(Uri cache, String asset, String fileName) async {
  final pin = _pins[asset]!;
  final directory = await Directory.fromUri(
    cache.resolve('native-$_revision/'),
  ).create(recursive: true);
  final file = File.fromUri(directory.uri.resolve(fileName));
  if (await file.exists() && await _matchesPin(file, pin)) return file;

  final temporary = await directory.createTemp('.download-');
  try {
    final download = File.fromUri(temporary.uri.resolve(fileName));
    final url = Uri.parse('$_release/$asset');
    final client = HttpClient()..connectionTimeout = const Duration(seconds: 30);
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

Future<void> _linkDylib({
  required File archive,
  required File output,
  required String sdk,
  required String target,
}) async {
  final sdkPath = await _xcrun(['--sdk', sdk, '--show-sdk-path']);
  final temporary = await output.parent.createTemp('.link-');
  try {
    final dylib = File.fromUri(temporary.uri.resolve('$_library.dylib'));
    await _xcrun([
      '--sdk',
      sdk,
      'clang',
      '--target=$target',
      '-isysroot',
      sdkPath,
      '-dynamiclib',
      '-install_name',
      '@rpath/$_library.dylib',
      // Force the archive to supply the FFI entry points without exporting the
      // Go runtime or the bundled third-party libraries.
      '-Wl,-fatal_warnings,-dead_strip',
      '-Wl,-u,_TattooCampusStartV2,-u,_TattooCampusStop',
      '-Wl,-exported_symbol,_TattooCampusStartV2',
      '-Wl,-exported_symbol,_TattooCampusStop',
      archive.path,
      '-lxml2',
      '-lz',
      '-liconv',
      '-lresolv',
      '-framework',
      'Security',
      '-framework',
      'CoreFoundation',
      '-o',
      dylib.path,
    ]);
    await dylib.rename(output.path);
  } finally {
    await temporary.delete(recursive: true);
  }
}

Future<String> _xcrun(List<String> arguments) async {
  final result = await Process.run('xcrun', arguments);
  if (result.exitCode != 0) {
    throw ProcessException(
      'xcrun',
      arguments,
      '${result.stdout}${result.stderr}',
      result.exitCode,
    );
  }
  return (result.stdout as String).trim();
}
