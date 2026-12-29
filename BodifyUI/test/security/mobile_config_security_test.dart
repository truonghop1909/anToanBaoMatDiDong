import 'dart:io';

import 'package:bodify/core/api_config.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test('ApiConfig defaults to HTTPS production endpoint (no cleartext default)', () {
    expect(ApiConfig.baseUrl.startsWith('https://'), isTrue);
  });

  test('network_security_config.xml allows cleartext HTTP only for local dev hosts', () {
    final file = File('android/app/src/main/res/xml/network_security_config.xml');
    expect(file.existsSync(), isTrue);
    final xml = file.readAsStringSync();

    // Must not enable global base-config cleartext
    expect(xml.contains('<base-config cleartextTrafficPermitted="true"'), isFalse);
    // Only loopback/emulator hosts allowed for local dev
    final domains = RegExp(r'<domain[^>]*>([^<]+)</domain>')
        .allMatches(xml)
        .map((m) => m.group(1)!.trim())
        .toSet();
    expect(domains, {'10.0.2.2', '127.0.0.1', 'localhost'});
  });

  test('AndroidManifest enforces networkSecurityConfig, biometric and read-only health permissions',
      () {
    final manifest = File('android/app/src/main/AndroidManifest.xml').readAsStringSync();

    expect(manifest.contains('android:networkSecurityConfig="@xml/network_security_config"'), isTrue);
    expect(manifest.contains('android.permission.USE_BIOMETRIC'), isTrue);
    // Read-only Health Connect permissions, no WRITE_* permissions requested
    expect(manifest.contains('android.permission.health.READ_STEPS'), isTrue);
    expect(manifest.contains('android.permission.health.WRITE_'), isFalse);
    // Camera is optional so app remains usable without camera hardware
    expect(manifest.contains('android:name="android.hardware.camera" android:required="false"'), isTrue);
  });

  test('Release build enables R8 minification, resource shrinking and Dart obfuscation', () {
    final gradle = File('android/app/build.gradle').readAsStringSync();
    expect(gradle.contains('minifyEnabled = true'), isTrue);
    expect(gradle.contains('shrinkResources = true'), isTrue);

    final releaseScript = File('scripts/build-release.ps1').readAsStringSync();
    expect(releaseScript.contains('--obfuscate'), isTrue);
    expect(releaseScript.contains('--split-debug-info='), isTrue);
  });

  test('No server secrets (Gemini, Supabase service_role, R2 keys) are hardcoded in lib/', () {
    final libDir = Directory('lib');
    final forbiddenPatterns = [
      RegExp(r'GEMINI_API_KEY\s*=\s*["\x27][A-Za-z0-9_-]{10,}'),
      RegExp(r'AIzaSy[0-9A-Za-z_-]{30,}'),
      RegExp(r'sb_secret_[0-9A-Za-z_-]+'),
      RegExp(r'SUPABASE_SECRET_KEY'),
      RegExp(r'STORAGE_SECRET_KEY'),
    ];

    for (final entity in libDir.listSync(recursive: true)) {
      if (entity is! File || !entity.path.endsWith('.dart')) continue;
      final content = entity.readAsStringSync();
      for (final pattern in forbiddenPatterns) {
        expect(
          pattern.hasMatch(content),
          isFalse,
          reason: 'Possible secret matched ${pattern.pattern} in ${entity.path}',
        );
      }
    }
  });
}
