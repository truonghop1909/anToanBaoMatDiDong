import 'package:bodify/models/auth_models.dart';
import 'package:bodify/services/token_storage.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:shared_preferences/shared_preferences.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  const storage = TokenStorage();

  test('migrates legacy plaintext tokens out of SharedPreferences into secure storage',
      () async {
    FlutterSecureStorage.setMockInitialValues({});
    SharedPreferences.setMockInitialValues({
      'bodify.access_token': 'legacy-access',
      'bodify.refresh_token': 'legacy-refresh',
    });

    // Reading either token migrates BOTH tokens and removes plaintext copies.
    expect(await storage.readAccessToken(), 'legacy-access');
    expect(await storage.readRefreshToken(), 'legacy-refresh');

    final prefs = await SharedPreferences.getInstance();
    expect(prefs.getString('bodify.access_token'), isNull);
    expect(prefs.getString('bodify.refresh_token'), isNull);

    const secure = FlutterSecureStorage();
    expect(await secure.read(key: 'bodify.access_token'), 'legacy-access');
    expect(await secure.read(key: 'bodify.refresh_token'), 'legacy-refresh');
  });

  test('save stores tokens only in FlutterSecureStorage, never in SharedPreferences',
      () async {
    FlutterSecureStorage.setMockInitialValues({});
    SharedPreferences.setMockInitialValues({});

    await storage.save(const AuthSession(
      accessToken: 'secure-access-jwt',
      refreshToken: 'secure-refresh-jwt',
    ));

    final prefs = await SharedPreferences.getInstance();
    expect(prefs.getString('bodify.access_token'), isNull);
    expect(prefs.getString('bodify.refresh_token'), isNull);

    expect(await storage.readAccessToken(), 'secure-access-jwt');
    expect(await storage.readRefreshToken(), 'secure-refresh-jwt');
  });

  test('clear removes tokens from both secure storage and legacy SharedPreferences',
      () async {
    FlutterSecureStorage.setMockInitialValues({
      'bodify.access_token': 'sec-a',
      'bodify.refresh_token': 'sec-r',
    });
    SharedPreferences.setMockInitialValues({
      'bodify.access_token': 'plain-a',
      'bodify.refresh_token': 'plain-r',
    });

    await storage.clear();

    const secure = FlutterSecureStorage();
    expect(await secure.read(key: 'bodify.access_token'), isNull);
    expect(await secure.read(key: 'bodify.refresh_token'), isNull);

    final prefs = await SharedPreferences.getInstance();
    expect(prefs.getString('bodify.access_token'), isNull);
    expect(prefs.getString('bodify.refresh_token'), isNull);
  });
}
