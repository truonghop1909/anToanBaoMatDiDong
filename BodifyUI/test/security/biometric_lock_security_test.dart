import 'package:bodify/common/app_colors.dart';
import 'package:bodify/services/biometric_service.dart';
import 'package:bodify/view/login/biometric_lock_view.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:local_auth/local_auth.dart';

class _MockLocalAuth extends Fake implements LocalAuthentication {
  LocalAuthExceptionCode? errorCode;
  bool shouldSucceed = true;
  final List<bool> biometricOnlyCalls = <bool>[];

  @override
  Future<bool> authenticate({
    required String localizedReason,
    Iterable<Object> authMessages = const [],
    bool biometricOnly = false,
    bool sensitiveTransaction = true,
    bool persistAcrossBackgrounding = false,
  }) async {
    biometricOnlyCalls.add(biometricOnly);
    if (errorCode != null) throw LocalAuthException(code: errorCode!);
    return shouldSucceed;
  }
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  late _MockLocalAuth auth;
  late DateTime clock;
  late BiometricService service;

  Future<void> initService({required bool enabled}) async {
    FlutterSecureStorage.setMockInitialValues(
      enabled ? {'bodify.biometric_enabled': 'true'} : {},
    );
    auth = _MockLocalAuth();
    clock = DateTime(2026, 12, 29, 10, 0);
    service = BiometricService(auth: auth, now: () => clock);
    await service.load();
    addTearDown(() => WidgetsBinding.instance.removeObserver(service));
  }

  void simulateBackground(Duration elapsed) {
    service.didChangeAppLifecycleState(AppLifecycleState.paused);
    clock = clock.add(elapsed);
    service.didChangeAppLifecycleState(AppLifecycleState.resumed);
  }

  test('starts locked when biometric lock is enabled and stays locked on failed scan',
      () async {
    await initService(enabled: true);
    expect(service.locked, isTrue);

    auth.errorCode = LocalAuthExceptionCode.biometricLockout;
    expect(await service.unlock(), BiometricResult.lockedOut);
    expect(service.locked, isTrue);

    auth.errorCode = null;
    expect(await service.unlock(), BiometricResult.success);
    expect(service.locked, isFalse);
  });

  test('relocks automatically after 5 minutes away AND when system clock is rolled back',
      () async {
    await initService(enabled: true);
    await service.unlock();
    expect(service.locked, isFalse);

    // Under 5 minutes -> stays unlocked
    simulateBackground(const Duration(minutes: 4, seconds: 59));
    expect(service.locked, isFalse);

    // At 5 minutes -> relocks
    simulateBackground(BiometricService.relockAfter);
    expect(service.locked, isTrue);

    // Unlock again, then roll clock backwards (tampering attempt) -> must lock immediately
    await service.unlock();
    expect(service.locked, isFalse);
    simulateBackground(const Duration(minutes: -10));
    expect(service.locked, isTrue);
  });

  test('enabling and disabling biometric lock both require authentication', () async {
    await initService(enabled: false);

    auth.errorCode = LocalAuthExceptionCode.userCanceled;
    expect(await service.setEnabled(true), BiometricResult.cancelled);
    expect(service.enabled, isFalse);

    auth.errorCode = null;
    expect(await service.setEnabled(true), BiometricResult.success);
    expect(service.enabled, isTrue);

    // Someone with an unlocked phone cannot turn off the lock without passing auth
    auth.errorCode = LocalAuthExceptionCode.userCanceled;
    expect(await service.setEnabled(false), BiometricResult.cancelled);
    expect(service.enabled, isTrue);

    auth.errorCode = null;
    expect(await service.setEnabled(false), BiometricResult.success);
    expect(service.enabled, isFalse);
  });

  testWidgets('BiometricLockGate covers child and blocks semantics & focus while locked',
      (tester) async {
    await initService(enabled: true);
    auth.errorCode = LocalAuthExceptionCode.userCanceled;

    await tester.pumpWidget(
      MaterialApp(
        theme: buildBodifyTheme(Brightness.light),
        home: BiometricLockGate(
          service: service,
          onUsePassword: () async {},
          child: const Scaffold(body: Text('Sensitive Workout Screen')),
        ),
      ),
    );
    await tester.pumpAndSettle();

    expect(find.byType(BiometricLockView), findsOneWidget);

    final excludeSemantics = tester.widget<ExcludeSemantics>(
      find.ancestor(
        of: find.text('Sensitive Workout Screen'),
        matching: find.byType(ExcludeSemantics),
      ),
    );
    final excludeFocus = tester.widget<ExcludeFocus>(
      find.ancestor(
        of: find.text('Sensitive Workout Screen'),
        matching: find.byType(ExcludeFocus),
      ),
    );
    expect(excludeSemantics.excluding, isTrue);
    expect(excludeFocus.excluding, isTrue);

    // Back button exits the app instead of popping to a hidden screen underneath
    final platformCalls = <String>[];
    tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(
      SystemChannels.platform,
      (call) async {
        platformCalls.add(call.method);
        return null;
      },
    );
    addTearDown(() => tester.binding.defaultBinaryMessenger
        .setMockMethodCallHandler(SystemChannels.platform, null));

    expect(await service.didPopRoute(), isTrue);
    expect(platformCalls, contains('SystemNavigator.pop'));
  });
}
