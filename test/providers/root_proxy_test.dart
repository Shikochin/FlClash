import 'dart:convert';

import 'package:fl_clash/common/common.dart';
import 'package:fl_clash/enum/enum.dart';
import 'package:fl_clash/models/models.dart';
import 'package:fl_clash/providers/providers.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:riverpod/riverpod.dart';

import '../helpers/test_profiles.dart';

void main() {
  group('VpnProps', () {
    test(
      'legacy root settings retain TProxy and prefer acceleration by default',
      () {
        final config = Config.fromJson({
          'vpnProps': {'rootTun': true, 'dnsHijacking': true, 'ipv6': true},
        });

        expect(
          config.vpnProps,
          const VpnProps(rootTun: true, dnsHijacking: true, ipv6: true),
        );
        expect(config.vpnProps.ebpfAcceleration, isTrue);
        final manual = config.vpnProps.copyWith(ebpfAcceleration: false);
        expect(VpnProps.fromJson(jsonDecode(jsonEncode(manual))), manual);
      },
    );
  });

  test(
    'root proxy includes the built-in tailnet despite private route bypass',
    () async {
      final container = ProviderContainer(
        overrides: [profilesProvider.overrideWith(TestProfiles.new)],
      );
      addTearDown(container.dispose);
      container
          .read(vpnSettingProvider.notifier)
          .update((s) => s.copyWith(rootTun: true, ipv6: false));
      container
          .read(networkSettingProvider.notifier)
          .update((s) => s.copyWith(bypassPrivateRoute: true));
      container
          .read(tailscaleSettingProvider.notifier)
          .update((s) => s.copyWith(enable: true));
      final options = await container.read(vpnOptionsProvider.future);
      expect(options.effective.rootTun, isTrue);
      expect(options.effective.ebpfAcceleration, isTrue);
      container
          .read(vpnSettingProvider.notifier)
          .update((s) => s.copyWith(ebpfAcceleration: false));
      final manual = await container.read(vpnOptionsProvider.future);
      expect(manual.effective.ebpfAcceleration, isFalse);
      expect(manual.effective, isNot(options.effective));
      expect(options.systemProxy, isFalse);
      expect(options.ipv6, isFalse);
      expect(options.dnsHijacking, isTrue);
      expect(
        options.routeAddress,
        containsAll(['100.64.0.0/10', 'fd7a:115c:a1e0::/48']),
      );
      expect(VpnOptions.fromJson(jsonDecode(jsonEncode(options))), options);
    },
  );

  test('a Developer build keeps every host integration off', () async {
    loadAppLocalizations(const Locale('en'));
    final scoped = ProviderContainer(
      overrides: [
        profilesProvider.overrideWith(TestProfiles.new),
        isDeveloperBuildProvider.overrideWithValue(true),
      ],
    );
    addTearDown(scoped.dispose);
    scoped.listen(sharedStateProvider, (_, _) {});
    scoped.read(runTimeProvider.notifier).update((_) => 1);
    scoped
        .read(networkSettingProvider.notifier)
        .update((state) => state.copyWith(systemProxy: true));
    scoped
        .read(patchClashConfigProvider.notifier)
        .update(
          (state) => state.copyWith(tun: state.tun.copyWith(enable: true)),
        );
    scoped
        .read(tunAuthorizationStateProvider.notifier)
        .update((_) => TunGrant(null));
    scoped
        .read(vpnSettingProvider.notifier)
        .update(
          (state) =>
              state.copyWith(enable: true, systemProxy: true, rootTun: true),
        );

    scoped
        .read(appSettingProvider.notifier)
        .update((state) => state.copyWith(showTrayTitle: true));
    scoped.listen(trayStateProvider, (_, _) {});
    scoped
        .read(hotKeyActionsProvider.notifier)
        .update(
          (_) => const [
            HotKeyAction(
              action: HotAction.view,
              key: 1,
              modifiers: {KeyboardModifier.control},
            ),
          ],
        );

    final tray = scoped.read(trayStateProvider);
    expect(tray.developerBuild, isTrue);
    expect(tray.showTrayTitle, isTrue);
    expect(tray.hotKeys.keys, [HotAction.view]);
    expect(scoped.read(trayTitleStateProvider).showTrayTitle, isTrue);
    await scoped.read(vpnOptionsProvider.future);
    final vpnOptions = scoped.read(sharedStateProvider).vpnOptions!;
    expect(vpnOptions.enable, isFalse);
    expect(vpnOptions.rootTun, isFalse);
    expect(vpnOptions.systemProxy, isFalse);
  });
}
