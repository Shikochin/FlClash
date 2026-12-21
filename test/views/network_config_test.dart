import 'package:fl_clash/common/common.dart';
import 'package:fl_clash/enum/enum.dart';
import 'package:fl_clash/models/models.dart';
import 'package:fl_clash/providers/app.dart';
import 'package:fl_clash/providers/config.dart';
import 'package:fl_clash/providers/database.dart';
import 'package:fl_clash/state.dart';
import 'package:fl_clash/ui/icons/icons.dart';
import 'package:fl_clash/views/config/network.dart';
import 'package:fl_clash/views/config/tun.dart';
import 'package:flutter/services.dart' show MethodChannel;
import 'package:flutter/widgets.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:prism_ui/prism_ui.dart';

import '../helpers/glyph_finders.dart';
import '../helpers/test_app.dart';
import '../helpers/test_profiles.dart';
import '../helpers/host_scaffold.dart';

class _ToggleCase {
  final String name;
  final Widget widget;
  final bool Function(ProviderContainer container) read;
  final bool initial;

  const _ToggleCase(this.name, this.widget, this.read, {this.initial = false});
}

final _toggleCases = <_ToggleCase>[
  _ToggleCase(
    'TUN',
    const TUNItem(),
    (c) => c.read(patchClashConfigProvider).tun.enable,
  ),
  _ToggleCase(
    'allow bypass',
    const AllowBypassItem(),
    (c) => c.read(vpnSettingProvider).allowBypass,
    initial: true,
  ),
  _ToggleCase(
    'vpn system proxy',
    const VpnSystemProxyItem(),
    (c) => c.read(vpnSettingProvider).systemProxy,
    initial: true,
  ),
  _ToggleCase(
    'system proxy',
    const SystemProxyItem(),
    (c) => c.read(networkSettingProvider).systemProxy,
    initial: true,
  ),
  _ToggleCase('ipv6', const Ipv6Item(), (c) => c.read(vpnSettingProvider).ipv6),
  _ToggleCase(
    'dns hijacking',
    const DNSHijackingItem(),
    (c) => c.read(vpnSettingProvider).dnsHijacking,
  ),
  _ToggleCase(
    'bypass private route',
    const BypassPrivateRouteItem(),
    (c) => c.read(networkSettingProvider).bypassPrivateRoute,
    initial: true,
  ),
];

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  late ProviderContainer container;

  setUp(() {
    container = ProviderContainer(
      overrides: [profilesProvider.overrideWith(TestProfiles.new)],
    );
    globalState.container = container;
    container.read(viewSizeProvider.notifier).value = const Size(1200, 1000);
  });

  tearDown(() => container.dispose());

  Future<void> pumpItem(
    WidgetTester tester,
    Widget item, {
    bool includeNavigatorKey = true,
  }) async {
    tester.view.physicalSize = const Size(1200, 1000);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);

    await tester.pumpWidget(
      UncontrolledProviderScope(
        container: container,
        child: TestApp(
          includeNavigatorKey: includeNavigatorKey,
          child: HostScaffold(body: ListView(children: [item])),
        ),
      ),
    );
    await tester.pumpAndSettle();
  }

  testWidgets('the saved TUN switch stays on after a failure', (tester) async {
    container
        .read(patchClashConfigProvider.notifier)
        .update((state) => state.copyWith.tun(enable: true));
    await pumpItem(tester, const TUNItem());
    container.read(tunAuthorizationStateProvider.notifier).value =
        const TunDisabled();
    await tester.pumpAndSettle();

    expect(tester.widget<Switch>(find.byType(Switch)).value, isTrue);
  });

  testWidgets('VPN addresses validate and preserve the disabled IPv6 address', (
    tester,
  ) async {
    await pumpItem(tester, const VpnSections());
    final l = currentAppLocalizations;
    expect(find.textContaining(l.vpnAddressHint), findsOneWidget);
    final v4 = find.text(l.vpnAddress('IPv4'));
    final v6 = find.text(l.vpnAddress('IPv6'));
    Future<void> submit(String value) async {
      await tester.enterText(find.byType(TextField), value);
      await tester.tap(find.text(l.submit));
      await tester.pumpAndSettle();
    }

    await tester.tap(v6, warnIfMissed: false);
    await tester.pumpAndSettle();
    expect(find.byType(InputDialog), findsNothing);
    await tester.tap(v4);
    await tester.pumpAndSettle();
    await submit('bad');
    expect(find.text(l.invalidVpnAddress('IPv4')), findsOneWidget);
    await submit('10.0.0.2/30');
    expect(find.text(l.vpnAddressSpace4), findsOneWidget);
    expect(container.read(vpnSettingProvider).inet4Address, '');
    await submit('10.1.2.1/24');
    expect(container.read(vpnSettingProvider).inet4Address, '10.1.2.1/24');
    await tester.tap(find.text('IPv6'));
    await tester.pumpAndSettle();
    await tester.tap(v6);
    await tester.pumpAndSettle();
    await submit('fd12::1/64');
    await tester.tap(find.text('IPv6'));
    await tester.pumpAndSettle();
    expect(container.read(vpnSettingProvider).inet6Address, 'fd12::1/64');
    await tester.tap(v4);
    await tester.pumpAndSettle();
    await submit('');
    expect(container.read(vpnSettingProvider).inet4Address, '');
  });

  group('toggles write to their own setting', () {
    for (final testCase in _toggleCases) {
      testWidgets('${testCase.name} flips both ways', (tester) async {
        await pumpItem(tester, testCase.widget);

        expect(testCase.read(container), testCase.initial);

        await tester.tap(find.byType(Switch));
        await tester.pumpAndSettle();
        expect(testCase.read(container), !testCase.initial);

        await tester.tap(find.byType(Switch));
        await tester.pumpAndSettle();
        expect(testCase.read(container), testCase.initial);
      });
    }
  });

  group('option pickers', () {
    testWidgets('takeover mode selects exactly one backend and keeps IPv6', (
      tester,
    ) async {
      const channel = MethodChannel('$packageName/app');
      final messenger = tester.binding.defaultBinaryMessenger;
      var requests = 0;
      messenger.setMockMethodCallHandler(channel, (call) async {
        if (call.method == 'ebpfPermission') {
          return {
            'granted': requests > 0,
            'explained': requests > 0,
            'sui': true,
          };
        }
        if (call.method == 'requestEbpfPermission') {
          requests++;
          await Future<void>.delayed(Duration.zero);
          return true;
        }
        return null;
      });
      addTearDown(() => messenger.setMockMethodCallHandler(channel, null));
      await pumpItem(tester, const VpnSections());
      final l = currentAppLocalizations;
      final picker = find.text(l.trafficTakeoverMode);
      Future<void> select(String label) async {
        await tester.tap(picker);
        await tester.pumpAndSettle();
        await tester.tap(find.text(label).last);
        await tester.pumpAndSettle();
      }

      expect(find.byType(VpnSystemProxyItem), findsOneWidget);
      await select('TProxy');
      expect(find.text(l.ebpfPermissionTitle), findsOneWidget);
      expect(requests, 0);
      await tester.tap(find.text(l.cancel));
      await tester.pumpAndSettle();
      expect(requests, 0);
      expect(container.read(vpnSettingProvider).rootTun, isFalse);
      await select('TProxy');
      await tester.tap(find.text(l.ebpfContinue));
      await tester.pumpAndSettle();
      expect(requests, 1);
      expect(find.text(l.rootTunNote(l.ebpfGranted)), findsOneWidget);
      var vpn = container.read(vpnSettingProvider);
      expect((vpn.enable, vpn.rootTun), (true, true));
      expect(find.byType(VpnSystemProxyItem), findsNothing);
      expect(find.byType(Ipv6Item), findsOneWidget);
      expect(find.text(l.matcherMode), findsOneWidget);
      expect(vpn.ebpfAcceleration, isTrue);
      expect(find.text('eBPF'), findsOneWidget);
      await tester.tap(find.text(l.matcherMode));
      await tester.pumpAndSettle();
      await tester.tap(find.text('xt_owner').last);
      await tester.pumpAndSettle();
      expect(container.read(vpnSettingProvider).ebpfAcceleration, isFalse);
      expect(find.text('xt_owner'), findsOneWidget);
      await tester.tap(
        find.descendant(
          of: find.byType(Ipv6Item),
          matching: find.byType(Switch),
        ),
      );
      await tester.pumpAndSettle();
      expect(container.read(vpnSettingProvider).ipv6, isTrue);
      await select(l.proxyPortsOnly);
      vpn = container.read(vpnSettingProvider);
      expect((vpn.enable, vpn.rootTun), (false, false));
      expect(find.byType(Ipv6Item), findsNothing);
      expect(find.text(l.matcherMode), findsNothing);
      await select('VPN');
      vpn = container.read(vpnSettingProvider);
      expect((vpn.enable, vpn.rootTun, vpn.ipv6), (true, false, true));
      expect(find.byType(VpnSystemProxyItem), findsOneWidget);
      expect(find.text(l.matcherMode), findsNothing);
      await select('TProxy');
      expect(find.text(l.ebpfPermissionTitle), findsNothing);
      expect(requests, 1);
      vpn = container.read(vpnSettingProvider);
      expect(vpn.rootTun, isTrue);
      expect(vpn.ebpfAcceleration, isFalse);
      expect(find.text(l.matcherMode), findsOneWidget);
      expect(find.text('xt_owner'), findsOneWidget);
    });

    testWidgets('a refused root request leaves the previous mode selected', (
      tester,
    ) async {
      const channel = MethodChannel('$packageName/app');
      final messenger = tester.binding.defaultBinaryMessenger;
      var requests = 0;
      messenger.setMockMethodCallHandler(channel, (call) async {
        if (call.method == 'ebpfPermission') {
          return {'granted': false, 'explained': false, 'sui': true};
        }
        if (call.method == 'requestEbpfPermission') {
          requests++;
          await Future<void>.delayed(Duration.zero);
          return false;
        }
        return null;
      });
      addTearDown(() => messenger.setMockMethodCallHandler(channel, null));
      await pumpItem(tester, const VpnSections(), includeNavigatorKey: false);
      final l = currentAppLocalizations;

      await tester.tap(find.text(l.trafficTakeoverMode));
      await tester.pumpAndSettle();
      await tester.tap(find.text('TProxy').last);
      await tester.pumpAndSettle();
      await tester.tap(find.text(l.ebpfContinue));
      await tester.pumpAndSettle();

      expect(requests, 1);
      expect(container.read(vpnSettingProvider).rootTun, isFalse);
      expect(container.read(vpnSettingProvider).enable, isTrue);
      expect(find.byType(VpnSystemProxyItem), findsOneWidget);
    });

    testWidgets('revoked root access offers the explanation again', (
      tester,
    ) async {
      const channel = MethodChannel('$packageName/app');
      final messenger = tester.binding.defaultBinaryMessenger;
      var granted = true;
      var requests = 0;
      messenger.setMockMethodCallHandler(channel, (call) async {
        if (call.method == 'ebpfPermission') {
          return {'granted': granted, 'explained': granted, 'sui': true};
        }
        if (call.method == 'requestEbpfPermission') {
          requests++;
          return true;
        }
        return null;
      });
      addTearDown(() => messenger.setMockMethodCallHandler(channel, null));
      container.read(vpnSettingProvider.notifier).value = const VpnProps(
        enable: true,
        rootTun: true,
      );
      await pumpItem(tester, const VpnSections());
      final l = currentAppLocalizations;
      expect(find.text(l.rootTunNote(l.ebpfGranted)), findsOneWidget);

      granted = false;
      final footer = tester.widget<GestureDetector>(
        find.ancestor(
          of: find.text(l.rootTunNote(l.ebpfGranted)),
          matching: find.byType(GestureDetector),
        ),
      );
      footer.onTap!();
      await tester.pumpAndSettle();
      expect(find.text(l.ebpfPermissionTitle), findsOneWidget);
      await tester.tap(find.text(l.ebpfContinue));
      await tester.pumpAndSettle();

      expect(requests, 1);
    });

    testWidgets('the interface name mode picker writes the chosen mode', (
      tester,
    ) async {
      await pumpItem(tester, const InterfaceNameModeItem());
      final initial = container
          .read(patchClashConfigProvider)
          .interfaceNameMode;
      final target = InterfaceNameMode.values.firstWhere(
        (item) => item != initial,
      );

      await tester.tap(find.byType(ListRow).first);
      await tester.pumpAndSettle();
      await tester.tap(find.text(_interfaceNameModeLabel(target)).last);
      await tester.pumpAndSettle();

      expect(
        container.read(patchClashConfigProvider).interfaceNameMode,
        target,
      );
    });
  });

  testWidgets('the Windows-only bypass entry says so and deletes like any', (
    tester,
  ) async {
    container.read(networkSettingProvider.notifier).value = const NetworkProps(
      bypassDomain: ['localhost', windowsLocalBypass],
    );
    await pumpItem(tester, const BypassDomainItem());
    final l = currentAppLocalizations;

    await tester.tap(find.text(l.bypassDomain));
    await tester.pumpAndSettle();
    expect(find.text(windowsLocalBypass), findsOneWidget);
    expect(find.text(l.bypassLocalWindowsOnly), findsOneWidget);

    await tester.tap(find.byType(Checkbox).last);
    await tester.pump();
    await tester.tap(find.byGlyph(AppGlyphs.delete));
    await tester.pumpAndSettle();
    await tester.tap(find.widgetWithText(TextButton, l.delete));
    await tester.pumpAndSettle();
    await tester.tap(find.byTooltip(l.save));
    await tester.pumpAndSettle();

    expect(container.read(networkSettingProvider).bypassDomain, ['localhost']);
  });

  testWidgets('the keyboard neither corrects nor learns the interface name', (
    tester,
  ) async {
    await pumpItem(tester, const InterfaceNameItem());

    await tester.tap(find.text(currentAppLocalizations.interfaceName));
    await tester.pumpAndSettle();

    final input = tester.widget<EditableText>(find.byType(EditableText));
    expect(input.autocorrect, isFalse);
    expect(input.enableIMEPersonalizedLearning, isFalse);
  });

  group('network options items', () {
    List<Type> types({
      required bool isDesktop,
      bool isCustomInterfaceName = true,
    }) {
      return networkOptionsItems(
        isDesktop: isDesktop,
        isCustomInterfaceName: isCustomInterfaceName,
      ).map((item) => item.runtimeType).toList();
    }

    test('interface name rows appear only on desktop', () {
      final desktopTypes = types(isDesktop: true);
      expect(desktopTypes, contains(InterfaceNameModeItem));
      expect(desktopTypes, contains(InterfaceNameItem));

      final androidTypes = types(isDesktop: false);
      expect(androidTypes, isNot(contains(InterfaceNameModeItem)));
      expect(androidTypes, isNot(contains(InterfaceNameItem)));
    });

    test('the interface name row is listed only for the custom mode', () {
      expect(
        types(isDesktop: true, isCustomInterfaceName: false),
        isNot(contains(InterfaceNameItem)),
      );
    });
  });

  group('tun settings', () {
    test('Android sets the routes its VPN service starts with', () {
      final types = tunItems().map((item) => item.runtimeType);
      expect(types, contains(BypassPrivateRouteItem));
      expect(types, contains(RouteAddressItem));
      expect(tunItems(), hasLength(5));
      expect(tunItems(root: true), hasLength(3));
      expect(tunItems(root: true).whereType<RouteAddressItem>(), hasLength(1));
    });

    Widget desktopSection({bool isWindows = false}) =>
        TunSection(isDesktop: true, isLinux: false, isWindows: isWindows);

    void setOverrideKeys(Set<TunOverrideKey> keys) {
      container
          .read(patchClashConfigProvider.notifier)
          .update((state) => state.copyWith(tunOverrideKeys: keys));
    }

    testWidgets('desktop adds an override from the last row of the section', (
      tester,
    ) async {
      await pumpItem(tester, desktopSection());
      final l = currentAppLocalizations;
      expect(find.text(l.bypassPrivateRoute), findsOneWidget);
      expect(find.text('MTU'), findsNothing);
      expect(find.textContaining(l.tunOverrideDesc), findsOneWidget);

      await tester.tap(find.text(l.addOverrideEntry));
      await tester.pumpAndSettle();
      expect(find.text(l.strictRoute), findsNothing);
      await tester.tap(find.text('MTU'));
      await tester.pumpAndSettle();
      await tester.tapAt(Offset.zero);
      await tester.pumpAndSettle();

      final config = container.read(patchClashConfigProvider);
      expect(config.tunOverrideKeys, {TunOverrideKey.mtu});
      expect(config.tunOverride.mtu, defaultTunMtu);
      expect(find.text('MTU'), findsOneWidget);
    });

    testWidgets('a listed override leaves the section with its button', (
      tester,
    ) async {
      setOverrideKeys({TunOverrideKey.strictRoute});
      await pumpItem(tester, desktopSection(isWindows: true));
      final l = currentAppLocalizations;
      expect(find.text(l.strictRoute), findsOneWidget);
      expect(find.textContaining(l.strictRouteDesc), findsOneWidget);

      await tester.tap(find.byTooltip(l.remove));
      await tester.pumpAndSettle();

      expect(container.read(patchClashConfigProvider).tunOverrideKeys, isEmpty);
      expect(find.text(l.strictRoute), findsNothing);
    });

    testWidgets('the add row leaves once every offered key is listed', (
      tester,
    ) async {
      setOverrideKeys(
        appTunOverrideSpec(isLinux: false, isWindows: false).values.toSet(),
      );
      await pumpItem(tester, desktopSection());

      expect(find.text(currentAppLocalizations.addOverrideEntry), findsNothing);
    });

    testWidgets('a number shows the core default and resets to it', (
      tester,
    ) async {
      await pumpItem(tester, tunItems().first);
      final l = currentAppLocalizations;
      expect(find.text('9000'), findsOneWidget);

      await tester.tap(find.text('MTU'));
      await tester.pumpAndSettle();
      await tester.enterText(find.byType(TextField), '1400');
      await tester.tap(find.text(l.submit));
      await tester.pumpAndSettle();
      expect(container.read(patchClashConfigProvider).tun.mtu, 1400);

      await tester.tap(find.text('MTU'));
      await tester.pumpAndSettle();
      await tester.tap(find.text(l.reset));
      await tester.pumpAndSettle();
      expect(container.read(patchClashConfigProvider).tun.mtu, 9000);
    });

    testWidgets('only what Concord runs is offered before the Core reports, '
        'and a Core without the TUN congestion controls hides them', (
      tester,
    ) async {
      Future<void> openCongestion() async {
        await pumpItem(tester, tunItems()[1]);
        await tester.tap(
          find.text(currentAppLocalizations.congestionController),
        );
        await tester.pumpAndSettle();
      }

      await openCongestion();
      expect(find.text('bbr'), findsOneWidget);
      expect(find.text('bbr3'), findsNothing);

      container
          .read(coreCapabilitiesStateProvider.notifier)
          .value = const CoreCapabilities(
        implementation: 'concord',
        version: '0.1.0',
        proxyTypes: {'ss'},
        transports: {'ws'},
        ruleTypes: {'MATCH'},
      );
      await tester.tapAt(Offset.zero);
      await tester.pumpAndSettle();
      await openCongestion();

      expect(find.text('reno'), findsOneWidget);
      expect(find.text('bbr'), findsNothing);
      expect(find.text('bbr3'), findsNothing);
    });

    test('keep-alive rows stay off Android and the mark is Linux only', () {
      expect(outboundItems(isDesktop: false, isLinux: false), isEmpty);
      expect(outboundItems(isDesktop: true, isLinux: false), hasLength(3));
      expect(outboundItems(isDesktop: true, isLinux: true), hasLength(4));
    });
  });
}

String _interfaceNameModeLabel(InterfaceNameMode mode) {
  return switch (mode) {
    InterfaceNameMode.clear => 'Clear',
    InterfaceNameMode.follow => 'Follow config',
    InterfaceNameMode.custom => 'Custom',
  };
}
