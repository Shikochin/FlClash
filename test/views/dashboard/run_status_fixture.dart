part of 'run_status_test.dart';

const _profile = Profile(
  id: 1,
  label: 'Home',
  autoUpdateDuration: Duration.zero,
);
const _other = Profile(id: 2, label: 'Work', autoUpdateDuration: Duration.zero);
const _cardBounds = Key('card bounds');

class _RecordingSetupAction extends SetupAction {
  final requests = <bool>[];

  @override
  Future<bool> setRunning(bool running, {bool initialize = false}) {
    requests.add(running);
    ref.read(runTimeProvider.notifier).value = running ? 1 : null;
    return Future.value(true);
  }
}

class _WatchedIps extends OutboundIpProbe {
  final watched = <String>[];

  @override
  RoutedProbeState<String, IpInfo> build() => const RoutedProbeState({});

  @override
  void watch(String target) => watched.add(target);

  @override
  void unwatch(String target) {}
}

Widget _card(DashboardDensity density) {
  final card = SizedBox(
    width: density.isDesktop ? 600 : 380,
    height: density.isDesktop ? 208 : null,
    child: DashboardDensityScope(
      density: density,
      scale: 1,
      child: const RepaintBoundary(key: _cardBounds, child: StatusCard()),
    ),
  );
  // A phone's card is as tall as what it holds.
  return HostScaffold(
    body: density.isDesktop ? card : SingleChildScrollView(child: card),
  );
}

ServiceObservation _running(int seq, bool enabled, bool root) =>
    ServiceObservation.fromSnapshot(1, {
      'seq': seq,
      'intent': seq,
      'wanted': true,
      'paused': false,
      'settled': true,
      'run': {'generation': 1, 'serial': seq},
      'actual': {
        'startedAt': 1234,
        'options': {
          'enable': enabled,
          'rootTun': root,
          'port': 7890,
          'ipv6': false,
          'dnsHijacking': false,
          'accessControlProps': <String, dynamic>{},
          'allowBypass': false,
          'systemProxy': false,
          'bypassDomain': <String>[],
        },
      },
    });
