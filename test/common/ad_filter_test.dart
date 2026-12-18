import 'dart:convert';

import 'package:fl_clash/common/ad_filter.dart';
import 'package:flutter_test/flutter_test.dart';

class _Subscriptions extends AdSubscriptions {
  final requested = <String>[];
  @override
  Future<void> load() async {}
  @override
  Future<void> fetch(String url) async {
    requested.add(url);
    if (url.endsWith('/fail')) throw const FormatException();
  }
}

void main() {
  test('master switch preserves DNS response and connection selection', () {
    final store = AdSubscriptions();
    addTearDown(store.dispose);
    for (final kind in [
      'both',
      'dns',
      'zero-both',
      'zero-dns',
      'connections',
      'none',
      'off',
    ]) {
      for (final prefix in ['', 'off:']) {
        store.mode = decodeFilters(encodeFilters('$prefix$kind', [])).$1;
        expect(store.enabled, prefix.isEmpty && kind != 'off');
        expect(store.zero, kind.startsWith('zero-'));
        expect(
          store.reject,
          kind.endsWith('both') || kind.endsWith('connections'),
        );
        expect(
          store.dnsSelection,
          kind == 'connections' || kind == 'none' || kind == 'off'
              ? 'none'
              : kind.startsWith('zero-')
              ? 'zero'
              : 'nxdomain',
        );
      }
    }
  });
  test('legacy schedules migrate and independent intervals survive reload', () {
    for (final hours in [0, 6]) {
      final (_, sources) = decodeFilters(
        'both\n!{"hours":$hours,"entries":[{"name":"demo","url":"https://demo.test/a.txt","updated":0,"enabled":true,"size":4}]}\na.co\n',
      );
      expect(sources.single.automatic, hours != 0);
      expect(sources.single.minutes, hours == 0 ? 1440 : 360);
      expect(decodeFilters(encodeFilters('both', sources)).$2, sources);
    }
  });

  test('AdGuard names prefer explicit labels, metadata and then filename', () {
    const rules = '\ufeff! Title: Demo list\r\n||ad.test^';
    expect(adSourceName(rules, 'list.txt', label: ' Mine '), 'Mine');
    expect(adSourceName(rules, 'list.txt', label: ' '), 'Demo list');
    expect(adSourceName('# TITLE: 第二个', 'list.txt'), '第二个');
    expect(adSourceName('||ad.test^', 'local.rules.txt'), 'local.rules');
    expect(
      adSourceName(
        '',
        'fallback',
        url: 'https://example.org/path/My%20List.txt?k=1',
      ),
      'My List',
    );
  });

  test('card counts supported unique rules including exceptions', () {
    expect(
      countAdRules('''! list
# skip
||Ad.Test^
||ad.test^
@@||ok.ad.test^
tracker.test
0.0.0.0 tracker.test # comment
127.0.0.1 other.test
||bad.test^\$dnstype=A
1.2.3.4
*.bad.test'''),
      4,
    );
    expect(
      countAdRuleLines('''! list
# skip
||ads.test^
||unsupported.test^\$dnstype=A
'''),
      2,
    );
  });
  test('rule counts are cached by content across page lifetimes', () async {
    final store = AdSubscriptions();
    addTearDown(store.dispose);
    final first = store.ruleCounts('||ad.test^\nunsupported.test^\$dnstype=A');
    final second = store.ruleCounts('||ad.test^\nunsupported.test^\$dnstype=A');
    expect(identical(first, second), isTrue);
    expect(await first, (1, 2));
  });
  test(
    'refresh skips disabled, local and fresh sources, continues after failure',
    () async {
      final store = _Subscriptions();
      addTearDown(store.dispose);
      AdSource entry(String? url, {bool active = true, int updated = 0}) => (
        name: 'test',
        label: 'test',
        filename: 'src.txt',
        minutes: 1440,
        automatic: true,
        url: url,
        updated: updated,
        enabled: active,
        text: '||ads.test^',
      );
      store.sources = [
        entry(null),
        entry('https://example.org/off', active: false),
        entry(
          'https://example.org/new',
          updated: DateTime.now().millisecondsSinceEpoch,
        ),
        entry('https://example.org/fail'),
        entry('https://example.org/due'),
      ];
      var reloads = 0;
      Future<void> reload() async {
        reloads++;
      }

      await store.autoUpdate(reload);
      expect(store.requested, [
        'https://example.org/fail',
        'https://example.org/due',
      ]);
      expect(store.failed, isTrue);
      expect(store.sources[3].text, '||ads.test^');
      expect(reloads, 1);
      store.sources = [
        entry(null),
        entry('https://example.org/off', active: false),
      ];
      await store.autoUpdate(reload);
      expect(reloads, 1);

      store.mode = 'off';
      await store.autoUpdate(reload);
      expect(reloads, 1);
    },
  );

  test(
    'subscription snapshot preserves disabled rules, Unicode and cadence',
    () {
      final sources = <AdSource>[
        (
          name: '规则',
          label: '规则',
          filename: 'src.txt',
          minutes: 1440,
          automatic: true,
          url: 'https://example.org/a',
          enabled: true,
          updated: 10,
          text: '||example.org^\n@@||ok.example.org^',
        ),
        (
          name: '🧩',
          label: '🧩',
          filename: 'src.txt',
          minutes: 1440,
          automatic: true,
          url: null,
          enabled: false,
          updated: 12,
          text: '! List\n||disabled.test^\nsecond.test',
        ),
      ];
      final data = encodeFilters('dns', sources);
      expect(data, contains('\n!||disabled.test^\n!second.test'));
      final (mode, items) = decodeFilters(data);
      expect(mode, 'dns');

      expect(items, sources);
    },
  );
  test('rejects error pages and unsupported-only updates', () {
    for (final body in [
      '',
      '<html>\nexample.org\n</html>',
      '||ads.test^\$dnstype=A',
      '0.0.0.0',
      '! just a comment',
    ]) {
      expect(() => validateAdRules(utf8.encode(body)), throwsFormatException);
    }
    for (final body in [
      '||ads.test^',
      '@@||ok.test^',
      '0.0.0.0 ad.test',
      'ads.test',
    ]) {
      expect(validateAdRules(utf8.encode(body)), body);
    }
  });
}
