import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:isolate';

import 'package:flutter/foundation.dart';
import 'package:path/path.dart' as p;
import 'file.dart';
import 'path.dart';
import 'request.dart';

const _maxBytes = 16 * 1024 * 1024;

typedef AdSource = ({
  String name,
  String? label,
  String filename,
  int minutes,
  bool automatic,
  String? url,
  int updated,
  bool enabled,
  String text,
});

String adSourceName(
  String text,
  String filename, {
  String? label,
  String? url,
}) {
  if (label != null && label.trim().isNotEmpty) return label.trim();
  final title = RegExp(
    r'^[ \t]*[!#][ \t]*Title[ \t]*:[ \t]*([^\r\n]+)',
    caseSensitive: false,
    multiLine: true,
  );
  for (final m in title.allMatches(
    text.startsWith('\uFEFF') ? text.substring(1) : text,
  )) {
    final name = m.group(1)?.trim();
    if (name != null && name.isNotEmpty) return name;
  }
  final uri = url == null ? null : Uri.tryParse(url);
  final file = uri?.pathSegments.where((part) => part.isNotEmpty).lastOrNull;
  if (uri != null && file == null) return uri.host;
  return p.basenameWithoutExtension(file ?? filename);
}

String encodeFilters(String mode, List<AdSource> sources) {
  final body = StringBuffer();
  final entries = <Map<String, Object?>>[];
  for (final s in sources) {
    final data = s.enabled ? s.text : '!${s.text.replaceAll('\n', '\n!')}';
    entries.add({
      'name': s.name,
      'label': s.label,
      'filename': s.filename,
      'minutes': s.minutes,
      'automatic': s.automatic,
      'url': s.url,
      'updated': s.updated,
      'enabled': s.enabled,
      'size': data.length,
    });
    body.writeln(data);
  }
  final content = '$mode\n!${jsonEncode({'entries': entries})}\n$body';
  if (utf8.encode(content).length > _maxBytes) throw const FormatException();
  return content;
}

(String, List<AdSource>) decodeFilters(String data) {
  final first = data.indexOf('\n');
  final next = data.indexOf('\n', first + 1);
  final meta =
      jsonDecode(data.substring(first + 2, next)) as Map<String, dynamic>;
  var pos = next + 1;
  final sources = <AdSource>[];
  for (final item in meta['entries'] as List) {
    final end = pos + (item['size'] as int);
    final raw = data.substring(pos, end);
    final enabled = item['enabled'] as bool;
    final text = enabled ? raw : raw.substring(1).replaceAll('\n!', '\n');
    final url = item['url'] as String?;
    final filename = (item['filename'] ?? item['name']) as String;
    final label = item.containsKey('label')
        ? item['label'] as String?
        : url != null && filename != Uri.tryParse(url)?.host
        ? filename
        : null;
    final minutes =
        item['minutes'] as int? ?? (meta['hours'] as int? ?? 24) * 60;
    sources.add((
      filename: filename,
      label: label,
      minutes: minutes > 0 ? minutes : 1440,
      automatic:
          item['automatic'] as bool? ??
          (url != null && minutes > 0 && meta['hours'] != 0),
      name: adSourceName(text, filename, label: label, url: url),
      url: item['url'] as String?,
      enabled: enabled,
      updated: item['updated'] as int,
      text: text,
    ));
    pos = end + 1;
  }
  return (data.substring(0, first), sources);
}

String validateAdRules(List<int> bytes) {
  if (bytes.length > _maxBytes) throw const FormatException();
  final text = utf8.decode(bytes).trim();
  final rule = RegExp(
    r'^(?:@@)?(?:\|\|(?:[a-zA-Z0-9_-]+\.)+[a-zA-Z0-9_-]+\^|(?:(?:0\.0\.0\.0|127\.0\.0\.1|::)\s+)?(?:[a-zA-Z0-9_-]+\.)+[a-zA-Z0-9_-]+(?:\s+#.*)?)$',
  );
  if (text.startsWith('<') ||
      text.contains('\u0000') ||
      !const LineSplitter()
          .convert(text)
          .any(
            (l) =>
                rule.hasMatch(l.trim()) &&
                InternetAddress.tryParse(l.trim()) == null,
          )) {
    throw const FormatException();
  }
  return text;
}

class AdSubscriptions extends ChangeNotifier {
  List<AdSource> sources = const [];
  String mode = 'zero-both';

  bool busy = false;
  bool failed = false;
  final errors = <String>{};
  final _ruleCounts = <String, Future<(int, int)>>{};
  Future<void>? _loading;
  late File _file;
  Future<void> load() => _loading ??= _load();
  Future<void> _load() async {
    _file = File(p.join(await appPath.homeDirPath, 'adblock.txt'));
    if (await _file.exists()) {
      final raw = await _file.readAsString();
      final saved = await Isolate.run(() => decodeFilters(raw));
      mode = saved.$1;
      sources = saved.$2;
      _pruneRuleCounts();
    }
    notifyListeners();
  }

  Future<void> _save(List<AdSource> items, String setting) async {
    final data = await Isolate.run(() => encodeFilters(setting, items));
    await _file.writeAsStringAtomically(data);
    sources = items;
    mode = setting;
    _pruneRuleCounts();
  }

  Future<(int, int)> ruleCounts(String text) => _ruleCounts.putIfAbsent(
    text,
    () => Isolate.run(() => (countAdRules(text), countAdRuleLines(text))),
  );

  void _pruneRuleCounts() {
    final current = sources.map((source) => source.text).toSet();
    _ruleCounts.removeWhere((text, _) => !current.contains(text));
  }

  Future<void> run(
    Future<void> Function() action,
    Future<void> Function() reload,
  ) async {
    if (busy) return;
    busy = true;
    failed = false;
    notifyListeners();
    try {
      await load();
      await action();
      await reload();
    } catch (_) {
      failed = true;
    } finally {
      busy = false;
      notifyListeners();
    }
  }

  bool get enabled => mode != 'off' && !mode.startsWith('off:');
  bool get zero => mode.contains('zero-');
  String get dnsSelection => switch (mode.replaceFirst('off:', '')) {
    'connections' || 'none' || 'off' => 'none',
    'zero-both' || 'zero-dns' => 'zero',
    _ => 'nxdomain',
  };
  bool get reject => mode.endsWith('both') || mode.endsWith('connections');
  Future<void> settings({
    bool? enable,
    bool? dnsEnabled,
    bool? zeroIp,
    bool? rejectConnections,
  }) {
    final prefix = (enable ?? enabled) ? '' : 'off:';
    final dns = dnsEnabled ?? dnsSelection != 'none';
    final connections = rejectConnections ?? reject;
    final layer = switch ((dns, connections, zeroIp ?? zero)) {
      (true, true, true) => 'zero-both',
      (true, false, true) => 'zero-dns',
      (true, true, false) => 'both',
      (true, false, false) => 'dns',
      (false, true, _) => 'connections',
      (false, false, _) => 'off',
    };
    final setting = !dns && !connections
        ? (enable == true ? 'none' : 'off')
        : '$prefix$layer';
    return _save(sources, setting);
  }

  Future<void> reorder(List<AdSource> ordered) async {
    if (ordered.length != sources.length ||
        !sources.toSet().containsAll(ordered)) {
      throw StateError('Sources changed');
    }
    await _save(List.of(ordered), mode);
  }

  Future<void> edit(
    AdSource source,
    String name, {
    String? url,
    String? content,
    required int minutes,
    required bool automatic,
  }) async {
    final list = [...sources];
    final index = list.indexOf(source);
    if (index < 0) throw StateError('Source changed');
    final changed = url != source.url;
    if (changed &&
        (url == null ||
            list.any((s) => s.url == url) ||
            Uri.parse(url).scheme != 'https')) {
      throw const FormatException();
    }
    final bytes = content != null
        ? utf8.encode(content)
        : changed
        ? (await request.getFileResponseForUrl(url!)).data!
        : null;
    final text = bytes == null
        ? source.text
        : await Isolate.run(() => validateAdRules(bytes));
    list[index] = (
      name: adSourceName(text, source.filename, label: name, url: url),
      label: name.trim().isEmpty ? null : name.trim(),
      filename: source.filename,
      minutes: minutes,
      automatic: automatic,
      url: url,
      enabled: source.enabled,
      text: text,
      updated: bytes == null
          ? source.updated
          : DateTime.now().millisecondsSinceEpoch,
    );
    await _save(list, mode);
  }

  Future<void> remove(AdSource s) => _save([...sources]..remove(s), mode);
  Future<void> toggle(AdSource s) => _save([
    for (final i in sources)
      if (i == s)
        (
          name: s.name,
          label: s.label,
          filename: s.filename,
          minutes: s.minutes,
          automatic: s.automatic,
          url: s.url,
          updated: s.updated,
          enabled: !s.enabled,
          text: s.text,
        )
      else
        i,
  ], mode);
  Future<void> add(
    String name,
    List<int> bytes, {
    String? url,
    String? label,
  }) async {
    final text = await Isolate.run(() => validateAdRules(bytes));
    final list = [...sources];
    final index = url == null ? -1 : list.indexWhere((s) => s.url == url);
    final chosen = label != null && label.trim().isNotEmpty
        ? label.trim()
        : index < 0
        ? null
        : list[index].label;
    final entry = (
      name: adSourceName(text, name, url: url, label: chosen),
      label: chosen,
      filename: name,
      minutes: index < 0 ? 1440 : list[index].minutes,
      automatic: index < 0 ? url != null : list[index].automatic,
      url: url,
      updated: DateTime.now().millisecondsSinceEpoch,
      enabled: index < 0 || list[index].enabled,
      text: text,
    );
    if (index < 0) {
      list.add(entry);
    } else {
      list[index] = entry;
    }
    await _save(list, mode);
  }

  Future<void> fetch(String url) => subscribe(url);
  Future<void> subscribe(String url, {String? label}) async {
    final uri = Uri.parse(url);
    if (uri.scheme != 'https' || uri.host.isEmpty || uri.userInfo.isNotEmpty) {
      throw const FormatException();
    }
    try {
      final result = await request.getFileResponseForUrl(url);
      await add(uri.host, result.data!, url: url, label: label);
      errors.remove(url);
    } catch (_) {
      errors.add(url);
      rethrow;
    }
  }

  Future<void> autoUpdate(Future<void> Function() reload) async {
    try {
      await load();
      if (!enabled || busy) return;
      final now = DateTime.now().millisecondsSinceEpoch;
      final due = sources.where((s) {
        final minutes = s.minutes;
        return s.enabled &&
            s.automatic &&
            s.url != null &&
            minutes > 0 &&
            now - s.updated >= minutes * 60000;
      }).toList();
      if (due.isEmpty) return;
      await run(() async {
        for (final source in due) {
          try {
            await fetch(source.url!);
          } catch (_) {
            failed = true;
          }
        }
      }, reload);
    } catch (_) {
      failed = true;
    }
  }
}

final adSubscriptions = AdSubscriptions();

int countAdRules(String text) {
  final seen = <String>{};
  final host = RegExp(
    r'^(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$',
  );
  final words = RegExp(r'\s+');
  for (final line in const LineSplitter().convert(text)) {
    var rule = line.trim().toLowerCase();
    if (rule.isEmpty || rule.startsWith('!') || rule.startsWith('#')) continue;
    final allow = rule.startsWith('@@');
    if (allow) rule = rule.substring(2);
    final suffix = rule.startsWith('||') && rule.endsWith('^');
    if (suffix) {
      rule = rule.substring(2, rule.length - 1);
    } else {
      final parts = rule.split(words);
      final offset = const {'0.0.0.0', '127.0.0.1', '::'}.contains(parts.first)
          ? 1
          : 0;
      if (parts.length <= offset ||
          (parts.length > offset + 1 && !parts[offset + 1].startsWith('#'))) {
        continue;
      }
      rule = parts[offset];
    }
    if (rule.endsWith('.')) rule = rule.substring(0, rule.length - 1);
    if (rule.length <= 253 &&
        host.hasMatch(rule) &&
        InternetAddress.tryParse(rule) == null) {
      seen.add('$allow:$suffix:$rule');
    }
  }
  return seen.length;
}

int countAdRuleLines(String text) => const LineSplitter().convert(text).where((
  line,
) {
  final value = line.trim();
  return value.isNotEmpty && !value.startsWith('!') && !value.startsWith('#');
}).length;
