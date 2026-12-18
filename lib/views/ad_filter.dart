import 'dart:async';
import 'dart:convert';
import 'package:fl_clash/common/ad_filter.dart';
import 'package:fl_clash/common/common.dart';
import 'package:fl_clash/features/form/form.dart';
import 'package:fl_clash/providers/providers.dart';
import 'package:fl_clash/pages/editor.dart';
import 'profiles/edit.dart' show showEditAdSource;
import 'package:fl_clash/state.dart';
import 'package:fl_clash/enum/enum.dart';
import 'package:fl_clash/ui/icons/icons.dart';
import 'package:fl_clash/widgets/widgets.dart';
import 'package:fl_clash/views/dashboard/style.dart';
import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

class AdFilterView extends ConsumerStatefulWidget {
  const AdFilterView({super.key});
  @override
  ConsumerState<AdFilterView> createState() => _AdFilterState();
}

class _AdFilterState extends ConsumerState<AdFilterView> {
  final store = adSubscriptions;
  Map<String, dynamic>? stats;
  List<dynamic>? historyEvents;
  Timer? timer;
  int seq = 0;
  @override
  void initState() {
    super.initState();
    unawaited(
      store.load().then((_) => _read(reload: true)).catchError((Object _) {
        if (mounted) setState(() => store.failed = true);
      }),
    );
    timer = Timer.periodic(const Duration(seconds: 3), (_) {
      if (!store.busy && ModalRoute.of(context)?.isCurrent != false) {
        unawaited(_read());
      }
    });
  }

  @override
  void dispose() {
    timer?.cancel();
    super.dispose();
  }

  Future<void> _read({bool reload = false, bool reset = false}) async {
    if (!mounted) return;
    final current = ++seq;
    Map<String, dynamic>? next;
    try {
      next = await ref
          .read(coreHandlerProvider)
          .api
          .adFilter(reload: reload, reset: reset, details: true);
    } catch (_) {
      next = null;
    }
    if (mounted && current == seq) {
      setState(() {
        stats = next;
        if (next != null) historyEvents = next['events'] as List?;
      });
    }
  }

  void _change(Future<void> Function() action) {
    unawaited(store.run(action, () => _read(reload: true)));
  }

  List<Widget> _summary(BuildContext context, Map<String, dynamic> data) {
    final l = context.appLocalizations;
    final dns = data['dns'] as int;
    final connections = data['connections'] as int;
    final total = dns + connections;
    final primary = DashboardColors.of(context).series2;
    final blocked = context.colorScheme.error;
    final series = (data['blockedHistory'] as List)
        .cast<num>()
        .map((n) => n.toDouble())
        .toList();
    final maximum = series.fold<double>(0, (a, b) => a > b ? a : b);
    final scale = maximum > 0 ? (maximum * 0.001).toDouble() : 1.0;
    return [
      Card(
        shape: AppShape.all(AppCorner.listGroup),
        padding: LargeCardInsets.narrow,
        onPressed: () => pushNestedPage<void>(
          context,
          _BlockHistory(initialEvents: historyEvents),
        ),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Row(children: [Text(l.adTrend, style: context.listCaptionStyle)]),
            const SizedBox(height: 12),
            Row(
              spacing: 16,
              crossAxisAlignment: CrossAxisAlignment.center,
              children: [
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        '$total',
                        maxLines: 1,
                        style: AppTextStyle.largeTitle
                            .of(context, emphasized: true)
                            .toTabular,
                      ),
                      const SizedBox(height: 2),
                      Text(
                        l.adBlocked,
                        style: AppTextStyle.footnote
                            .of(context)
                            .copyWith(
                              color: context.colorScheme.onSurfaceVariant,
                            ),
                      ),
                    ],
                  ),
                ),
                SizedBox(
                  width: 112,
                  height: 48,
                  child: LineChart.monotone(
                    key: ValueKey(Object.hashAll(series)),
                    values: series,
                    revision: 0,
                    capacity: series.length,
                    minScale: scale,
                    color: blocked,
                  ),
                ),
              ],
            ),
            const SizedBox(height: 12),
            Row(
              spacing: 10,
              children: [
                Expanded(
                  child: FigureCard(
                    dot: blocked,
                    label: switch (store.dnsSelection) {
                      'none' => l.none,
                      'zero' => 'Zero IP',
                      _ => 'NXDOMAIN',
                    },
                    figure: '$dns',
                  ),
                ),
                Expanded(
                  child: FigureCard(
                    dot: primary,
                    label: store.reject ? 'REJECT' : l.none,
                    figure: '$connections',
                  ),
                ),
              ],
            ),
          ],
        ),
      ),
    ];
  }

  @override
  Widget build(BuildContext context) {
    final l = context.appLocalizations;
    return ListenableBuilder(
      listenable: store,
      builder: (context, _) {
        final data = stats;
        return Scaffold(
          title: l.adFilter,
          body: AbsorbPointer(
            absorbing: store.busy,
            child: ListView(
              padding: context.listInsets.page(
                top: context.contentTopPadding,
                bottom: 20 + context.bottomInset,
              ),
              children: [
                generateSection(
                  title: l.statistics,
                  atTop: true,
                  items: [
                    if (data == null)
                      ListItem(title: Text(l.adOffline))
                    else
                      ..._summary(context, data),
                  ],
                ),
                generateSection(
                  title: l.adConfiguration,
                  items: [
                    ListItem(
                      title: Text(l.adMasterSwitch),
                      trailing: Switch(
                        value: store.enabled,
                        onChanged: (v) =>
                            _change(() => store.settings(enable: v)),
                      ),
                    ),
                    ListItem<String>.options(
                      title: const Text('DNS'),
                      options: const ['none', 'zero', 'nxdomain'],
                      value: store.dnsSelection,
                      textBuilder: (v) => switch (v) {
                        'none' => l.none,
                        'zero' => 'Zero IP',
                        _ => 'NXDOMAIN',
                      },
                      onChanged: (v) => _change(
                        () => store.settings(
                          dnsEnabled: v != 'none',
                          zeroIp: v == 'zero',
                        ),
                      ),
                    ),
                    ListItem<bool>.options(
                      title: Text(l.connections),
                      options: const [false, true],
                      value: store.reject,
                      textBuilder: (v) => v ? 'REJECT' : l.none,
                      onChanged: (v) =>
                          _change(() => store.settings(rejectConnections: v)),
                    ),
                    ListItem.open(
                      title: Text(l.ruleProviders),
                      subtitle: Text(
                        '${l.enabled}  ${store.sources.where((s) => s.enabled).length} / ${store.sources.length}',
                      ),
                      widget: const _FilterSources(),
                    ),
                  ],
                  footer: l.adHelp,
                ),
              ],
            ),
          ),
        );
      },
    );
  }
}

class _FilterSources extends ConsumerStatefulWidget {
  const _FilterSources();
  @override
  ConsumerState<_FilterSources> createState() => _FilterSourcesState();
}

class _FilterSourcesState extends ConsumerState<_FilterSources> {
  final store = adSubscriptions;
  void _change(Future<void> Function() action) {
    final api = ref.read(coreHandlerProvider).api;
    unawaited(
      store.run(action, () async {
        await api.adFilter(reload: true);
      }),
    );
  }

  Future<void> _subscribe() async {
    final l = context.appLocalizations;
    final result = await showNamedUrlsForm(
      context,
      title: l.adAppend,
      urlLabel: l.link,
      batchTip: l.batchLinkInputTip,
      existingUrls: {
        for (final s in store.sources)
          if (s.url != null) s.url!,
      },
      urlValidator: (v) {
        final uri = Uri.tryParse(v?.trim() ?? '');
        return uri != null &&
                uri.scheme == 'https' &&
                uri.host.isNotEmpty &&
                uri.userInfo.isEmpty
            ? null
            : l.invalidLinkTip;
      },
    );
    if (!mounted) return;
    switch (result) {
      case null:
        return;
      case NamedUrl(:final url, :final label):
        _change(() => store.subscribe(url.trim(), label: label));
      case UrlBatch(:final urls):
        _refresh(urls);
    }
  }

  void _refresh(Iterable<String> urls) {
    final pending = urls.toSet();
    _change(() async {
      for (final url in pending) {
        try {
          await store.fetch(url);
        } catch (_) {
          store.failed = true;
        }
      }
    });
  }

  Future<void> _remove(AdSource source) async {
    final l = context.appLocalizations;
    if (await dialogs.showMessage(
              title: l.tip,
              destructive: true,
              message: TextSpan(text: l.deleteTip(source.name)),
              confirmText: l.delete,
            ) ==
            true &&
        mounted) {
      _change(() => store.remove(source));
    }
  }

  Widget _menu(Widget Function(PopupOpen) builder) {
    final l = context.appLocalizations;
    return PopupAnchor(
      targetBuilder: builder,
      popupBuilder: (_) => PopupMenu(
        items: [
          PopupMenuItem(
            glyph: AppGlyphs.importFile,
            label: l.file,
            onPressed: () => _change(() async {
              final file = await picker.pickerFile();
              if (file != null) {
                await store.add(file.name, await file.readBytes());
              }
            }),
          ),
          PopupMenuItem(
            glyph: AppGlyphs.cloudDownload,
            label: l.link,
            onPressed: _subscribe,
          ),
          PopupMenuItem(
            glyph: AppGlyphs.paste,
            label: l.adClipboard,
            onPressed: () => _change(() async {
              final text =
                  (await Clipboard.getData(
                    Clipboard.kTextPlain,
                  ))?.text?.trim() ??
                  '';
              if (text.startsWith('https://') && !text.contains('\n')) {
                await store.fetch(text);
              } else {
                await store.add(l.adClipboard, utf8.encode(text));
              }
            }),
          ),
        ],
      ),
    );
  }

  bool _reportedFailure = false;
  bool _failureBannerQueued = false;
  Future<void> _edit(AdSource s) => showEditAdSource(context, s);
  Future<void> _export(AdSource s) async {
    final name = s.name.replaceAll(RegExp(r'[/\:*?"<>|]'), '_');
    final done = await globalState.safeRun<bool>(
      () async =>
          await picker.saveFile(
            name.endsWith('.txt') ? name : '$name.txt',
            utf8.encode(s.text),
          ) !=
          null,
      title: context.appLocalizations.tip,
    );
    if (done == true && mounted) {
      dialogs.showBanner(
        context.appLocalizations.exportSuccess,
        level: BannerLevel.success,
      );
    }
  }

  Widget _card(AdSource s) {
    final l = context.appLocalizations;
    final url = s.url;
    final counts = store.ruleCounts(s.text);
    List<PopupMenuItem> actions() => [
      PopupMenuItem(
        glyph: AppGlyphs.edit,
        label: l.edit,
        onPressed: () => _edit(s),
      ),
      if (url != null)
        PopupMenuItem(
          glyph: AppGlyphs.sync,
          label: l.sync,
          onPressed: () => _change(() => store.fetch(url)),
        ),
      PopupMenuItem(
        glyph: AppGlyphs.moreCircle,
        label: l.more,
        subItems: [
          PopupMenuItem(
            glyph: AppGlyphs.eye,
            label: l.runtimeConfig,
            onPressed: () => pushNestedPage<void>(
              context,
              EditorPage(
                title: s.name,
                language: Language.text,
                content: s.text,
                readOnly: true,
              ),
            ),
          ),
          if (url != null)
            PopupMenuItem(
              glyph: AppGlyphs.copy,
              label: l.copyLink,
              onPressed: () async {
                await Clipboard.setData(ClipboardData(text: url));
                if (mounted) {
                  dialogs.showBanner(l.copySuccess, level: BannerLevel.success);
                }
              },
            ),
          PopupMenuItem(
            glyph: AppGlyphs.export,
            label: l.exportFile,
            onPressed: () => _export(s),
          ),
        ],
      ),
      PopupMenuItem(
        danger: true,
        glyph: AppGlyphs.delete,
        label: l.delete,
        onPressed: () => _remove(s),
      ),
    ];
    return ContextMenuRegion(
      menuBuilder: (_) => actions(),
      child: Card(
        enterActionsOnRight: true,
        radius: AppCorner.xl,
        isSelected: s.enabled,
        onPressed: () => _change(() => store.toggle(s)),
        child: ListItem(
          minTileHeight: listRowExtent(
            titleHeight: globalState.measure.textHeight(AppTextStyle.headline),
            subtitleHeight: globalState.measure.textHeight(
              AppTextStyle.footnote,
            ),
          ),
          title: ChipTitle(
            title: s.name,
            style: AppTextStyle.headline.of(context),
          ),
          subtitle: FutureBuilder<(int, int)>(
            key: ObjectKey(s.text),
            future: counts,
            builder: (_, snap) {
              final counts = snap.data;
              return Text(
                counts == null ? '…' : l.adParsedRules(counts.$1, counts.$2),
                style: AppTextStyle.footnote.of(context).toLighter,
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
              );
            },
          ),
          trailing: Row(
            mainAxisSize: MainAxisSize.min,
            spacing: 8,
            children: [
              if (url != null)
                LastUpdateTimeText(
                  lastUpdateDate: DateTime.fromMillisecondsSinceEpoch(
                    s.updated,
                  ),
                  style: AppTextStyle.footnote.of(context).toLighter,
                  compact: true,
                ),
              if (s.enabled) const SelectionBadge(size: 24),
            ],
          ),
        ),
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final l = context.appLocalizations;
    return ListenableBuilder(
      listenable: store,
      builder: (context, _) {
        if (store.failed || store.errors.isNotEmpty) {
          if (!_reportedFailure && !_failureBannerQueued) {
            _failureBannerQueued = true;
            WidgetsBinding.instance.addPostFrameCallback((_) {
              _failureBannerQueued = false;
              if (!mounted || _reportedFailure) return;
              _reportedFailure = true;
              dialogs.showBanner(l.adError, level: BannerLevel.error);
            });
          }
        } else {
          _reportedFailure = false;
        }
        final spacing = cardSpacingOf(context, ref.watch(viewModeProvider));
        final urls = store.sources
            .where((s) => s.enabled)
            .map((s) => s.url)
            .whereType<String>();
        return Scaffold(
          title: l.ruleProviders,
          isLoading: store.busy,
          iconActions: [
            if (urls.isNotEmpty)
              IconButtonData(
                glyph: AppGlyphs.sync,
                tooltip: l.update,
                onPressed: () => _refresh(urls),
              ),
            if (store.sources.isNotEmpty)
              IconButtonData(
                glyph: AppGlyphs.sort,
                tooltip: l.profilesSort,
                onPressed: () => showNestedSheet(
                  context,
                  builder: (_) => _SourceSort(
                    items: store.sources,
                    save: (items) => _change(() => store.reorder(items)),
                  ),
                ),
              ),
          ],
          actions: [
            _menu(
              (open) => IconButton(
                tooltip: l.add,
                onPressed: open,
                icon: const GlyphIcon(AppGlyphs.addCircle),
              ),
            ),
          ],
          body: store.sources.isEmpty
              ? NullStatus(
                  label: l.nullTip(l.ruleProviders),
                  illustration: NullStatusIllustration.profile,
                )
              : PrismListView(
                  padding: context.listInsets.page(
                    top: context.contentTopPadding,
                    bottom: 16 + context.bottomInset,
                  ),
                  itemCount: store.sources.length,
                  gap: spacing,
                  itemBuilder: (_, i) => _card(store.sources[i]),
                ),
        );
      },
    );
  }
}

class _SourceSort extends StatefulWidget {
  const _SourceSort({required this.items, required this.save});
  final List<AdSource> items;
  final ValueChanged<List<AdSource>> save;
  @override
  State<_SourceSort> createState() => _SourceSortState();
}

class _SourceSortState extends State<_SourceSort> {
  late List<AdSource> profiles = List.of(widget.items);
  void _handleSave() {
    Navigator.of(context).pop();
    widget.save(profiles);
  }

  Widget _buildItem(int index) {
    final position = ItemPosition.get(index, profiles.length);
    final profile = profiles[index];
    return ReorderDragStartListener(
      key: ObjectKey(profile),
      index: index,
      child: ItemPositionProvider(
        position: position,
        child: DecorationListItem(
          contentPadding: EdgeInsetsDirectional.only(
            start: context.listInsets.leading,
          ),
          trailing: SortHandle(index: index),
          title: Text(profile.name),
        ),
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final appLocalizations = context.appLocalizations;
    return Scaffold(
      confirmationAction: IconButtonData(
        glyph: AppGlyphs.check,
        onPressed: _handleSave,
        tooltip: context.appLocalizations.save,
      ),
      body: PrismReorderableListView(
        padding: context.listInsets.page(
          top: context.contentTopPadding,
          bottom: 32 + context.bottomInset,
        ),
        proxyDecorator: (child, index, animation) {
          return commonProxyDecorator(_buildItem(index), index, animation);
        },
        onReorderItem: (oldIndex, newIndex) {
          setState(() {
            profiles = profiles.copyAndReorder(oldIndex, newIndex);
          });
        },
        itemBuilder: (_, index) {
          return _buildItem(index);
        },
        itemCount: profiles.length,
      ),
      title: appLocalizations.profilesSort,
    );
  }
}

class _BlockHistory extends ConsumerStatefulWidget {
  const _BlockHistory({this.initialEvents});

  final List<dynamic>? initialEvents;

  @override
  ConsumerState<_BlockHistory> createState() => _BlockHistoryState();
}

class _BlockHistoryState extends ConsumerState<_BlockHistory> {
  Timer? timer;
  List<dynamic>? events;
  late final ScrollController _controller;
  bool offline = false;
  bool loading = false;

  @override
  void initState() {
    super.initState();
    events = widget.initialEvents;
    _controller = sheetScrollController(context);
    if (events != null) _jumpToTopAfterLayout();
    unawaited(_refresh());
    timer = Timer.periodic(
      const Duration(seconds: 3),
      (_) => unawaited(_refresh()),
    );
  }

  Future<void> _refresh() async {
    if (loading) return;
    loading = true;
    final firstLoad = events == null;
    try {
      final data = await ref
          .read(coreHandlerProvider)
          .api
          .adFilter(details: true);
      if (mounted) {
        setState(() {
          events = data['events'] as List;
          offline = false;
        });
        if (firstLoad) _jumpToTopAfterLayout();
      }
    } catch (_) {
      if (mounted) setState(() => offline = true);
    } finally {
      loading = false;
    }
  }

  void _jumpToTopAfterLayout() {
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (_controller.hasClients) {
        _controller.jumpTo(_controller.position.maxScrollExtent);
      }
    });
  }

  @override
  void dispose() {
    timer?.cancel();
    _controller.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final l = context.appLocalizations;
    final items = events ?? const <dynamic>[];
    final groups = recordMinuteGroups(
      items,
      (event) => DateTime.fromMillisecondsSinceEpoch(
        ((event as Map)['time'] as int) * 1000,
      ),
      DateTime.now(),
    );
    final rows = GroupedMinuteRows(groups, (event) => ObjectKey(event));
    return Scaffold(
      title: l.adHistory,
      body: events == null && !offline
          ? _BlockHistorySkeleton(controller: _controller)
          : items.isEmpty
          ? NullStatus(
              label: offline ? l.adOffline : l.noData,
              illustration: NullStatusIllustration.connections,
            )
          : RecordMinuteList(
              controller: _controller,
              padding: context.listInsets.page(
                top: context.contentTopPadding,
                bottom: 20 + context.bottomInset,
              ),
              rows: rows,
              itemBuilder: (event) {
                final e = event as Map;
                return DecorationListItem(
                  title: Text(
                    e['host'] as String,
                    maxLines: 2,
                    overflow: TextOverflow.ellipsis,
                  ),
                  trailing: Text(
                    e['action'] as String,
                    style: context.listCaptionStyle,
                  ),
                );
              },
            ),
    );
  }
}

class _BlockHistorySkeleton extends StatelessWidget {
  const _BlockHistorySkeleton({required this.controller});

  final ScrollController controller;

  @override
  Widget build(BuildContext context) {
    final padding = context.listInsets.page(
      top: context.contentTopPadding,
      bottom: 20 + context.bottomInset,
    );
    return PrismListView(
      controller: controller,
      reverse: true,
      padding: padding,
      itemCount: 8,
      itemBuilder: (context, index) => ItemPositionProvider(
        position: ItemPosition.get(index, 8),
        child: const DecorationListItem(
          title: SkeletonPill(width: 176, height: 16),
          subtitle: SkeletonPill(width: 100, height: 12),
          trailing: SkeletonPill(width: 48, height: 14),
        ),
      ),
    );
  }
}
