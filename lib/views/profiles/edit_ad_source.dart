part of 'edit.dart';

Future<void> showEditAdSource(BuildContext context, AdSource source) =>
    showExtend<void>(
      context,
      builder: (context) => SheetProvider.of(context)!.copyWith(
        onClose: () => Navigator.maybePop(context),
        child: _EditAdSource(source: source),
      ),
    );

class _EditAdSource extends ConsumerStatefulWidget {
  const _EditAdSource({required this.source});
  final AdSource source;
  @override
  ConsumerState<_EditAdSource> createState() => _EditAdSourceState();
}

class _EditAdSourceState extends ConsumerState<_EditAdSource> {
  late final _labelController = TextEditingController(text: widget.source.name);
  late final _urlController = TextEditingController(text: widget.source.url);
  late bool _autoUpdate = widget.source.automatic;
  late final _autoUpdateDurationController = TextEditingController(
    text: widget.source.minutes.toString(),
  );
  late final _fileInfoNotifier = ValueNotifier<FileInfo?>(
    FileInfo(
      size: utf8.encode(widget.source.text).length,
      lastModified: widget.source.updated > 0
          ? DateTime.fromMillisecondsSinceEpoch(widget.source.updated)
          : null,
    ),
  );
  Uint8List? _fileData;
  bool _attempted = false;
  bool _saving = false;
  String? _error;

  ({_ProfileField field, String message})? _issue(
    AppLocalizations appLocalizations,
  ) {
    if (widget.source.url == null) {
      return null;
    }
    final url = _urlController.text.trim();
    if (url.isEmpty) {
      return (
        field: _ProfileField.url,
        message: appLocalizations.profileUrlNullValidationDesc,
      );
    }
    final uri = Uri.tryParse(url);
    if (uri == null ||
        uri.host.isEmpty ||
        uri.scheme != 'https' ||
        uri.userInfo.isNotEmpty ||
        adSubscriptions.sources.any(
          (s) => s != widget.source && s.url == url,
        )) {
      return (
        field: _ProfileField.url,
        message: appLocalizations.profileUrlInvalidValidationDesc,
      );
    }
    if (!_autoUpdate) {
      return null;
    }
    final interval = _autoUpdateDurationController.text;
    if (interval.isEmpty) {
      return (
        field: _ProfileField.autoUpdateInterval,
        message: appLocalizations.profileAutoUpdateIntervalNullValidationDesc,
      );
    }
    if ((int.tryParse(interval) ?? 0) <= 0) {
      return (
        field: _ProfileField.autoUpdateInterval,
        message:
            appLocalizations.profileAutoUpdateIntervalInvalidValidationDesc,
      );
    }
    return null;
  }

  void _handleChanged(String _) {
    if (_attempted) {
      setState(() {});
    }
  }

  Future<void> _handleConfirm({bool ask = false}) async {
    if (_saving) return;
    setState(() => _saving = true);
    try {
      if (ask) {
        final l = context.appLocalizations;
        final answer = await dialogs.showMessage(
          title: l.tip,
          message: TextSpan(text: l.fileIsUpdate),
          cancelText: l.no,
        );
        if (!mounted || answer == null) return;
        if (!answer) {
          _close();
          return;
        }
      }
      await _save();
    } finally {
      if (mounted) setState(() => _saving = false);
    }
  }

  Future<void> _save() async {
    final l = context.appLocalizations;
    if (_issue(l) != null) {
      setState(() => _attempted = true);
      return;
    }
    final source = widget.source;
    final url = source.url == null ? null : _urlController.text.trim();
    final name = _labelController.text.trim();
    final label = name == source.name ? source.label ?? '' : name;
    final interval =
        int.tryParse(_autoUpdateDurationController.text) ?? source.minutes;
    final store = adSubscriptions;
    if (store.busy) return;
    final api = ref.read(coreHandlerProvider).api;
    await store.run(
      () async {
        await store.edit(
          source,
          label,
          url: url,
          minutes: interval > 0 ? interval : source.minutes,
          automatic: _autoUpdate,
          content: _fileData == null ? null : utf8.decode(_fileData!),
        );
      },
      () async {
        await api.adFilter(reload: true);
      },
    );
    if (!mounted) return;
    if (store.failed) {
      setState(() => _error = l.adError);
      return;
    }
    _close();
  }

  void _close() {
    final route = ModalRoute.of(context)!;
    if (route.isCurrent) {
      Navigator.of(context).pop();
    } else if (route.isActive) {
      Navigator.of(context).removeRoute(route);
    }
  }

  void _setAutoUpdate(bool value) {
    if (_autoUpdate == value) return;
    setState(() {
      _autoUpdate = value;
    });
  }

  Future<void> _editProfileFile() async {
    if (_saving) return;
    final title = widget.source.name;
    final editorPage = EditorPage(
      title: title,
      language: Language.text,
      content: _fileData == null
          ? widget.source.text
          : utf8.decode(_fileData!, allowMalformed: true),
      onSave: (_, content) async => EditorSaved(await content.readBytes()),
      confirmSave: () => dialogs.showMessage(
        title: title,
        message: TextSpan(text: currentAppLocalizations.hasCacheChange),
        cancelText: currentAppLocalizations.no,
      ),
    );
    final data = await BaseNavigator.push<Uint8List>(context, editorPage);
    if (data != null) _setFileData(data);
  }

  Future<void> _uploadProfileFile() async {
    if (_saving) return;
    final platformFile = await globalState.safeRun(picker.pickerFile);
    if (platformFile == null) return;
    _setFileData(await platformFile.readBytes());
  }

  void _setFileData(Uint8List data) {
    if (!mounted) return;
    setState(() {
      _fileData = data;
    });
    _fileInfoNotifier.value = _fileInfoNotifier.value?.copyWith(
      size: data.length,
      lastModified: DateTime.now(),
    );
  }

  @override
  void dispose() {
    _labelController.dispose();
    _urlController.dispose();

    _fileInfoNotifier.dispose();
    _autoUpdateDurationController.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final appLocalizations = context.appLocalizations;
    final isUrl = widget.source.url != null;
    final issue = _attempted ? _issue(appLocalizations) : null;
    final sections = [
      generateSection(
        items: [
          _ProfileNameField(
            controller: _labelController,
            invalid: issue?.field == _ProfileField.label,
            onChanged: _handleChanged,
          ),
          if (isUrl)
            _ProfileUrlField(
              controller: _urlController,
              invalid: issue?.field == _ProfileField.url,
              onChanged: _handleChanged,
            ),
        ],
      ),
      if (isUrl)
        generateSection(
          items: [
            FormRow(
              title: appLocalizations.autoUpdate,
              onPressed: () => _setAutoUpdate(!_autoUpdate),
              trailing: Switch(value: _autoUpdate, onChanged: _setAutoUpdate),
            ),
            if (_autoUpdate)
              _AutoUpdateIntervalField(
                controller: _autoUpdateDurationController,
                invalid: issue?.field == _ProfileField.autoUpdateInterval,
                onChanged: _handleChanged,
              ),
          ],
        ),
      generateSection(
        items: [
          _ProfileFileItem(
            fileInfoNotifier: _fileInfoNotifier,
            onEdit: _editProfileFile,
            onUpload: _uploadProfileFile,
          ),
        ],
      ),
    ];
    final page = FocusTraversalGroup(
      policy: PageTraversalPolicy(),
      child: PageFocusScope(
        child: PopGuard(
          onPop: _fileData == null && !_saving
              ? null
              : (_) {
                  unawaited(_handleConfirm(ask: true));
                  return false;
                },
          child: Scaffold(
            title: appLocalizations.edit,
            confirmationAction: IconButtonData(
              glyph: AppGlyphs.check,
              onPressed: _saving ? null : _handleConfirm,
              tooltip: appLocalizations.save,
            ),
            body: Builder(
              builder: (context) => ListView(
                padding: context.listInsets.page().copyWith(
                  top: context.sectionsTopPadding,
                  bottom: context.bottomInset + 16,
                ),
                children: [
                  ErrorBanner(message: issue?.message ?? _error),
                  ...sections,
                ],
              ),
            ),
          ),
        ),
      ),
    );
    return ExcludeFocus(
      excluding: _saving,
      child: AbsorbPointer(absorbing: _saving, child: page),
    );
  }
}
