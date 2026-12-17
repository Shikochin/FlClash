import 'dart:async';

import 'package:fl_clash/common/common.dart';
import 'package:fl_clash/plugins/app.dart';
import 'package:flutter/widgets.dart';
import 'package:prism_ui/prism_ui.dart' show BannerLevel;

Future<bool>? _pendingAuthorization;

Future<bool> authorizeEbpf(BuildContext context) {
  final pending = _pendingAuthorization;
  if (pending != null) return pending;
  final future = _authorize(context);
  _pendingAuthorization = future;
  return future.whenComplete(() {
    if (identical(_pendingAuthorization, future)) {
      _pendingAuthorization = null;
    }
  });
}

Future<bool> _authorize(BuildContext context) async {
  final app = App();
  final status = await app.ebpfPermission();
  if (!context.mounted) return false;
  if (status.granted) return true;
  final localizations = context.appLocalizations;
  final proceed = await dialogs.showMessage(
    context: context,
    title: localizations.ebpfPermissionTitle,
    message: TextSpan(text: localizations.ebpfPermissionBody),
    cancelText: localizations.cancel,
    confirmText: localizations.ebpfContinue,
  );
  if (!context.mounted || proceed != true) return false;
  final granted = await app.requestEbpfPermission();
  if (!context.mounted) return granted;
  if (!granted) {
    dialogs.showBanner(localizations.ebpfDenied, level: BannerLevel.error);
  }
  return granted;
}
