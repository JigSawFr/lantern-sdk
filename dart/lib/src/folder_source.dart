// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// A static library in a folder (SPEC.md § 21), read with `dart:io`.
library;

import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'error.dart';
import 'limits.dart' show clip;
import 'static_library.dart';
import 'transport.dart' show readBody;

/// A static library in a folder: a storage the device reads, with no server.
/// A link leading out of the folder is refused.
final class FolderSource implements StaticSource {
  /// The folder, with its links resolved.
  final String root;

  FolderSource._(this.root);

  /// The library whose root is the folder [root].
  ///
  /// Throws a [TransportException] when the folder cannot be read.
  factory FolderSource(String root) {
    try {
      return FolderSource._(Directory(root).resolveSymbolicLinksSync());
    } on FileSystemException catch (error) {
      throw TransportException('$root: ${error.message}');
    }
  }

  @override
  String describe() => root;

  @override
  bool get ranges => true;

  /// The file, when it is there and below the root.
  Future<File?> _locate(String rel) async {
    if (!relativeOk(rel)) {
      throw DocumentException(
        '${clip(rel, 80)} is not a path below the root',
        'path',
      );
    }
    final path =
        '$root${Platform.pathSeparator}'
        '${rel.replaceAll('/', Platform.pathSeparator)}';
    final String resolved;
    try {
      if (await FileSystemEntity.type(path) != FileSystemEntityType.file) {
        return null;
      }
      resolved = await File(path).resolveSymbolicLinks();
    } on FileSystemException catch (error) {
      if (!await File(path).exists()) {
        return null;
      }
      throw TransportException('${clip(rel, 80)}: ${error.message}');
    }
    if (!resolved.startsWith('$root${Platform.pathSeparator}')) {
      throw DocumentException(
        '${clip(rel, 80)} is not a path below the root',
        'path',
      );
    }
    return File(resolved);
  }

  @override
  Future<Uint8List?> read(String rel, int limit) async {
    final file = await _locate(rel);
    return file == null ? null : readBody(file.openRead(), limit, rel);
  }

  @override
  Future<Stream<List<int>>?> open(String rel) async =>
      (await _locate(rel))?.openRead();

  @override
  Future<Uint8List?> range(String rel, int start, int end) async {
    final file = await _locate(rel);
    if (file == null) {
      return null;
    }
    if (start < 0 || end < start) {
      throw DocumentException('a range that ends before it starts', rel);
    }
    final length = end - start + 1;
    final handle = await file.open();
    try {
      if (end >= await handle.length()) {
        throw DocumentException(
          '${clip(rel, 80)}: $length bytes from $start, beyond the file',
        );
      }
      await handle.setPosition(start);
      final data = await handle.read(length);
      if (data.length != length) {
        throw DocumentException(
          '${clip(rel, 80)}: $length bytes from $start, ${data.length} read',
        );
      }
      return data;
    } on FileSystemException catch (error) {
      throw TransportException('${clip(rel, 80)}: ${error.message}');
    } finally {
      await handle.close();
    }
  }
}
