// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

part of 'client.dart';

const List<String> _saveKinds = <String>[
  'account',
  'device',
  'bcat',
  'cache',
  'other',
];

final RegExp _slot = RegExp(r'^[A-Za-z0-9._-]{1,64}$');

/// What a backup says about itself (SPEC.md § 9.1); every field is optional.
final class SaveMeta {
  /// `account`, `device`, `bcat`, `cache` or `other`.
  final String? kind;

  /// The slot: 1 to 64 letters, digits, `.`, `_` and `-`.
  final String? slot;

  /// The version code of the game that wrote it.
  final int? gameVersionCode;

  /// The user profile it belongs to (64 bytes at most).
  final String? profile;

  /// A note (120 bytes at most).
  final String? note;

  /// A backup's metadata.
  const SaveMeta({
    this.kind,
    this.slot,
    this.gameVersionCode,
    this.profile,
    this.note,
  });

  /// Throws a [DocumentException] for a field the specification refuses.
  void check() {
    final k = kind;
    if (k != null && !_saveKinds.contains(k)) {
      throw const DocumentException(
        'kind is account, device, bcat, cache or other',
        'kind',
      );
    }
    final s = slot;
    if (s != null && !_slot.hasMatch(s)) {
      throw const DocumentException(
        'a slot is 1 to 64 letters, digits, . _ and -',
        'slot',
      );
    }
    final code = gameVersionCode;
    if (code != null && code < 0) {
      throw const DocumentException(
        'a version code is not negative',
        'game_version_code',
      );
    }
    for (final (name, value, cap) in [
      ('profile', profile, profileBytes),
      ('note', note, noteBytes),
    ]) {
      if (value != null && utf8Length(value) > cap) {
        throw DocumentException('$name is $cap bytes at most', name);
      }
    }
  }
}

/// Where a resumable upload stands (SPEC.md § 9.3).
final class UploadState {
  /// The bytes the server holds.
  final int offset;

  /// The whole upload's length.
  final int length;

  /// The size of the chunks the server wants.
  final int chunkSize;

  /// A state.
  const UploadState(this.offset, this.length, this.chunkSize);

  @override
  bool operator ==(Object other) =>
      other is UploadState &&
      other.offset == offset &&
      other.length == length &&
      other.chunkSize == chunkSize;

  @override
  int get hashCode => Object.hash(offset, length, chunkSize);
}

/// Save backups (SPEC.md § 9).
extension ClientSaves on Client {
  List<(String, String)> _savePlatform(String? platform) {
    if (platform == null && _options.platform == null) {
      throw const DocumentException(
        'a save needs a platform (SPEC.md § 4.3)',
        'platform',
      );
    }
    return Client._platformQuery(platform);
  }

  /// The account's backups, newest first per title (SPEC.md § 9.1).
  Future<Saves> saves({String? titleId, String? platform}) async {
    if (titleId != null) {
      _checkId(titleId, 'title_id');
    }
    final call = _Call('saves', '/saves')
      ..query = [
        ...Client._platformQuery(platform),
        if (titleId != null) ('title_id', titleId),
      ];
    return _document((await _send(call)).body, 'saves', Saves.fromJson);
  }

  /// A backup's archive, checked against its `size` and `sha256`; as
  /// [download].
  Future<void> saveDownload(
    Save save,
    DownloadSink sink, {
    bool resume = false,
  }) async {
    _checkId(save.titleId, 'title_id');
    _checkId(save.saveId, 'save_id');
    if (save.size < 0) {
      throw const DocumentException('a negative size', 'size');
    }
    if (_base == null) {
      await handshake();
    }
    final url =
        '${_v1('/saves/${quote(save.titleId)}/${quote(save.saveId)}')}'
        '?platform=${quote(save.platform)}';
    return download(
      url,
      sink,
      Expected(sha256: save.sha256, size: save.size),
      resume: resume,
    );
  }

  /// Removes a backup.
  Future<void> saveDelete(
    String titleId,
    String saveId, {
    String? platform,
  }) async {
    _checkId(titleId, 'title_id');
    _checkId(saveId, 'save_id');
    final call =
        _Call('save delete', '/saves/${quote(titleId)}/${quote(saveId)}')
          ..method = 'DELETE'
          ..query = _savePlatform(platform)
          ..statuses = const []
          ..emptyStatuses = const [204];
    await _send(call);
  }

  /// Sends a backup in one request (SPEC.md § 9.2): the zip as the body, with
  /// its `Content-Digest`.
  ///
  /// Throws a [DocumentException] when a field of [meta] breaks the
  /// specification; a [ProblemException] otherwise (`413` above the server's
  /// `limits.save_body`).
  Future<Save> saveUpload(
    String titleId,
    Uint8List archive, {
    SaveMeta meta = const SaveMeta(),
    String? platform,
  }) => _saveUpload(titleId, archive, meta, platform, null);

  Future<Save> _saveUpload(
    String titleId,
    Uint8List archive,
    SaveMeta meta,
    String? platform,
    String? keyId,
  ) async {
    _checkId(titleId, 'title_id');
    meta.check();
    final call = _Call('save upload', '/saves/${quote(titleId)}')
      ..method = 'POST'
      ..query = _savePlatform(platform)
      ..statuses = const [201]
      ..body = archive
      ..headers.addAll([
        ('Content-Type', 'application/zip'),
        ('Content-Digest', contentDigest(archive)),
        if (keyId != null)
          ('Lantern-Save-Encryption', '$e2eScheme; key_id=$keyId'),
        if (meta.kind != null) ('Lantern-Save-Kind', meta.kind ?? ''),
        if (meta.slot != null) ('Lantern-Save-Slot', meta.slot ?? ''),
        if (meta.gameVersionCode != null)
          ('Lantern-Game-Version', '${meta.gameVersionCode}'),
        if (meta.profile != null)
          ('Lantern-Profile', quote(meta.profile ?? '')),
        if (meta.note != null) ('Lantern-Note', quote(meta.note ?? '')),
      ]);
    return _document((await _send(call)).body, 'save upload', Save.fromJson);
  }

  /// Opens a resumable upload (SPEC.md § 9.3) for [archive].
  ///
  /// Throws a [DocumentException] when a field of [meta] breaks the
  /// specification; a [ProblemException] otherwise (`413` above the server's
  /// `limits.save_size`).
  Future<Upload> uploadStart(
    String titleId,
    Uint8List archive, {
    SaveMeta meta = const SaveMeta(),
    String? platform,
  }) => _uploadStart(
    titleId,
    archive.length,
    sha256Hex(archive),
    meta,
    platform,
    null,
  );

  Future<Upload> _uploadStart(
    String titleId,
    int size,
    String sha256,
    SaveMeta meta,
    String? platform,
    String? keyId,
  ) async {
    _checkId(titleId, 'title_id');
    meta.check();
    final request = UploadRequest(
      schema: schema,
      size: size,
      sha256: sha256,
      kind: meta.kind,
      slot: meta.slot,
      gameVersionCode: meta.gameVersionCode,
      profile: meta.profile,
      note: meta.note,
      encryption: keyId == null
          ? null
          : Encryption(scheme: e2eScheme, keyId: keyId),
    );
    final call = _Call('upload start', '/saves/${quote(titleId)}/uploads')
      ..method = 'POST'
      ..query = _savePlatform(platform)
      ..statuses = const [201]
      ..body = _json(request.toJson())
      ..jsonBody = true;
    final upload = _document(
      (await _send(call)).body,
      'upload start',
      Upload.fromJson,
    );
    // The upload's address is on the server's origin, or it is refused.
    _onOriginUrl(upload.upload, 'upload start');
    // The chunks are bounded where `chunk_size` is read: never one of the server's choosing.
    if (upload.chunkSize < 1 || upload.chunkSize > uploadChunkBytes) {
      throw const DocumentException('chunk_size', 'upload start');
    }
    return upload;
  }

  /// Where an upload stands (`HEAD`): to resume after an interruption.
  ///
  /// Throws an [UnexpectedResponseException] when the server's answer lacks
  /// `Upload-Offset`, `Upload-Length` or `Lantern-Chunk-Size`.
  Future<UploadState> uploadState(String upload) async {
    final call = _Call('upload state', '')
      ..method = 'HEAD'
      ..url = _onOriginUrl(upload, 'upload state')
      ..statuses = const []
      ..emptyStatuses = const [204];
    final reply = await _send(call);
    int number(String name) {
      final value = int.tryParse((reply.headers[name] ?? '').trim());
      if (value == null || value < 0) {
        throw UnexpectedResponseException(
          'upload state: no $name',
          reply.status,
        );
      }
      return value;
    }

    final chunkSize = number('Lantern-Chunk-Size');
    if (chunkSize < 1 || chunkSize > uploadChunkBytes) {
      throw UnexpectedResponseException(
        'upload state: a Lantern-Chunk-Size of $chunkSize',
        reply.status,
      );
    }
    return UploadState(
      number('Upload-Offset'),
      number('Upload-Length'),
      chunkSize,
    );
  }

  /// Sends one chunk at [offset]: `null` while the upload goes on (the
  /// server's new offset is [offset] plus the chunk), the save once the last
  /// chunk is in. A `409` is an offset other than the server's: ask
  /// [uploadState].
  Future<Save?> uploadChunk(String upload, int offset, Uint8List chunk) async {
    final call = _Call('upload chunk', '')
      ..method = 'PATCH'
      ..url = _onOriginUrl(upload, 'upload chunk')
      ..statuses = const [201]
      ..emptyStatuses = const [204]
      ..body = chunk
      ..headers.addAll([
        ('Upload-Offset', '$offset'),
        ('Content-Type', 'application/offset+octet-stream'),
      ]);
    final reply = await _send(call);
    if (reply.status == 201) {
      return _document(reply.body, 'upload chunk', Save.fromJson);
    }
    return null;
  }

  /// Abandons an upload.
  Future<void> uploadAbandon(String upload) async {
    final call = _Call('upload abandon', '')
      ..method = 'DELETE'
      ..url = _onOriginUrl(upload, 'upload abandon')
      ..statuses = const []
      ..emptyStatuses = const [204];
    await _send(call);
  }

  /// Sends a whole backup in chunks that survive a lost connection: opens an
  /// upload, sends from the server's offset, and asks where it stands after a
  /// conflict or a cut connection (at most [retries] times). Returns the saved
  /// entry.
  ///
  /// Throws the last error when it keeps failing, or any other error of the
  /// exchange.
  Future<Save> saveUploadResumable(
    String titleId,
    Uint8List archive, {
    SaveMeta meta = const SaveMeta(),
    String? platform,
    int retries = 3,
  }) => _saveUploadResumable(
    titleId,
    archive.length,
    sha256Hex(archive),
    (offset, max) async {
      final from = offset > archive.length ? archive.length : offset;
      final end = from + max > archive.length ? archive.length : from + max;
      return Uint8List.sublistView(archive, from, end);
    },
    meta,
    platform,
    retries,
    null,
  );

  /// The resumable upload, from a function that gives the bytes at an offset
  /// (at most `max` of them): the body is read a chunk at a time.
  Future<Save> _saveUploadResumable(
    String titleId,
    int size,
    String sha256,
    Future<Uint8List> Function(int offset, int max) body,
    SaveMeta meta,
    String? platform,
    int retries,
    String? keyId,
  ) async {
    final started = await _uploadStart(
      titleId,
      size,
      sha256,
      meta,
      platform,
      keyId,
    );
    var offset = started.offset < 0 ? 0 : started.offset;
    var failures = 0;
    while (true) {
      final chunk = await body(offset, started.chunkSize);
      try {
        final save = await uploadChunk(started.upload, offset, chunk);
        if (save != null) {
          return save;
        }
        offset += chunk.length;
      } on LanternException catch (error) {
        final retry = switch (error) {
          TransportException() => true,
          ProblemException(:final kind) => kind == ProblemKind.conflict,
          _ => throw error,
        };
        failures++;
        if (!retry || failures > retries) {
          rethrow;
        }
        offset = (await uploadState(started.upload)).offset;
      }
    }
  }
}
