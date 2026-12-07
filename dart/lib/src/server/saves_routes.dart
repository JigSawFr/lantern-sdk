// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

part of 'server.dart';

/// The routes of the families `saves` (SPEC.md § 9) and `encrypted_saves`
/// (§ 9.4): backups the account's devices send, in one request or in chunks.
/// The event `save` (§ 18.2) comes with the family `events`.

/// The first 8 bytes of an encrypted backup.
final Uint8List _saveMagic = Uint8List.fromList(utf8.encode('LTNE2E01'));

final RegExp _slot = RegExp(r'^[A-Za-z0-9._-]{1,64}$');
final RegExp _keyId = RegExp(r'^[0-9a-f]{16}$');

/// A header of UTF-8 text, percent-encoded (SPEC.md § 9.2): `null` when absent
/// or empty.
String? _textHeader(ServerRequest request, String name, int limit) {
  final raw = request.headers[name];
  if (raw == null) {
    return null;
  }
  final value = _percentDecode(raw);
  if (value == null) {
    throw ServerProblem.badRequest('$name is UTF-8, percent-encoded.');
  }
  if (limits.printable(value, limit) != value || value.contains('\n')) {
    throw ServerProblem.badRequest(
      '$name: $limit bytes at most, without control characters.',
    );
  }
  return value.isEmpty ? null : value;
}

/// A backup's first bytes (SPEC.md § 9.1, § 9.4): a zip in clear; encrypted,
/// the header of `lantern-save-e2e-1` with its key id, nothing more being read
/// of it.
void _checkArchive(Uint8List head, Encryption? encryption) {
  bool starts(List<int> prefix, [int at = 0]) {
    if (head.length < at + prefix.length) {
      return false;
    }
    for (var i = 0; i < prefix.length; i++) {
      if (head[at + i] != prefix[i]) {
        return false;
      }
    }
    return true;
  }

  if (encryption != null) {
    final id = <int>[
      for (var i = 0; i + 1 < encryption.keyId.length; i += 2)
        int.parse(encryption.keyId.substring(i, i + 2), radix: 16),
    ];
    if (!starts(_saveMagic) || !starts(id, 8)) {
      throw ServerProblem.badRequest(
        'An encrypted backup begins with LTNE2E01 and its key id '
        '(SPEC.md § 9.4).',
      );
    }
    return;
  }
  // A file's record, or the end of an empty archive (Annex A).
  if (!starts(const [0x50, 0x4b, 0x03, 0x04]) &&
      !starts(const [0x50, 0x4b, 0x05, 0x06])) {
    throw ServerProblem.badRequest('A save is a zip archive (SPEC.md § 9.1).');
  }
}

ServerProblem _digestMismatch(String detail) =>
    ServerProblem(422, 'digest_mismatch', detail, title: 'Digest mismatch');

/// A backup's fields, as they come, to check and complete.
final class _Fields {
  final String? kind;
  final String? slot;
  final int? version;
  final String? profile;
  final String? note;
  final Encryption? encryption;
  const _Fields({
    this.kind,
    this.slot,
    this.version,
    this.profile,
    this.note,
    this.encryption,
  });
}

extension _Backups on LanternServer {
  SaveOptions _savesOf() =>
      _saves ??
      (throw ServerProblem.notFound('This server does not offer it.'));

  /// Erases an account's backups and uploads (SPEC.md § 5.7, L-5.7-7).
  Future<void> _forgetSaves(String name) async {
    final saves = _saves;
    if (saves == null) {
      return;
    }
    await _savesLock.run(() async => saves.store.forget(name));
  }

  String _owner(Caller caller) =>
      caller.name ??
      (throw ServerProblem.unauthorized('Pair this device first.'));

  /// The platform a save is written for, 400 without one (L-4.3-4), and the
  /// title id in its form.
  String _saveTarget(
    ServerRequest request,
    Map<String, String> q,
    String titleId,
  ) {
    final platform = _platformOf(request, q, true) ?? '';
    if (platform == 'web' || !titleIdOk(platform, titleId)) {
      throw ServerProblem.badRequest('Not a title id of $platform.');
    }
    return platform;
  }

  /// A backup's encryption (SPEC.md § 9.4): `lantern-save-e2e-1` with a key
  /// id; 400 for another, and for any when the server keeps no encrypted
  /// backup (L-9.4-5).
  Encryption? _encryptionOf(Encryption? encryption) {
    if (encryption == null) {
      return null;
    }
    if (!_savesOf().encrypted) {
      throw ServerProblem.badRequest(
        'This server keeps no encrypted backup (SPEC.md § 9.4).',
      );
    }
    if (encryption.scheme != saveScheme || !_keyId.hasMatch(encryption.keyId)) {
      throw ServerProblem.badRequest(
        'encryption is {scheme: $saveScheme, key_id: 16 hex digits} '
        '(SPEC.md § 9.4).',
      );
    }
    return Encryption(scheme: encryption.scheme, keyId: encryption.keyId);
  }

  /// A backup's document, its fields checked (SPEC.md § 9.1, § 13); its
  /// `save_id` and `created` are given now.
  Save _backup(
    Caller caller,
    String platform,
    String titleId,
    int size,
    String sha256,
    _Fields fields,
  ) {
    final kind = fields.kind;
    if (kind != null && !saveKinds.contains(kind)) {
      throw ServerProblem.badRequest('kind is ${saveKinds.join(', ')}.');
    }
    final slot = fields.slot;
    if (slot != null && !_slot.hasMatch(slot)) {
      throw ServerProblem.badRequest(
        "slot is 1 to 64 letters, digits, '.', '_' and '-'.",
      );
    }
    final version = fields.version;
    if (version != null && version < 0) {
      throw ServerProblem.badRequest(
        'game_version_code is an integer, 0 or more.',
      );
    }
    for (final (value, limit, what) in [
      (fields.profile, limits.profileBytes, 'profile'),
      (fields.note, limits.noteBytes, 'note'),
    ]) {
      if (value != null && limits.printable(value, limit) != value) {
        throw ServerProblem.badRequest(
          '$what: $limit bytes at most, without control characters.',
        );
      }
    }
    final profile = fields.profile;
    final note = fields.note;
    return Save(
      platform: platform,
      titleId: titleId,
      saveId: _newSaveId(),
      created: formatRfc3339(_now()),
      size: size,
      sha256: sha256,
      slot: slot,
      kind: kind,
      gameVersionCode: version,
      profile: profile == null || profile.isEmpty ? null : profile,
      note: note == null || note.isEmpty ? null : note,
      device: caller.device,
      encryption: fields.encryption,
    );
  }

  String _newSaveId() =>
      's_${toBase64Url(_random(_pairingGate().auth.entropy, 9))}';

  /// A backup as a reply shows it.
  Map<String, Object?> _saveDocument(Save save) =>
      Save.fromJson(save.toJson()..['schema'] = docs.schema).toJson();

  /// A backup kept: its event (SPEC.md § 18.2).
  void _savedEvent(String owner, Save save) {
    _record('save', {
      'platform': save.platform,
      'title_id': save.titleId,
      'save_id': save.saveId,
      'created': save.created,
      if (save.device != null) 'device': save.device,
    }, EventAudience(user: owner, platform: save.platform));
  }

  /// Follows a backup that was kept: the oldest beyond `kept` per title and
  /// platform are dropped (SPEC.md § 9.1). Called under the saves' lock.
  Future<void> _prune(String owner, Save save) async {
    final saves = _savesOf();
    final all = await saves.store.saves(owner);
    final ofTitle = [
      for (final o in all)
        if (o.platform == save.platform && o.titleId == save.titleId) o,
    ];
    final excess = ofTitle.length - saves.limits.kept;
    for (var i = 0; i < excess; i++) {
      await saves.store.dropSave(owner, ofTitle[i].saveId);
    }
  }

  /// `GET <base>/v1/saves?platform=&title_id=` (SPEC.md § 9.1): the account's
  /// backups, newest first per title (L-9.1-1).
  Future<ServerReply> _saveList(ServerRequest request, Caller caller) async {
    final q = _query(request);
    final platform = _platformOf(request, q, false);
    final titleId = q['title_id'];
    if (titleId != null && !vocabulary.coreId.hasMatch(titleId)) {
      throw ServerProblem.badRequest(
        "title_id is 1 to 128 letters, digits, '.', '_' and '-'.",
      );
    }
    final owner = _owner(caller);
    final saves = _savesOf();
    final kept = await _savesLock.run(() async => saves.store.saves(owner));
    // The later kept first among those of one second
    final found = <(int, Save)>[
      for (var i = 0; i < kept.length; i++)
        if ((platform == null || kept[i].platform == platform) &&
            (titleId == null || kept[i].titleId == titleId))
          (i, kept[i]),
    ];
    found.sort((a, b) {
      var c = a.$2.platform.compareTo(b.$2.platform);
      if (c == 0) {
        c = a.$2.titleId.compareTo(b.$2.titleId);
      }
      if (c == 0) {
        c = b.$2.created.compareTo(a.$2.created);
      }
      return c != 0 ? c : b.$1.compareTo(a.$1);
    });
    return _jsonReply(
      request,
      200,
      Saves(
        schema: docs.schema,
        saves: [for (final (_, s) in found) s],
      ).toJson(),
    );
  }

  /// `POST <base>/v1/saves/{title_id}`: a save in one request (SPEC.md § 9.2).
  Future<ServerReply> _savePost(
    ServerRequest request,
    Caller caller,
    String titleId,
  ) async {
    final q = _query(request);
    final saves = _savesOf();
    final platform = _saveTarget(request, q, titleId);
    final header = request.headers['Content-Digest'];
    if (header == null) {
      throw ServerProblem.badRequest(
        'Content-Digest: sha-256=:<base64>: is required (SPEC.md § 9.2).',
      );
    }
    final announced = digestSha256(header);
    if (announced == null) {
      throw ServerProblem.badRequest(
        'Content-Digest gives no sha-256 this server reads.',
      );
    }
    int? version;
    final rawVersion = request.headers['Lantern-Game-Version']?.trim();
    if (rawVersion != null) {
      version = RegExp(r'^[0-9]+$').hasMatch(rawVersion)
          ? int.tryParse(rawVersion)
          : null;
      if (version == null) {
        throw ServerProblem.badRequest('Lantern-Game-Version is an integer.');
      }
    }
    Encryption? encryption;
    final rawEncryption = request.headers['Lantern-Save-Encryption'];
    if (rawEncryption != null) {
      final cut = rawEncryption.indexOf(';');
      final scheme = cut < 0 ? rawEncryption : rawEncryption.substring(0, cut);
      var keyId = '';
      if (cut >= 0) {
        for (final part in rawEncryption.substring(cut + 1).split(';')) {
          final eq = part.indexOf('=');
          if (eq >= 0 && part.substring(0, eq).trim() == 'key_id') {
            keyId = part.substring(eq + 1).trim();
            break;
          }
        }
      }
      encryption = _encryptionOf(
        Encryption(scheme: scheme.trim(), keyId: keyId),
      );
    }
    final kind = request.headers['Lantern-Save-Kind'];
    final slot = request.headers['Lantern-Save-Slot'];
    final fields = _Fields(
      kind: kind == null || kind.isEmpty ? null : kind,
      slot: slot == null || slot.isEmpty ? null : slot,
      version: version,
      profile: _textHeader(request, 'Lantern-Profile', limits.profileBytes),
      note: _textHeader(request, 'Lantern-Note', limits.noteBytes),
      encryption: encryption,
    );
    if (request.body.length > saves.limits.body) {
      throw ServerProblem(
        413,
        'too_large',
        'At most ${saves.limits.body} bytes in one request: upload it '
            '(SPEC.md § 9.3).',
      );
    }
    final save = _backup(
      caller,
      platform,
      titleId,
      request.body.length,
      announced,
      fields,
    );
    if (sha256Hex(request.body) != announced) {
      throw _digestMismatch('The body does not match its Content-Digest.');
    }
    _checkArchive(
      Uint8List.sublistView(
        request.body,
        0,
        request.body.length < 16 ? request.body.length : 16,
      ),
      save.encryption,
    );
    final owner = _owner(caller);
    await _savesLock.run(() async {
      await saves.store.keep(owner, save, request.body);
      await _prune(owner, save);
    });
    _savedEvent(owner, save);
    return _jsonReply(request, 201, _saveDocument(save));
  }

  /// Drops the uploads not finished in time (SPEC.md § 9.3). Called under the
  /// saves' lock.
  Future<void> _purgeUploads() async {
    final saves = _savesOf();
    for (final upload in await saves.store.uploads()) {
      if (upload.expires <= _now()) {
        await saves.store.abandon(upload.id);
      }
    }
  }

  /// The uploads an account may hold open at once.
  static const int _uploadsOpen = 16;

  /// `POST <base>/v1/saves/{title_id}/uploads` (SPEC.md § 9.3).
  Future<ServerReply> _uploadOpen(
    ServerRequest request,
    Caller caller,
    String titleId,
  ) async {
    final q = _query(request);
    final saves = _savesOf();
    final raw = _document(request);
    final body = _model(
      'An upload is {schema, size, sha256, kind?, slot?, …}.',
      () => UploadRequest.fromJson(raw),
    );
    final platform = _saveTarget(request, q, titleId);
    if (body.size < 0 || !vocabulary.sha256Form.hasMatch(body.sha256)) {
      throw ServerProblem.badRequest(
        'size is an integer, 0 or more, and sha256 a lower-case hex SHA-256.',
      );
    }
    if (body.size > saves.limits.size) {
      throw ServerProblem(
        413,
        'too_large',
        'A save is ${saves.limits.size} bytes at most here.',
      );
    }
    final encryption = _encryptionOf(body.encryption);
    final save = _backup(
      caller,
      platform,
      titleId,
      body.size,
      body.sha256,
      _Fields(
        kind: body.kind,
        slot: body.slot,
        version: body.gameVersionCode,
        profile: body.profile,
        note: body.note,
        encryption: encryption,
      ),
    );
    final expires = _now() + saves.limits.upload;
    final id = 'u_${toBase64Url(_random(_pairingGate().auth.entropy, 18))}';
    final session = UploadSession(
      id: id,
      user: _owner(caller),
      save: save,
      expires: expires,
    );
    await _savesLock.run(() async {
      await _purgeUploads();
      var open = 0;
      for (final held in await saves.store.uploads()) {
        if (held.user == session.user) {
          open++;
        }
      }
      if (open >= _uploadsOpen) {
        throw ServerProblem.slowDown(
          3600,
          'At most $_uploadsOpen uploads open at once: finish or abandon one.',
        );
      }
      await saves.store.openUpload(session);
    });
    final address = '$base/v1/uploads/$id';
    final reply = await _jsonReply(
      request,
      201,
      Upload(
        schema: docs.schema,
        upload: address,
        chunkSize: saves.limits.chunk,
        offset: 0,
        expires: formatRfc3339(expires),
      ).toJson(),
    );
    reply.headers.set('Location', address);
    reply.headers.set('Cache-Control', 'no-store');
    return reply;
  }

  /// `HEAD`, `PATCH` and `DELETE <base>/v1/uploads/{id}`: where an upload
  /// stands, a chunk of it, its abandonment (SPEC.md § 9.3). Only the account
  /// that opened it sees it.
  Future<ServerReply> _uploadRoute(
    ServerRequest request,
    Caller caller,
    String id,
  ) async {
    final saves = _savesOf();
    final owner = _owner(caller);
    return _savesLock.run(() async {
      var session = await saves.store.upload(id);
      if (session != null && session.expires <= _now()) {
        await saves.store.abandon(id);
        session = null;
      }
      if (session == null || session.user != owner) {
        throw ServerProblem.notFound(
          'No such upload: it finished, expired or was abandoned.',
        );
      }
      switch (request.method) {
        case 'DELETE':
          _query(request);
          await saves.store.abandon(id);
          return _noContent(request);
        case 'HEAD':
          _query(request);
          final reply = _noContent(request);
          reply.headers
            ..set('Upload-Offset', '${session.offset}')
            ..set('Upload-Length', '${session.save.size}')
            ..set('Lantern-Chunk-Size', '${saves.limits.chunk}'); // § 9.3
          return reply;
        default:
          return _uploadChunk(request, saves, session);
      }
    });
  }

  Future<ServerReply> _uploadChunk(
    ServerRequest request,
    SaveOptions saves,
    UploadSession session,
  ) async {
    _query(request);
    final contentType = (request.headers['Content-Type'] ?? '')
        .split(';')
        .first
        .trim()
        .toLowerCase();
    if (contentType != 'application/offset+octet-stream') {
      throw ServerProblem.badRequest(
        'A chunk is application/offset+octet-stream (SPEC.md § 9.3).',
      );
    }
    final rawOffset = request.headers['Upload-Offset']?.trim() ?? '';
    final offset = RegExp(r'^[0-9]+$').hasMatch(rawOffset)
        ? int.tryParse(rawOffset)
        : null;
    if (offset == null) {
      throw ServerProblem.badRequest(
        "Upload-Offset is the chunk's offset, an integer.",
      );
    }
    if (request.body.length > saves.limits.chunk) {
      throw ServerProblem(
        413,
        'too_large',
        'A chunk is ${saves.limits.chunk} bytes at most here.',
      );
    }
    // A chunk's own Content-Digest was checked with the request (422
    // `digest_mismatch`).
    if (offset != session.offset) {
      final problem = ServerProblem(
        409,
        'conflict',
        'This upload is at ${session.offset}: resume from there.',
      );
      problem.headers.add(('Upload-Offset', '${session.offset}'));
      throw problem;
    }
    final size = session.save.size;
    if (session.offset + request.body.length > size) {
      throw ServerProblem.badRequest(
        "This chunk goes past the upload's size, $size bytes.",
      );
    }
    final received = await saves.store.append(session.id, request.body);
    final headers = Headers()..set('Upload-Offset', '$received');
    _setCaching(headers, request);
    if (received < size) {
      return ServerReply(204, headers);
    }
    final (digest, head) = await saves.store.uploadDigest(session.id);
    ServerProblem? refused;
    if (digest == session.save.sha256) {
      try {
        _checkArchive(head, session.save.encryption);
      } on ServerProblem catch (problem) {
        refused = problem;
      }
    } else {
      refused = _digestMismatch(
        "The archive's SHA-256 is not the one announced; the upload was "
        'discarded.',
      );
    }
    if (refused != null) {
      await saves.store.abandon(session.id);
      throw refused;
    }
    final done = Save.fromJson(
      session.save.toJson()
        ..['save_id'] = _newSaveId()
        ..['created'] = formatRfc3339(_now()),
    );
    await saves.store.keepUpload(session.id, done);
    await _prune(session.user, done);
    _savedEvent(session.user, done);
    final reply = await _jsonReply(request, 201, _saveDocument(done));
    reply.headers.set('Upload-Offset', '$received');
    return reply;
  }

  /// `GET`, `HEAD` and `DELETE <base>/v1/saves/{title_id}/{save_id}` (SPEC.md
  /// § 9.1, L-9.1-3).
  Future<ServerReply> _saveOne(
    ServerRequest request,
    Caller caller,
    String titleId,
    String saveId,
  ) async {
    final q = _query(request);
    final platform = _platformOf(request, q, false);
    final saves = _savesOf();
    final owner = _owner(caller);
    return _savesLock.run(() async {
      final found = (await saves.store.saves(owner)).any(
        (o) =>
            o.saveId == saveId &&
            o.titleId == titleId &&
            (platform == null || o.platform == platform),
      );
      final gone = ServerProblem.notFound('No such save backup.');
      if (!found) {
        throw gone;
      }
      if (request.method == 'DELETE') {
        await saves.store.dropSave(owner, saveId);
        return _noContent(request);
      }
      final file = await saves.store.archive(owner, saveId);
      if (file == null) {
        throw gone;
      }
      return _serveFile(request, file);
    });
  }
}
