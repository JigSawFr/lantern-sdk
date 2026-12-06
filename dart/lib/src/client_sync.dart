// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

part of 'client.dart';

// Sync (SPEC.md § 20): the collections a user agreed to keep on their server,
// and nothing else.
//
// A [Syncer] works on one profile's [SyncState], which the application keeps
// (a file) and writes back after each call. The state is what the client
// changes: the generation and the revisions last read, and the consent, taken
// back when the server's generation is no longer the one kept (L-20.3-2).
// Nothing of `/v1/sync` is read or written before the user agreed to the
// collection by name (L-20.1-1, L-20.1-2).
//
//     final state = SyncState.off(hello.uid, 'lea')..agree('wishes');
//     final pull = await client.syncer(state).pull('wishes');

/// A collection as read (SPEC.md § 20.3): its generation and revision, and its
/// items.
final class SyncPull {
  /// The collection.
  final String collection;

  /// The account's generation.
  final String generation;

  /// The collection's revision when its first page was read.
  final int rev;

  /// The items.
  final List<SyncItem> items;

  /// Whether the items are the whole collection (deletions left out), not the
  /// changes since a revision: the first read, or after the server no longer
  /// kept the deletions that far back.
  final bool whole;

  /// A collection as read.
  const SyncPull({
    required this.collection,
    required this.generation,
    required this.rev,
    required this.items,
    required this.whole,
  });
}

final RegExp _collectionName = RegExp(r'^[a-z0-9_-]{1,64}$');

void _checkCollection(String name) {
  if (!_collectionName.hasMatch(name)) {
    throw DocumentException('not a collection name', clip(name, 64));
  }
}

/// The cursor rules of a page that is not the last (SPEC.md § 6.2).
void _checkNext(String? next, int items) {
  if (next == '') {
    throw const DocumentException('an empty cursor', 'next');
  }
  if (next != null && items == 0) {
    throw const DocumentException(
      'an empty page that is not the last',
      'items',
    );
  }
}

bool _hasValue(SyncItem item) =>
    item.value != null || item.nulls.contains('value');

/// An item as it goes: a key, a value or a deletion, and a time; a `rev` the
/// server gave, or a field this version does not know, is not sent.
SyncItem _sent(SyncItem item) => SyncItem(
  key: item.key,
  value: item.value,
  deleted: item.isDeleted ? true : null,
  updated: item.updated,
  nulls: item.nulls.contains('value') ? const {'value'} : const <String>{},
);

/// The syncing of a profile's state with one server (SPEC.md § 20).
final class Syncer {
  final Client _client;
  final SyncState _state;

  Syncer._(this._client, this._state);

  /// The profile's state, as the syncer changed it: keep it after each call.
  SyncState get state => _state;

  /// Checks the user agreed to sync a collection, by name (L-20.1-1,
  /// L-20.1-2): nothing of `/v1/sync` is read or written before.
  void _consent(String collection) {
    if (!_state.allows(collection)) {
      throw ConsentRequiredException(
        '${clip(collection, 64)} was not agreed to',
      );
    }
  }

  /// Notes the generation a read gave. It is the one kept, or the first;
  /// another is L-20.3-2: the state is dropped and sync turned off.
  void _generation(String now) {
    final kept = _state.generation;
    if (kept != null && kept != now) {
      _state.turnOff();
      throw GenerationChangedException(kept, now);
    }
    _state.generation = now;
  }

  /// What the account keeps (SPEC.md § 20.3): the generation, the caller's
  /// device key in `installed`, and each collection's revision and count. The
  /// user must have agreed to a collection.
  ///
  /// Throws a [ConsentRequiredException] when sync is off, a
  /// [GenerationChangedException] when the account's data was deleted since,
  /// or any error of the exchange.
  Future<Sync> info() async {
    if (_state.consent.isEmpty) {
      throw const ConsentRequiredException('sync is off');
    }
    final reply = await _client._send(_Call('sync', '/sync'));
    final info = _document(reply.body, 'sync', Sync.fromJson);
    _generation(info.generation);
    return info;
  }

  /// Reads a collection (SPEC.md § 20.3): its changes since the revision last
  /// read, deletions included, or all of it (without deletions) when none was
  /// read, or when the server answers `410` because it no longer keeps the
  /// deletions that far back (or `400` for a revision it never gave). The
  /// state takes the generation and the revision.
  ///
  /// Throws a [ConsentRequiredException] for a collection not agreed to, a
  /// [GenerationChangedException] when the generation is not the one kept
  /// (sync is then off: ask the user again), or any error of the exchange.
  Future<SyncPull> pull(String collection) async {
    _consent(collection);
    _checkCollection(collection);
    final since = _state.generation == null ? null : _state.revs[collection];
    SyncPull out;
    try {
      out = await _readPages(collection, since);
    } on ProblemException catch (error) {
      // 410: the deletions that far back are gone; 400: a revision of another
      // generation, or one never given (SPEC.md § 20.3). Read it whole.
      if (since == null ||
          (error.kind != ProblemKind.gone &&
              error.kind != ProblemKind.badRequest)) {
        rethrow;
      }
      out = await _readPages(collection, null);
    }
    _generation(out.generation);
    _state.revs[collection] = out.rev;
    return out;
  }

  Future<SyncPull> _readPages(String collection, int? since) async {
    final seen = <String>{};
    final items = <SyncItem>[];
    String? cursor;
    String? generation;
    var rev = 0;
    var first = true;
    while (true) {
      if (seen.length >= pages) {
        throw const UnexpectedResponseException(
          'sync: the server gave more pages than a client follows',
        );
      }
      final call = _Call('sync', '/sync/$collection')
        ..query = [
          if (since != null) ('since', '$since'),
          if (cursor != null) ('cursor', cursor),
        ];
      final reply = await _client._send(call);
      final page = _document(reply.body, 'sync', SyncCollection.fromJson);
      if (page.collection != collection) {
        throw DocumentException(
          'the collection "${clip(page.collection, 64)}", not "$collection"',
          'sync',
        );
      }
      final next = page.next;
      _checkNext(next, page.items.length);
      if (first) {
        // `rev` is the collection's when its first page was read.
        generation = page.generation;
        rev = page.rev;
      } else if (page.generation != generation) {
        throw const DocumentException(
          'the generation changed while a collection was read',
          'sync',
        );
      }
      // A whole read carries no deletion.
      items.addAll(
        page.items.where((item) => since != null || !item.isDeleted),
      );
      if (next == null) {
        return SyncPull(
          collection: collection,
          generation: page.generation,
          rev: rev,
          items: items,
          whole: since == null,
        );
      }
      if (!seen.add(next)) {
        throw const DocumentException('a cursor given twice', 'next');
      }
      cursor = next;
      first = false;
    }
  }

  /// Writes items to a collection (SPEC.md § 20.4) and gives each as the
  /// server keeps it, with its `rev`. The collection must have been read first
  /// (the generation is needed). A write of another generation (`409`) is the
  /// data deleted since: sync is turned off as for a read, when the server's
  /// generation is read to be another.
  ///
  /// With [whole], the items were made from the whole collection as the last
  /// pull read it: the write is then all or nothing (`If-Match`, L-20.4-3), and
  /// a [ProblemKind.preconditionFailed] means it changed since, so pull again.
  /// It takes [syncWriteLimit] items at most. Without it the merge rule of
  /// § 20.4 settles each item and the items go as many at a time as a write
  /// takes.
  ///
  /// Items go [syncWriteLimit] at a time; an error after the first write
  /// leaves the earlier ones taken by the server: pull again.
  ///
  /// Throws a [ConsentRequiredException] for a collection not agreed to, a
  /// [DocumentException] for an item the specification refuses (no key, a
  /// deletion with a value, a time that is none), a
  /// [GenerationChangedException], or any error of the exchange.
  Future<List<SyncItem>> push(
    String collection,
    List<SyncItem> items, {
    bool whole = false,
  }) async {
    _consent(collection);
    _checkCollection(collection);
    final generation = _state.generation;
    if (generation == null) {
      throw const DocumentException(
        'pull the collection before writing to it: the generation is not '
        'known',
      );
    }
    if (whole && items.length > syncWriteLimit) {
      throw const DocumentException(
        'a write that is all or nothing takes $syncWriteLimit items at most',
      );
    }
    final rev = _state.revs[collection];
    if (whole && rev == null) {
      throw const DocumentException(
        'pull the collection before writing it whole: its revision is not '
        'known',
      );
    }
    for (final item in items) {
      final wrongForm =
          item.key.isEmpty ||
          (item.isDeleted && _hasValue(item)) ||
          (!item.isDeleted && !_hasValue(item));
      if (wrongForm) {
        throw DocumentException(
          'an item has a key, and a value or a deletion',
          clip(item.key, 64),
        );
      }
      if (parseSyncTime(item.updated) == null) {
        throw DocumentException(
          'updated is not a UTC time to the millisecond',
          clip(item.key, 64),
        );
      }
    }
    final kept = <SyncItem>[];
    for (var at = 0; at < items.length; at += syncWriteLimit) {
      final end = at + syncWriteLimit > items.length
          ? items.length
          : at + syncWriteLimit;
      final body = SyncWrite(
        schema: schema,
        generation: generation,
        items: [for (final item in items.sublist(at, end)) _sent(item)],
      );
      final call = _Call('sync', '/sync/$collection')
        ..method = 'PATCH'
        ..body = Uint8List.fromList(utf8.encode(jsonEncode(body.toJson())))
        ..jsonBody = true;
      if (whole && rev != null) {
        call.headers.add(('If-Match', ifMatch(generation, rev)));
      }
      final _Reply reply;
      try {
        reply = await _client._send(call);
      } on ProblemException catch (error) {
        if (error.kind == ProblemKind.conflict) {
          throw await _conflict(error);
        }
        rethrow;
      }
      final page = _document(reply.body, 'sync', SyncCollection.fromJson);
      if (page.collection != collection) {
        throw DocumentException(
          'the collection "${clip(page.collection, 64)}", not "$collection"',
          'sync',
        );
      }
      if (page.generation != generation) {
        _generation(page.generation);
      }
      kept.addAll(page.items);
    }
    return kept;
  }

  /// A write the server refused with `409`: the data was deleted since
  /// (L-20.4-4). The generation is read again to be sure; another one turns
  /// sync off.
  Future<LanternException> _conflict(LanternException refused) async {
    try {
      final reply = await _client._send(_Call('sync', '/sync'));
      final info = _document(reply.body, 'sync', Sync.fromJson);
      try {
        _generation(info.generation);
      } on GenerationChangedException catch (changed) {
        return changed;
      }
    } on LanternException {
      // the refusal stands
    }
    return refused;
  }

  /// Erases the items the server keeps of a collection, or of every one when
  /// [collection] is `null`, and gives the account a new generation (SPEC.md
  /// § 20.5). It needs no consent: it is what the user asks when they turn
  /// sync off (L-20.1-3). The state forgets the generation and the revisions:
  /// read the collections again.
  ///
  /// Throws a [DocumentException] when [collection] is not a name, or any
  /// error of the exchange.
  Future<void> delete([String? collection]) async {
    final String path;
    if (collection == null) {
      path = '/sync';
    } else {
      _checkCollection(collection);
      path = '/sync/$collection';
    }
    final call = _Call('sync', path)
      ..method = 'DELETE'
      ..statuses = const <int>[]
      ..emptyStatuses = const <int>[204];
    await _client._send(call);
    // The account has a new generation: what was read of every collection is
    // gone with it.
    _state.generation = null;
    _state.revs.clear();
  }
}

/// Sync (SPEC.md § 20).
extension ClientSync on Client {
  /// The syncing of a profile's [state] with this server (SPEC.md § 20).
  Syncer syncer(SyncState state) => Syncer._(this, state);
}
