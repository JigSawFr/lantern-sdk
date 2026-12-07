// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

part of 'server.dart';

/// Accounts' administration and invitations (SPEC.md § 5.5, § 5.7): the family
/// `admin`, a small API for an admin app: accounts, devices, pairings waiting
/// and invitations, and the requests of every account (§ 11). Every route
/// needs the scope `admin`.

/// How many symbols an invitation's code has: 80 bits at least (SPEC.md
/// § 5.5).
const int _invitationSymbols = 16;

/// An invitation lives 30 days at most.
const int _invitationDays = 30;

/// How many invitations can be redeemed at once.
const int _invitationsLimit = 1000;

/// An account's name: 1 to 64 letters, digits, `.`, `_` and `-` (SPEC.md
/// § 5.7).
final RegExp _accountName = RegExp(r'^[A-Za-z0-9._-]{1,64}$');

/// What redeeming an invitation gives the pairing it approves.
final class _Redeemed {
  final String account;
  final List<String> scopes;
  final RatingCap? ratingCap;
  final String invitation;
  const _Redeemed(this.account, this.scopes, this.ratingCap, this.invitation);
}

ServerProblem _conflict(String detail) =>
    ServerProblem(409, 'conflict', detail);

/// The scopes a document names: some of the specification's, each once, in
/// its order.
List<String> _scopesOf(List<String> values, String what) {
  final seen = <String>{};
  for (final value in values) {
    if (!gen.scopes.contains(value) || !seen.add(value)) {
      throw ServerProblem.badRequest(
        '$what is a list of scopes, each once: ${gen.scopes.join(', ')}.',
      );
    }
  }
  return [
    for (final s in gen.scopes)
      if (seen.contains(s)) s,
  ];
}

void _capChecked(RatingCap? cap) {
  final why = cap == null ? null : capProblem(cap);
  if (why != null) {
    throw ServerProblem.badRequest('$why (SPEC.md § 5.6).');
  }
}

extension _Admin on LanternServer {
  /// The routes of the family `admin`, for a path of `admin/…`.
  List<_Route> _adminRoutes(List<String> segments) {
    _Route route(String family, List<String> methods, _Handler handler) =>
        _Route(family, methods, handler);
    final rest = segments.sublist(1);
    final n = rest.length;
    if (n == 1) {
      return switch (rest[0]) {
        'users' => [
          route('admin', ['GET', 'HEAD', 'POST'], (r, c, s) => _adminUsers(r)),
        ],
        'devices' => [route('admin', _read, (r, c, s) => _adminDevices(r))],
        'pairings' => [route('admin', _read, (r, c, s) => _adminPairings(r))],
        'invitations' => [
          route('admin', [
            'GET',
            'HEAD',
            'POST',
          ], (r, c, s) => _adminInvitations(r)),
        ],
        'requests' => [
          route('admin.requests', _read, (r, c, s) => _adminRequests(r)),
        ],
        _ => const [],
      };
    }
    if (n == 2 && rest[1].isNotEmpty) {
      final id = rest[1];
      return switch (rest[0]) {
        'users' => [
          route('admin', [
            'PATCH',
            'DELETE',
          ], (r, c, s) => _adminUser(r, c, id)),
        ],
        'devices' => [
          route('admin', ['DELETE'], (r, c, s) => _adminDevice(r, id)),
        ],
        'pairings' => [
          route('admin', ['POST'], (r, c, s) => _adminPairing(r, c, id)),
        ],
        'invitations' => [
          route('admin', ['DELETE'], (r, c, s) => _adminInvitation(r, id)),
        ],
        'requests' => [
          route('admin.requests', ['POST'], (r, c, s) => _adminRequest(r, id)),
        ],
        _ => const [],
      };
    }
    return const [];
  }

  AccountAdmin _adminOf(_Gate gate) =>
      gate.auth.admin ??
      (throw ServerProblem.notFound('This server does not offer it.'));

  /// A page of a list of the administration (SPEC.md § 5.7, § 6.2): the
  /// items, `total` and `next`.
  Future<Page<T>> _adminPage<T>(
    ServerRequest request,
    Map<String, String> q,
    List<T> items,
    SortKey Function(T) key,
    String scope,
  ) async {
    final size = pageSize(q['page_size'], _size, _limit);
    return _cursors.paginate(items, key, size, q['cursor'], scope);
  }

  Future<AdminUser> _userDoc(
    _Gate gate,
    AccountInfo account, {
    int? schema,
  }) async {
    final devices = [
      for (final (_, r) in await gate.auth.tokens.list())
        if (r.account == account.name) r,
    ].length;
    final created = account.created;
    return AdminUser(
      schema: schema,
      name: account.name,
      state: account.frozen ? 'frozen' : 'active',
      scopes: account.scopes,
      devices: devices,
      created: created == null ? null : formatRfc3339(created),
    );
  }

  // Accounts.

  /// `GET` and `POST <base>/v1/admin/users` (SPEC.md § 5.7).
  Future<ServerReply> _adminUsers(ServerRequest request) async {
    final gate = _pairingGate();
    final admin = _adminOf(gate);
    if (request.method == 'POST') {
      return _createUser(request, gate, admin);
    }
    final q = _query(request);
    final docsOf = [
      for (final u in await admin.users()) await _userDoc(gate, u),
    ];
    final page = await _adminPage(
      request,
      q,
      docsOf,
      (u) => <Object>[u.name],
      scopeOf(['admin-users']),
    );
    return _jsonReply(
      request,
      200,
      AdminUsers(
        schema: docs.schema,
        items: page.items,
        total: page.total,
        next: page.next,
      ).toJson(),
    );
  }

  Future<ServerReply> _createUser(
    ServerRequest request,
    _Gate gate,
    AccountAdmin admin,
  ) async {
    _query(request);
    final raw = _document(request);
    if (raw.containsKey('password')) {
      throw ServerProblem.badRequest(
        'An account made here has no password (SPEC.md § 5.7).',
      );
    }
    final body = _model(
      'An account is {schema, name, scopes, state?}.',
      () => AdminUserCreate.fromJson(raw),
    );
    final state = body.state ?? 'active';
    if (!_accountName.hasMatch(body.name) ||
        (state != 'active' && state != 'frozen')) {
      throw ServerProblem.badRequest(
        "name is 1 to 64 letters, digits, '.', '_' and '-'; state is active "
        'or frozen.',
      );
    }
    final account = AccountInfo(
      body.name,
      _scopesOf(body.scopes, 'scopes'),
      frozen: state == 'frozen',
      created: _now(),
    );
    try {
      await admin.createUser(account);
    } on AdminException catch (error) {
      if (error.failure == AdminFailure.exists) {
        throw _conflict('An account of this name exists.');
      }
      rethrow;
    }
    return _jsonReply(
      request,
      201,
      (await _userDoc(gate, account, schema: docs.schema)).toJson(),
    );
  }

  /// `PATCH` and `DELETE <base>/v1/admin/users/{name}` (SPEC.md § 5.7).
  Future<ServerReply> _adminUser(
    ServerRequest request,
    Caller caller,
    String name,
  ) async {
    final gate = _pairingGate();
    final admin = _adminOf(gate);
    if (request.method == 'DELETE') {
      return _deleteUserRoute(request, caller, gate, name);
    }
    _query(request);
    final body = _typedDocument(
      request,
      'A change is {schema, state?, scopes?}.',
      AdminUserUpdate.fromJson,
    );
    if (body.state == null && body.scopes == null) {
      throw ServerProblem.badRequest(
        'Give state (active or frozen), scopes, or both.',
      );
    }
    final frozen = switch (body.state) {
      null => null,
      'active' => false,
      'frozen' => true,
      _ => throw ServerProblem.badRequest('state is active or frozen.'),
    };
    final given = body.scopes;
    final account = await admin.updateUser(
      name,
      frozen: frozen,
      scopes: given == null ? null : _scopesOf(given, 'scopes'),
    );
    if (account == null) {
      throw ServerProblem.notFound('No such account.');
    }
    return _jsonReply(
      request,
      200,
      (await _userDoc(gate, account, schema: docs.schema)).toJson(),
    );
  }

  /// `DELETE <base>/v1/admin/users/{name}?confirm=<name>` (SPEC.md § 5.7): the
  /// account, its devices, invitations, pairings waiting, save backups and
  /// requests go at once (L-5.7-7).
  Future<ServerReply> _deleteUserRoute(
    ServerRequest request,
    Caller caller,
    _Gate gate,
    String name,
  ) async {
    final q = _query(request);
    if (await gate.auth.accounts.account(name) == null) {
      throw ServerProblem.notFound('No such account.');
    }
    if (q['confirm'] != name) {
      throw ServerProblem.badRequest(
        "confirm repeats the account's name: ?confirm=<name> (SPEC.md § 5.7).",
      );
    }
    if (caller.name == name) {
      throw _conflict('An admin does not delete the account they use.');
    }
    await deleteAccount(name);
    return _noContent(request);
  }

  /// Revokes the tokens of [account] that a pairing approved and no device has
  /// collected yet.
  Future<void> _revokePairingTokensOf(String account) async {
    final gate = _gate;
    if (gate == null) {
      return;
    }
    // A copy: the table changes while the loop waits for the store
    for (final entry in gate.pairings.entries.values.toList()) {
      final phase = entry.phase;
      if (phase is _Approved) {
        final hash = tokenHash(phase.token);
        final record = await gate.auth.tokens.find(hash);
        if (record != null && record.account == account) {
          await gate.auth.tokens.revoke(hash);
          entry.phase = const _Refused();
        }
      }
    }
  }

  // Devices.

  /// `GET <base>/v1/admin/devices?user=`.
  Future<ServerReply> _adminDevices(ServerRequest request) async {
    final gate = _pairingGate();
    final q = _query(request);
    final user = q['user'];
    if (user != null && !_accountName.hasMatch(user)) {
      throw ServerProblem.badRequest("user is an account's name.");
    }
    final docsOf = [
      for (final (_, r) in await gate.auth.tokens.list())
        if (user == null || r.account == user)
          AdminDevice(
            id: r.id,
            user: r.account,
            device: r.device,
            scopes: r.scopes,
            created: formatRfc3339(r.created),
            expires: r.expires == null ? null : formatRfc3339(r.expires!),
            bound: r.key != null,
            key: r.key == null ? null : shortKeyFingerprint(r.key!),
            ratingCap: r.ratingCap,
            invitation: r.invitation,
          ),
    ];
    final page = await _adminPage(
      request,
      q,
      docsOf,
      (d) => <Object>[d.user, d.created, d.id],
      scopeOf(['admin-devices', user]),
    );
    return _jsonReply(
      request,
      200,
      AdminDevices(
        schema: docs.schema,
        items: page.items,
        total: page.total,
        next: page.next,
      ).toJson(),
    );
  }

  /// `DELETE <base>/v1/admin/devices/{id}`: the device's token stops working
  /// at once (L-5.7-3).
  Future<ServerReply> _adminDevice(ServerRequest request, String id) async {
    final gate = _pairingGate();
    _query(request);
    var found = false;
    for (final (hash, record) in await gate.auth.tokens.list()) {
      if (record.id == id) {
        found = await gate.auth.tokens.revoke(hash) || found;
      }
    }
    if (!found) {
      throw ServerProblem.notFound('No such device.');
    }
    return _noContent(request);
  }

  // Pairings.

  /// `GET <base>/v1/admin/pairings`: the pairings waiting for approval.
  Future<ServerReply> _adminPairings(ServerRequest request) async {
    final q = _query(request);
    final docsOf = [
      for (final p in pairings())
        AdminPairing(
          id: p.id,
          code: p.code,
          device: p.device,
          scopes: p.scopes,
          key: p.keyFingerprint,
          created: formatRfc3339(p.created),
          expires: formatRfc3339(p.expires),
        ),
    ];
    final page = await _adminPage(
      request,
      q,
      docsOf,
      (p) => <Object>[p.created ?? '', p.id],
      scopeOf(['admin-pairings']),
    );
    return _jsonReply(
      request,
      200,
      AdminPairings(
        schema: docs.schema,
        items: page.items,
        total: page.total,
        next: page.next,
      ).toJson(),
    );
  }

  /// `POST <base>/v1/admin/pairings/{id}`: approve or refuse (SPEC.md § 5.7,
  /// L-5.7-4).
  Future<ServerReply> _adminPairing(
    ServerRequest request,
    Caller caller,
    String id,
  ) async {
    final gate = _pairingGate();
    _query(request);
    final body = _typedDocument(
      request,
      'A decision is {schema, decision, user?, scopes?, rating_cap?}.',
      AdminPairingDecision.fromJson,
    );
    final waiting = ServerProblem.notFound(
      'No such pairing waiting: approved, refused or expired.',
    );
    switch (body.decision) {
      case 'refuse':
        if (refusePairing(id)) {
          return _noContent(request);
        }
        throw waiting;
      case 'approve':
        final name = body.user ?? caller.name ?? '';
        if (await gate.auth.accounts.account(name) == null) {
          throw ServerProblem.badRequest(
            'No account named ${limits.clip(name, 64)}.',
          );
        }
        final given = body.scopes;
        final scopes = given == null ? null : _scopesOf(given, 'scopes');
        _capChecked(body.ratingCap);
        try {
          await approvePairing(
            id,
            name,
            scopes: scopes,
            ratingCap: body.ratingCap,
          );
        } on ServerProblem catch (problem) {
          if (problem.status == 404 && problem.detail.contains('pairing')) {
            throw waiting;
          }
          rethrow;
        }
        return _noContent(request);
      default:
        throw ServerProblem.badRequest('decision is approve or refuse.');
    }
  }

  // Invitations.

  Invitation _invitationDoc(
    ServerRequest request,
    _Gate gate,
    AccountInvitation invitation, {
    int? schema,
  }) {
    final verify = '${_origin(request)}${gate.auth.pairPath}';
    var link = '$verify?invitation=${invitation.code}';
    final spki = gate.auth.spki;
    if (spki != null) {
      link = '$link&spki=${spki.toLowerCase()}';
    }
    return Invitation(
      schema: schema,
      id: invitation.id,
      code: invitation.code,
      link: link,
      user: invitation.user,
      scopes: invitation.scopes,
      expires: formatRfc3339(invitation.expires),
      devices: invitation.devices,
      used: invitation.used,
      ratingCap: invitation.ratingCap,
      note: invitation.note,
      created: formatRfc3339(invitation.created),
    );
  }

  /// `GET` and `POST <base>/v1/admin/invitations`.
  Future<ServerReply> _adminInvitations(ServerRequest request) async {
    final gate = _pairingGate();
    final admin = _adminOf(gate);
    if (request.method == 'POST') {
      return _createInvitation(request, gate, admin);
    }
    final q = _query(request);
    final now = _now();
    final docsOf = [
      for (final i in await admin.invitations())
        if (i.redeemable(now)) _invitationDoc(request, gate, i),
    ];
    final page = await _adminPage(
      request,
      q,
      docsOf,
      (i) => <Object>[i.created ?? '', i.id],
      scopeOf(['admin-invitations']),
    );
    return _jsonReply(
      request,
      200,
      Invitations(
        schema: docs.schema,
        items: page.items,
        total: page.total,
        next: page.next,
      ).toJson(),
    );
  }

  Future<ServerReply> _createInvitation(
    ServerRequest request,
    _Gate gate,
    AccountAdmin admin,
  ) async {
    _query(request);
    final body = _typedDocument(
      request,
      'An invitation is {schema, user, scopes, expires, devices, '
      'rating_cap?, note?}.',
      InvitationCreate.fromJson,
    );
    final account = await gate.auth.accounts.account(body.user);
    if (account == null) {
      throw ServerProblem.badRequest(
        'user is the account the devices join, which exists.',
      );
    }
    final scopes = _scopesOf(body.scopes, 'scopes');
    if (scopes.isEmpty || scopes.any((s) => !account.scopes.contains(s))) {
      throw ServerProblem.badRequest(
        "scopes are some of the account's own (SPEC.md § 5.5).",
      );
    }
    final now = _now();
    final expires = parseRfc3339(body.expires);
    if (expires == null ||
        expires <= now ||
        expires > now + _invitationDays * 86400) {
      throw ServerProblem.badRequest(
        'expires is an RFC 3339 time in the next 30 days (SPEC.md § 5.5).',
      );
    }
    if (body.devices < 1 || body.devices > 100) {
      throw ServerProblem.badRequest(
        'devices is how many devices may redeem it, 1 to 100.',
      );
    }
    final note = body.note;
    if (note != null &&
        (limits.printable(note, limits.noteBytes) != note ||
            note.contains('\n'))) {
      throw ServerProblem.badRequest(
        'note: 120 bytes at most, without control characters.',
      );
    }
    _capChecked(body.ratingCap);
    final open = await admin.invitations();
    if (open.where((i) => i.redeemable(now)).length >= _invitationsLimit) {
      throw ServerProblem.slowDown(3600, 'At most 1000 invitations at once.');
    }
    String code;
    do {
      code = String.fromCharCodes([
        for (final b in _random(gate.auth.entropy, _invitationSymbols))
          vocabulary.codeAlphabet.codeUnitAt(b & 31),
      ]);
    } while (open.any((i) => _typed(i.code) == code));
    final made = AccountInvitation(
      id: 'i_${toBase64Url(_random(gate.auth.entropy, 9))}',
      code: _shown(code),
      user: account.name,
      scopes: scopes,
      expires: expires,
      devices: body.devices,
      ratingCap: body.ratingCap,
      note: note,
      created: now,
    );
    await admin.createInvitation(made);
    return _jsonReply(
      request,
      201,
      _invitationDoc(request, gate, made, schema: docs.schema).toJson(),
    );
  }

  /// `DELETE <base>/v1/admin/invitations/{id}`: its code gives 410.
  Future<ServerReply> _adminInvitation(ServerRequest request, String id) async {
    final gate = _pairingGate();
    final admin = _adminOf(gate);
    _query(request);
    if (await admin.revokeInvitation(id)) {
      return _noContent(request);
    }
    throw ServerProblem.notFound('No such invitation.');
  }
}

/// Redeems the invitation of [code] for a device that asks for [asked]
/// (SPEC.md § 5.5): its account, what it may do (what the device asked for
/// that the invitation and the account hold), its cap and id; `null` for an
/// invitation that is unknown, expired, revoked or used up.
Future<_Redeemed?> _redeem(
  _Gate gate,
  AccountAdmin admin,
  String code,
  List<String> asked,
  int now,
) async {
  AccountInvitation? found;
  for (final i in await admin.invitations()) {
    if (sameBytes(utf8.encode(_typed(i.code)), utf8.encode(code)) &&
        i.redeemable(now)) {
      found = i;
    }
  }
  if (found == null) {
    return null;
  }
  final account = await gate.auth.accounts.account(found.user);
  if (account == null) {
    return null;
  }
  final invitation = found;
  final scopes = [
    for (final s in asked)
      if (invitation.scopes.contains(s) && account.scopes.contains(s)) s,
  ];
  if (scopes.isEmpty) {
    throw ServerProblem.badRequest(
      'The invitation holds none of the scopes this device asks for.',
    );
  }
  final redeemed = await admin.redeem(code, now);
  if (redeemed == null) {
    return null;
  }
  return _Redeemed(redeemed.user, scopes, redeemed.ratingCap, redeemed.id);
}

/// What an application calls on a [LanternServer] to run its accounts: its own
/// pages' side of the administration (SPEC.md § 5.7).
extension AccountAdministration on LanternServer {
  /// Deletes an account and what is kept for it (SPEC.md § 5.7, L-5.7-7): its
  /// devices, invitations, pairings approved and not yet collected, save
  /// backups and requests. For an application's own pages; the administration
  /// API's `DELETE` does the same after its checks.
  ///
  /// Throws a [ServerProblem] of 404 for an unknown account, of 409 for one
  /// the store will not delete or when this server has no administration of
  /// accounts.
  Future<void> deleteAccount(String name) async {
    final gate = _pairingGate();
    final admin = gate.auth.admin;
    if (admin == null) {
      throw _conflict("This server's accounts cannot be deleted here.");
    }
    try {
      if (!await admin.deleteUser(name)) {
        throw ServerProblem.notFound('No such account.');
      }
    } on AdminException catch (error) {
      if (error.failure == AdminFailure.kept) {
        throw _conflict(
          "This account is defined by the server's configuration: it is not "
          'deleted here.',
        );
      }
      rethrow;
    }
    // The invitations, the devices and the pairings of the account, at once.
    for (final i in await admin.invitations()) {
      if (i.user == name) {
        await admin.revokeInvitation(i.id);
      }
    }
    for (final (hash, record) in await gate.auth.tokens.list()) {
      if (record.account == name) {
        await gate.auth.tokens.revoke(hash);
      }
    }
    await _revokePairingTokensOf(name);
    await _forgetSaves(name);
    await _forgetRequests(name);
    await _forgetSync(name);
  }
}
