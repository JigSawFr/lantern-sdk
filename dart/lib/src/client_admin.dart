// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

part of 'client.dart';

/// A page of an administration list.
final class AdminList {
  /// The size of a page.
  final int? pageSize;

  /// The cursor of the page.
  final String? cursor;

  /// A page.
  const AdminList({this.pageSize, this.cursor});

  /// The same list at another page.
  AdminList at(String? cursor) => AdminList(pageSize: pageSize, cursor: cursor);
}

/// The devices of an account, or of every account.
final class AdminDevicesOptions {
  /// Only this account's.
  final String? user;

  /// The page.
  final AdminList list;

  /// Options of a list of devices.
  const AdminDevicesOptions({this.user, this.list = const AdminList()});
}

/// The requests of every account (SPEC.md § 11).
final class AdminRequestsOptions {
  /// `open`, `done` or `declined`.
  final String? status;

  /// Only this account's.
  final String? user;

  /// Only this platform's.
  final String? platform;

  /// The page.
  final AdminList list;

  /// Options of a list of requests.
  const AdminRequestsOptions({
    this.status,
    this.user,
    this.platform,
    this.list = const AdminList(),
  });
}

/// What an administrator decides when it approves a waiting pairing; nothing
/// given means what the device asked for.
final class Approval {
  /// The account the device joins.
  final String? user;

  /// The scopes granted.
  final List<String>? scopes;

  /// The rating cap of the device.
  final RatingCap? ratingCap;

  /// An approval.
  const Approval({this.user, this.scopes, this.ratingCap});
}

final RegExp _accountName = RegExp(r'^[A-Za-z0-9._-]{1,64}$');

void _checkName(String name, String field) {
  if (!_accountName.hasMatch(name)) {
    throw DocumentException(
      'a name is 1 to 64 letters, digits, \'.\', \'_\' and \'-\'',
      field,
    );
  }
}

void _checkScopes(List<String> list) {
  if (list.toSet().length != list.length ||
      list.any((s) => !scopes.contains(s))) {
    throw const DocumentException('not a scope of the protocol', 'scopes');
  }
}

void _checkState(String state) {
  if (state != 'active' && state != 'frozen') {
    throw const DocumentException('state is active or frozen', 'state');
  }
}

/// Administration (SPEC.md § 5.7, scope `admin`): accounts, devices, waiting
/// pairings, invitations and the requests of every account (§ 11).
///
/// A server answers every route here with `403` to a token without the scope
/// `admin`; the client sends nothing it knows the specification refuses.
extension ClientAdmin on Client {
  _Call _adminList(String what, String path, AdminList list) =>
      _Call(what, path)..query = Client._listing(list.pageSize, list.cursor);

  Future<List<I>> _adminPages<P, I>(
    String what,
    AdminList start,
    Future<P> Function(AdminList list) page,
    (List<I>, String?) Function(P page) split,
  ) async {
    var list = start;
    final out = <I>[];
    final seen = <String>{};
    while (true) {
      if (seen.length >= pages) {
        throw UnexpectedResponseException(
          '$what: the server gave more pages than a client follows',
        );
      }
      final (items, next) = split(await page(list));
      out.addAll(items);
      if (next == null) {
        return out;
      }
      if (!seen.add(next)) {
        throw UnexpectedResponseException(
          '$what: the server gave the same cursor twice',
        );
      }
      list = list.at(next);
    }
  }

  Future<void> _adminDelete(
    String what,
    String path, [
    List<(String, String)> query = const [],
  ]) async {
    final call = _Call(what, path)
      ..method = 'DELETE'
      ..statuses = const []
      ..emptyStatuses = const [204]
      ..query = query;
    await _send(call);
  }

  Future<_Reply> _adminPost(
    String what,
    String path,
    Object body, {
    List<int> statuses = const [200],
    List<int> empty = const [],
  }) {
    final call = _Call(what, path)
      ..method = 'POST'
      ..statuses = statuses
      ..emptyStatuses = empty
      ..body = _json(body)
      ..jsonBody = true;
    return _send(call);
  }

  // Accounts.

  /// One page of the accounts.
  Future<AdminUsers> adminUsers([AdminList list = const AdminList()]) async =>
      _document(
        (await _send(_adminList('accounts', '/admin/users', list))).body,
        'accounts',
        AdminUsers.fromJson,
      );

  /// Every account, page by page.
  Future<List<AdminUser>> allAdminUsers([AdminList list = const AdminList()]) =>
      _adminPages<AdminUsers, AdminUser>(
        'accounts',
        list,
        adminUsers,
        (p) => (p.items, p.next),
      );

  /// Creates an account (`201`).
  Future<AdminUser> adminUserCreate(
    String name,
    List<String> scopes, {
    String? state,
  }) async {
    _checkName(name, 'name');
    _checkScopes(scopes);
    if (state != null) {
      _checkState(state);
    }
    final reply = await _adminPost(
      'account',
      '/admin/users',
      AdminUserCreate(
        schema: schema,
        name: name,
        scopes: scopes,
        state: state,
      ).toJson(),
      statuses: const [201],
    );
    return _document(reply.body, 'account', AdminUser.fromJson);
  }

  /// Changes an account's state, its scopes, or both.
  Future<AdminUser> adminUserUpdate(
    String name, {
    String? state,
    List<String>? scopes,
  }) async {
    _checkName(name, 'name');
    if (state == null && scopes == null) {
      throw const DocumentException(
        'change the state, the scopes, or both',
        'state',
      );
    }
    if (state != null) {
      _checkState(state);
    }
    if (scopes != null) {
      _checkScopes(scopes);
    }
    final call = _Call('account', '/admin/users/${quote(name)}')
      ..method = 'PATCH'
      ..body = _json(
        AdminUserUpdate(schema: schema, state: state, scopes: scopes).toJson(),
      )
      ..jsonBody = true;
    return _document((await _send(call)).body, 'account', AdminUser.fromJson);
  }

  /// Deletes an account and what it owns; [confirm] is the account's name,
  /// typed again.
  Future<void> adminUserDelete(String name, String confirm) {
    _checkName(name, 'name');
    return _adminDelete('account deletion', '/admin/users/${quote(name)}', [
      ('confirm', confirm),
    ]);
  }

  // Devices.

  /// One page of the devices.
  Future<AdminDevices> adminDevices([
    AdminDevicesOptions options = const AdminDevicesOptions(),
  ]) async {
    final user = options.user;
    if (user != null) {
      _checkName(user, 'user');
    }
    final call = _adminList('devices', '/admin/devices', options.list);
    if (user != null) {
      call.query = [...call.query, ('user', user)];
    }
    return _document(
      (await _send(call)).body,
      'devices',
      AdminDevices.fromJson,
    );
  }

  /// Every device, page by page.
  Future<List<AdminDevice>> allAdminDevices([
    AdminDevicesOptions options = const AdminDevicesOptions(),
  ]) => _adminPages<AdminDevices, AdminDevice>(
    'devices',
    options.list,
    (l) => adminDevices(AdminDevicesOptions(user: options.user, list: l)),
    (p) => (p.items, p.next),
  );

  /// Revokes a device: its token stops working.
  Future<void> adminDeviceRevoke(String id) {
    _checkId(id, 'id');
    return _adminDelete('device', '/admin/devices/${quote(id)}');
  }

  // Pairings.

  /// One page of the pairings that wait for a decision.
  Future<AdminPairings> adminPairings([
    AdminList list = const AdminList(),
  ]) async => _document(
    (await _send(_adminList('pairings', '/admin/pairings', list))).body,
    'pairings',
    AdminPairings.fromJson,
  );

  /// Every waiting pairing, page by page.
  Future<List<AdminPairing>> allAdminPairings([
    AdminList list = const AdminList(),
  ]) => _adminPages<AdminPairings, AdminPairing>(
    'pairings',
    list,
    adminPairings,
    (p) => (p.items, p.next),
  );

  /// Approves a waiting pairing (`204`).
  Future<void> adminPairingApprove(
    String id, [
    Approval approval = const Approval(),
  ]) async {
    _checkId(id, 'id');
    final user = approval.user;
    if (user != null) {
      _checkName(user, 'user');
    }
    final granted = approval.scopes;
    if (granted != null) {
      _checkScopes(granted);
    }
    await _adminPost(
      'pairing decision',
      '/admin/pairings/${quote(id)}',
      AdminPairingDecision(
        schema: schema,
        decision: 'approve',
        user: user,
        scopes: granted,
        ratingCap: approval.ratingCap,
      ).toJson(),
      statuses: const [],
      empty: const [204],
    );
  }

  /// Refuses a waiting pairing (`204`).
  Future<void> adminPairingRefuse(String id) async {
    _checkId(id, 'id');
    await _adminPost(
      'pairing decision',
      '/admin/pairings/${quote(id)}',
      AdminPairingDecision(schema: schema, decision: 'refuse').toJson(),
      statuses: const [],
      empty: const [204],
    );
  }

  // Invitations.

  /// One page of the invitations.
  Future<Invitations> adminInvitations([
    AdminList list = const AdminList(),
  ]) async => _document(
    (await _send(_adminList('invitations', '/admin/invitations', list))).body,
    'invitations',
    Invitations.fromJson,
  );

  /// Every invitation, page by page.
  Future<List<Invitation>> allAdminInvitations([
    AdminList list = const AdminList(),
  ]) => _adminPages<Invitations, Invitation>(
    'invitations',
    list,
    adminInvitations,
    (p) => (p.items, p.next),
  );

  /// Creates an invitation (`201`).
  Future<Invitation> adminInvitationCreate(InvitationCreate invitation) async {
    _checkName(invitation.user, 'user');
    _checkScopes(invitation.scopes);
    if (invitation.scopes.isEmpty) {
      throw const DocumentException(
        'an invitation grants one scope at least',
        'scopes',
      );
    }
    if (invitation.devices < 1 || invitation.devices > 100) {
      throw const DocumentException(
        'an invitation is for 1 to 100 devices',
        'devices',
      );
    }
    if (invitation.expires.isEmpty) {
      throw const DocumentException('expires is a date and time', 'expires');
    }
    final note = invitation.note;
    if (note != null && utf8Length(note) > noteBytes) {
      throw const DocumentException('a note is 120 bytes at most', 'note');
    }
    final body = invitation.toJson()..['schema'] = schema;
    final reply = await _adminPost(
      'invitation',
      '/admin/invitations',
      body,
      statuses: const [201],
    );
    return _document(reply.body, 'invitation', Invitation.fromJson);
  }

  /// Revokes an invitation.
  Future<void> adminInvitationRevoke(String id) {
    _checkId(id, 'id');
    return _adminDelete('invitation', '/admin/invitations/${quote(id)}');
  }

  // Requests (SPEC.md § 11).

  /// One page of the requests of every account.
  Future<AdminRequests> adminRequests([
    AdminRequestsOptions options = const AdminRequestsOptions(),
  ]) async {
    final call = _adminList('requests', '/admin/requests', options.list);
    final status = options.status;
    if (status != null && !['open', 'done', 'declined'].contains(status)) {
      throw const DocumentException(
        'status is open, done or declined',
        'status',
      );
    }
    final user = options.user;
    if (user != null) {
      _checkName(user, 'user');
    }
    final platform = options.platform;
    if (platform != null) {
      _checkId(platform, 'platform');
    }
    call.query = [
      ...call.query,
      if (status != null) ('status', status),
      if (user != null) ('user', user),
      if (platform != null) ('platform', platform),
    ];
    return _document(
      (await _send(call)).body,
      'requests',
      AdminRequests.fromJson,
    );
  }

  /// Every request, page by page.
  Future<List<TitleRequest>> allAdminRequests([
    AdminRequestsOptions options = const AdminRequestsOptions(),
  ]) => _adminPages<AdminRequests, TitleRequest>(
    'requests',
    options.list,
    (l) => adminRequests(
      AdminRequestsOptions(
        status: options.status,
        user: options.user,
        platform: options.platform,
        list: l,
      ),
    ),
    (p) => (p.items, p.next),
  );

  Future<TitleRequest> _adminDecideRequest(
    String id,
    String decision,
    String? reason,
  ) async {
    _checkId(id, 'id');
    if (reason != null && (reason.isEmpty || reason.runes.length > 512)) {
      throw const DocumentException(
        'a reason is 1 to 512 characters',
        'reason',
      );
    }
    final reply = await _adminPost(
      'request decision',
      '/admin/requests/${quote(id)}',
      AdminRequestDecision(
        schema: schema,
        decision: decision,
        reason: reason,
      ).toJson(),
    );
    return _document(reply.body, 'request decision', TitleRequest.fromJson);
  }

  /// Declines a request, with the reason the account reads.
  Future<TitleRequest> adminRequestDecline(String id, {String? reason}) =>
      _adminDecideRequest(id, 'decline', reason);

  /// Marks a request done: the server has the game now.
  Future<TitleRequest> adminRequestDone(String id) =>
      _adminDecideRequest(id, 'done', null);
}
