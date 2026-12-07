// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// The server's families `requests` (SPEC.md § 11) and `admin` (§ 5.7), and
// invitations (§ 5.5): what an account asks for, what its admin decides, the
// accounts, the devices and the pairings the admin looks after.

import 'dart:typed_data';

import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:lantern_protocol/server.dart';
import 'package:test/test.dart';

import '../example/_demo_library.dart';
import 'server_families_test.dart' show list, map, tokenOf;
import 'support/served.dart';

const String api = '$demoBase/v1';
const String known = '0100AB1200010000'; // a title the demo library has
const String wanted = '0100999900000000'; // one it does not

String rfc(int unix) =>
    '${DateTime.fromMillisecondsSinceEpoch(unix * 1000, isUtc: true).toIso8601String().split('.').first}Z';

Map<String, String> auth(String token) => {'Authorization': 'Bearer $token'};

void main() {
  late Running running;
  late String user;
  late String admin;
  var now = 1700000000;

  setUp(() async {
    now = 1700000000;
    running = await start(pairs: true, backups: true, clock: () => now);
    user = tokenOf(running, 'console', ['library', 'saves', 'requests']);
    admin = tokenOf(running, 'phone', ['library', 'admin']);
  });
  tearDown(() => running.stop());

  Future<Raw> call(String method, String path, String token, [Object? json]) =>
      raw(
        running,
        method,
        '$api$path',
        headers: {...auth(token), 'Lantern-Platform': 'switch'},
        json: json,
      );

  group('requests', () {
    Map<String, Object?> ask(String id) => {
      'schema': 1,
      'title_id': id,
      'platform': 'switch',
    };

    test(
      'are made, listed, repeated without duplicates and withdrawn',
      () async {
        final made = await call('POST', '/requests', user, ask(wanted));
        expect(made.status, 201, reason: made.text);
        expect(made.json['status'], 'open');
        expect(made.json['title_id'], wanted);
        expect(made.json['id'], startsWith('r_'));
        expect(made.json, isNot(contains('user')));
        final again = await call('POST', '/requests', user, ask(wanted));
        expect(again.status, 200);
        expect(again.json['id'], made.json['id']);
        final listed = await call('GET', '/requests', user);
        expect(list(listed.json['requests']), hasLength(1));
        expect(
          list(
            (await call(
              'GET',
              '/requests?platform=ps4',
              user,
            )).json['requests'],
          ),
          isEmpty,
        );
        final id = made.json['id']! as String;
        expect((await call('DELETE', '/requests/$id', user)).status, 204);
        expect((await call('DELETE', '/requests/$id', user)).status, 404);
        expect(
          list((await call('GET', '/requests', user)).json['requests']),
          isEmpty,
        );
      },
    );

    test('are done when the title arrives in the library', () async {
      final made = await call('POST', '/requests', user, ask(known));
      expect(made.status, 201);
      expect(made.json['name'], isNotNull);
      final listed = await call('GET', '/requests', user);
      expect(map(list(listed.json['requests']).single)['status'], 'done');
    });

    test('are refused for what is wrong with them', () async {
      expect((await call('POST', '/requests', user, ask('nope!'))).status, 400);
      expect(
        (await call('POST', '/requests', user, {
          'schema': 1,
          'title_id': wanted,
          'platform': 'web',
        })).status,
        400,
      );
      expect(
        (await call('POST', '/requests', user, {'schema': 1})).status,
        400,
      );
      expect(
        (await raw(running, 'GET', '$api/requests')).status,
        401,
        reason: 'without a token',
      );
      final reader = tokenOf(running, 'reader', ['library']);
      expect((await call('GET', '/requests', reader)).status, 403);
    });

    test('are decided by an admin, once', () async {
      final made = await call('POST', '/requests', user, ask(wanted));
      final id = made.json['id']! as String;
      // The scope `admin` is not `requests`
      expect((await call('GET', '/admin/requests', user)).status, 403);
      final all = await call('GET', '/admin/requests', admin);
      expect(all.status, 200, reason: all.text);
      expect(all.json['total'], 1);
      final item = map(list(all.json['items']).single);
      expect(item['user'], 'mila');
      expect(
        list(
          (await call(
            'GET',
            '/admin/requests?status=done',
            admin,
          )).json['items'],
        ),
        isEmpty,
      );
      expect(
        (await call('GET', '/admin/requests?status=odd', admin)).status,
        400,
      );
      expect(
        (await call('POST', '/admin/requests/$id', admin, {
          'schema': 1,
          'decision': 'done',
          'reason': 'no',
        })).status,
        400,
      );
      final declined = await call('POST', '/admin/requests/$id', admin, {
        'schema': 1,
        'decision': 'decline',
        'reason': 'Not for this shelf',
      });
      expect(declined.status, 200, reason: declined.text);
      expect(declined.json['status'], 'declined');
      expect(declined.json['reason'], 'Not for this shelf');
      expect(declined.json['user'], 'mila');
      expect(
        (await call('POST', '/admin/requests/$id', admin, {
          'schema': 1,
          'decision': 'done',
        })).status,
        409,
      );
      expect(
        (await call('POST', '/admin/requests/r_none', admin, {
          'schema': 1,
          'decision': 'done',
        })).status,
        404,
      );
      final mine = await call('GET', '/requests', user);
      expect(map(list(mine.json['requests']).single)['status'], 'declined');
    });
  });

  group('accounts', () {
    test('are listed, made, changed and deleted', () async {
      final users = await call('GET', '/admin/users', admin);
      expect(users.status, 200, reason: users.text);
      expect(map(list(users.json['items']).single)['name'], 'mila');
      expect(map(list(users.json['items']).single)['devices'], 2);

      final made = await call('POST', '/admin/users', admin, {
        'schema': 1,
        'name': 'lea',
        'scopes': ['saves', 'library'],
      });
      expect(made.status, 201, reason: made.text);
      expect(made.json['state'], 'active');
      expect(made.json['scopes'], ['library', 'saves']); // in the spec's order
      expect(
        (await call('POST', '/admin/users', admin, {
          'schema': 1,
          'name': 'lea',
          'scopes': ['library'],
        })).status,
        409,
      );
      expect(
        (await call('POST', '/admin/users', admin, {
          'schema': 1,
          'name': 'kid',
          'scopes': ['library'],
          'password': 'x',
        })).status,
        400,
      );
      expect(
        (await call('POST', '/admin/users', admin, {
          'schema': 1,
          'name': 'bad name',
          'scopes': ['library'],
        })).status,
        400,
      );
      expect(
        (await call('POST', '/admin/users', admin, {
          'schema': 1,
          'name': 'kid',
          'scopes': ['library', 'library'],
        })).status,
        400,
      );

      final frozen = await call('PATCH', '/admin/users/lea', admin, {
        'schema': 1,
        'state': 'frozen',
      });
      expect(frozen.status, 200, reason: frozen.text);
      expect(frozen.json['state'], 'frozen');
      expect(
        (await call('PATCH', '/admin/users/lea', admin, {'schema': 1})).status,
        400,
      );
      expect(
        (await call('PATCH', '/admin/users/nobody', admin, {
          'schema': 1,
          'state': 'active',
        })).status,
        404,
      );

      expect((await call('DELETE', '/admin/users/lea', admin)).status, 400);
      expect(
        (await call('DELETE', '/admin/users/lea?confirm=other', admin)).status,
        400,
      );
      expect(
        (await call('DELETE', '/admin/users/mila?confirm=mila', admin)).status,
        409,
        reason: 'an admin does not delete themselves',
      );
      expect(
        (await call('DELETE', '/admin/users/lea?confirm=lea', admin)).status,
        204,
      );
      expect(
        (await call('DELETE', '/admin/users/lea?confirm=lea', admin)).status,
        404,
      );
    });

    test('a frozen account does nothing', () async {
      expect(
        (await call('PATCH', '/admin/users/mila', admin, {
          'schema': 1,
          'state': 'frozen',
        })).status,
        200,
      );
      final answer = await call('GET', '/saves', user);
      expect(answer.status, 403);
      expect(answer.json['code'], 'account_frozen');
    });

    test(
      'deleted, take their backups, requests and devices with them',
      () async {
        running.accounts.insert(
          const AccountInfo('lea', ['library', 'saves', 'requests']),
        );
        running.tokens.insert(
          tokenHash('tok_lea'),
          const TokenRecord(
            id: 'd_lea',
            account: 'lea',
            device: 'Lea phone',
            scopes: ['library', 'saves', 'requests'],
            created: 0,
          ),
        );
        final data = Uint8List.fromList([0x50, 0x4b, 0x03, 0x04, 1, 2, 3]);
        final saved = await raw(
          running,
          'POST',
          '$api/saves/$known',
          headers: {
            ...auth('tok_lea'),
            'Lantern-Platform': 'switch',
            'Content-Digest': contentDigest(data),
          },
          body: data,
        );
        expect(saved.status, 201, reason: saved.text);
        expect(
          (await call('POST', '/requests', 'tok_lea', {
            'schema': 1,
            'title_id': wanted,
          })).status,
          201,
        );
        expect(
          (await call('DELETE', '/admin/users/lea?confirm=lea', admin)).status,
          204,
        );
        expect((await call('GET', '/saves', 'tok_lea')).status, 401);
        expect(
          list((await call('GET', '/admin/requests', admin)).json['items']),
          isEmpty,
        );
        // An account of that name again starts empty
        running.accounts.insert(
          const AccountInfo('lea', ['library', 'saves', 'requests']),
        );
        running.tokens.insert(
          tokenHash('tok_lea2'),
          const TokenRecord(
            id: 'd_lea2',
            account: 'lea',
            device: 'Lea phone',
            scopes: ['library', 'saves', 'requests'],
            created: 0,
          ),
        );
        expect(
          list((await call('GET', '/saves', 'tok_lea2')).json['saves']),
          isEmpty,
        );
        expect(
          list((await call('GET', '/requests', 'tok_lea2')).json['requests']),
          isEmpty,
        );
      },
    );
  });

  group('deleteAccount, for an application\'s own pages', () {
    test('does what the administration API\'s DELETE does', () async {
      running.accounts.insert(const AccountInfo('lea', ['library']));
      running.tokens.insert(
        tokenHash('tok_lea'),
        const TokenRecord(
          id: 'd_lea',
          account: 'lea',
          device: 'Lea phone',
          scopes: ['library'],
          created: 0,
        ),
      );
      await running.server.deleteAccount('lea');
      expect((await call('GET', '/saves', 'tok_lea')).status, 401);
      await expectLater(
        running.server.deleteAccount('lea'),
        throwsA(isA<ServerProblem>().having((e) => e.status, 'status', 404)),
      );
    });
  });

  group('devices', () {
    test('are listed, filtered and revoked at once', () async {
      final all = await call('GET', '/admin/devices', admin);
      expect(all.status, 200, reason: all.text);
      expect(all.json['total'], 2);
      final ids = [for (final d in list(all.json['items'])) map(d)['id']];
      expect(ids, containsAll(['d_console', 'd_phone']));
      expect(
        list(
          (await call('GET', '/admin/devices?user=lea', admin)).json['items'],
        ),
        isEmpty,
      );
      expect(
        (await call('GET', '/admin/devices?user=a%20b', admin)).status,
        400,
      );
      expect((await call('GET', '/saves', user)).status, 200);
      expect(
        (await call('DELETE', '/admin/devices/d_console', admin)).status,
        204,
      );
      expect((await call('GET', '/saves', user)).status, 401);
      expect(
        (await call('DELETE', '/admin/devices/d_console', admin)).status,
        404,
      );
    });

    test('are listed in pages', () async {
      final first = await call('GET', '/admin/devices?page_size=1', admin);
      expect(list(first.json['items']), hasLength(1));
      expect(first.json['total'], 2);
      final next = first.json['next']! as String;
      final second = await call(
        'GET',
        '/admin/devices?page_size=1&cursor=${Uri.encodeQueryComponent(next)}',
        admin,
      );
      expect(list(second.json['items']), hasLength(1));
      expect(second.json['next'], isNull);
      expect(
        map(list(first.json['items']).single)['id'],
        isNot(map(list(second.json['items']).single)['id']),
      );
    });
  });

  Future<(String, String)> askToPair(String name, List<String> scopes) async {
    final started = await raw(
      running,
      'POST',
      '$api/pairing',
      json: {'schema': 1, 'device': name, 'scopes': scopes},
    );
    expect(started.status, 200, reason: started.text);
    return (started.json['poll']! as String, started.json['code']! as String);
  }

  group('pairings', () {
    test(
      'wait for an admin, who approves with a narrower scope or refuses',
      () async {
        final (poll, _) = await askToPair('Living room', ['library', 'saves']);
        final waiting = await call('GET', '/admin/pairings', admin);
        expect(waiting.status, 200, reason: waiting.text);
        final item = map(list(waiting.json['items']).single);
        expect(item['device'], 'Living room');
        final id = item['id']! as String;
        expect(
          (await call('POST', '/admin/pairings/$id', admin, {
            'schema': 1,
            'decision': 'maybe',
          })).status,
          400,
        );
        expect(
          (await call('POST', '/admin/pairings/$id', admin, {
            'schema': 1,
            'decision': 'approve',
            'user': 'nobody',
          })).status,
          400,
        );
        expect(
          (await call('POST', '/admin/pairings/$id', admin, {
            'schema': 1,
            'decision': 'approve',
            'scopes': ['nonsense'],
          })).status,
          400,
        );
        final approved = await call('POST', '/admin/pairings/$id', admin, {
          'schema': 1,
          'decision': 'approve',
          'user': 'mila',
          'scopes': ['library'],
          'rating_cap': {'age': 7},
        });
        expect(approved.status, 204, reason: approved.text);
        expect(
          list((await call('GET', '/admin/pairings', admin)).json['items']),
          isEmpty,
        );
        expect(
          (await call('POST', '/admin/pairings/$id', admin, {
            'schema': 1,
            'decision': 'refuse',
          })).status,
          404,
        );
        final got = await raw(running, 'GET', poll);
        expect(got.status, 200, reason: got.text);
        expect(got.json['scopes'], ['library']);
        final seen = await raw(
          running,
          'GET',
          '$api/',
          headers: auth(got.json['token']! as String),
        );
        expect(map(map(seen.json['account'])['rating_cap'])['age'], 7);

        final (_, _) = await askToPair('Guest', ['library']);
        final guest = map(
          list(
            (await call('GET', '/admin/pairings', admin)).json['items'],
          ).single,
        )['id'];
        expect(
          (await call('POST', '/admin/pairings/$guest', admin, {
            'schema': 1,
            'decision': 'refuse',
          })).status,
          204,
        );
      },
    );
  });

  group('invitations', () {
    Map<String, Object?> invite({int devices = 2, List<String>? scopes}) => {
      'schema': 1,
      'user': 'mila',
      'scopes': scopes ?? ['library', 'saves'],
      'expires': rfc(now + 3600),
      'devices': devices,
      'note': 'For the guest room',
    };

    Future<Raw> redeem(String code, [List<String>? scopes]) => raw(
      running,
      'POST',
      '$api/pairing',
      json: {
        'schema': 1,
        'device': 'Guest phone',
        'scopes': scopes ?? ['library', 'saves'],
        'invitation': code,
      },
    );

    test(
      'are made, listed and redeemed by devices up to their count',
      () async {
        final made = await call('POST', '/admin/invitations', admin, invite());
        expect(made.status, 201, reason: made.text);
        final code = made.json['code']! as String;
        expect(code, matches(RegExp(r'^[A-Z2-9]{4}(-[A-Z2-9]{4}){3}$')));
        expect(made.json['link'], contains('?invitation=$code'));
        expect(made.json['used'], 0);
        expect(made.json['note'], 'For the guest room');

        final listed = await call('GET', '/admin/invitations', admin);
        expect(list(listed.json['items']), hasLength(1));

        for (var i = 0; i < 2; i++) {
          // Typed as a person would, in lower case without dashes
          final typed = i == 0 ? code : code.replaceAll('-', '').toLowerCase();
          final paired = await redeem(typed);
          expect(paired.status, 200, reason: paired.text);
          // An invitation approves at once: the first poll gives the token
          final got = await raw(running, 'GET', paired.json['poll']! as String);
          expect(got.status, 200, reason: got.text);
          expect(got.json['scopes'], ['library', 'saves']);
          final token = got.json['token']! as String;
          expect((await call('GET', '/saves', token)).status, 200);
        }
        final devices = await call('GET', '/admin/devices?user=mila', admin);
        final byInvitation = [
          for (final d in list(devices.json['items']))
            if (map(d)['invitation'] == made.json['id']) map(d)['device'],
        ];
        expect(byInvitation, ['Guest phone', 'Guest phone']);
        // Used up: gone, and no longer listed
        final used = await redeem(code);
        expect(used.status, 410);
        expect(
          list((await call('GET', '/admin/invitations', admin)).json['items']),
          isEmpty,
        );
      },
    );

    test(
      'are narrowed to what the device asks and the invitation holds',
      () async {
        final made = await call(
          'POST',
          '/admin/invitations',
          admin,
          invite(scopes: ['library']),
        );
        final code = made.json['code']! as String;
        final none = await redeem(code, ['saves']);
        expect(none.status, 400, reason: none.text);
        final paired = await redeem(code, ['library', 'saves']);
        expect(paired.status, 200);
        final got = await raw(running, 'GET', paired.json['poll']! as String);
        expect(got.json['scopes'], ['library']);
      },
    );

    test('are revoked, and expire', () async {
      final made = await call('POST', '/admin/invitations', admin, invite());
      final code = made.json['code']! as String;
      final id = made.json['id']! as String;
      expect(
        (await call('DELETE', '/admin/invitations/$id', admin)).status,
        204,
      );
      expect(
        (await call('DELETE', '/admin/invitations/$id', admin)).status,
        404,
      );
      expect((await redeem(code)).status, 410);

      final second = await call('POST', '/admin/invitations', admin, invite());
      now += 7200;
      expect((await redeem(second.json['code']! as String)).status, 410);
    });

    test('are refused for what is wrong with them', () async {
      Future<void> refused(Map<String, Object?> change) async {
        final answer = await call('POST', '/admin/invitations', admin, {
          ...invite(),
          ...change,
        });
        expect(answer.status, 400, reason: '$change: ${answer.text}');
      }

      await refused({'user': 'nobody'});
      await refused({'scopes': <String>[]});
      await refused({
        'scopes': ['cheats'],
      }); // the account does not hold it all
      await refused({'expires': rfc(now - 1)});
      await refused({'expires': rfc(now + 31 * 86400)});
      await refused({'expires': 'tomorrow'});
      await refused({'devices': 0});
      await refused({'devices': 101});
      await refused({'note': 'line\nbreak'});
      await refused({
        'rating_cap': {'age': -1},
      });
    });

    test('are guessed at a limited rate', () async {
      var last = 0;
      for (var i = 0; i < 12; i++) {
        last = (await redeem('AAAA-BBBB-CCCC-DDDD')).status;
        if (last == 429) {
          break;
        }
        expect(last, 410);
      }
      expect(last, 429);
    });
  });

  group('the administration', () {
    test('is for the scope `admin`, and for a server that has one', () async {
      expect((await raw(running, 'GET', '$api/admin/users')).status, 401);
      expect((await call('GET', '/admin/users', user)).status, 403);
      expect((await call('PUT', '/admin/users', admin)).status, 405);
      expect((await call('GET', '/admin/nothing', admin)).status, 404);
      await running.stop();
      running = await start(pairs: true);
      final token = tokenOf(running, 'phone', ['library', 'admin']);
      expect((await call('GET', '/admin/users', token)).status, 404);
      final seen = await raw(running, 'GET', '$api/', headers: auth(token));
      expect(map(seen.json['features'])['admin'], 0);
    });
  });
}
