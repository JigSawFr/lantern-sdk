// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// The core that does no input and output: bytes, digests, canonical JSON,
// `uid`, the `schema` rule, error answers, the limits of SPEC.md § 13 and the
// vocabularies.

import 'dart:convert';
import 'dart:typed_data';

import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:lantern_protocol/limits.dart' as limits;
import 'package:lantern_protocol/profiles.dart' as profiles;
import 'package:lantern_protocol/variants.dart';
import 'package:test/test.dart';

Uint8List utf8Bytes(String text) => Uint8List.fromList(utf8.encode(text));

void main() {
  group('bytes', () {
    test('hex and base64 round-trip', () {
      for (final sample in ['', 'f', 'fo', 'foo', 'foob', 'fooba', 'foobar']) {
        final bytes = utf8Bytes(sample);
        expect(fromBase64(toBase64(bytes)), bytes);
        expect(fromHex(toHex(bytes)), bytes);
      }
      expect(toBase64(utf8Bytes('foobar')), 'Zm9vYmFy');
      expect(toBase64(utf8Bytes('fo')), 'Zm8=');
      expect(toHex([0, 15, 255]), '000fff');
    });

    test('what is not hex or base64 is refused', () {
      expect(fromBase64('Zm8'), isNull);
      expect(fromBase64('Zm=8'), isNull);
      expect(fromBase64('Zg==Zg=='), isNull);
      expect(fromBase64('Zh=='), isNull, reason: 'bits left over');
      expect(fromBase64('Zm 8'), isNull);
      expect(fromHex('abc'), isNull);
      expect(fromHex('zz'), isNull);
      expect(fromHex('ABcd'), Uint8List.fromList([0xab, 0xcd]));
    });

    test('base64url without padding, canonical only', () {
      expect(fromBase64Url('Zm8'), utf8Bytes('fo'));
      expect(fromBase64Url('-_8'), Uint8List.fromList([0xfb, 0xff]));
      expect(fromBase64Url('Zm8='), isNull);
      expect(fromBase64Url('Zm9vY'), isNull);
      expect(fromBase64Url('Zh'), isNull, reason: 'bits left over');
      expect(fromBase64Url('a+b/'), isNull);
    });
  });

  group('digest', () {
    final hello = utf8Bytes('hello');
    const helloSha =
        '2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824';

    test('SHA-256, whole and as the bytes come', () {
      expect(sha256Hex(hello), helloSha);
      expect(sha256Hex(const []), startsWith('e3b0c44298fc1c14'));
      final sink = Sha256Sink()
        ..add(utf8Bytes('he'))
        ..add(utf8Bytes('llo'));
      expect(sink.closeHex(), helloSha);
      expect(sink.closeHex(), helloSha, reason: 'closing again gives the same');
      expect(() => sink.add([1]), throwsStateError);
    });

    test('the digest fields', () {
      final field = contentDigest(hello);
      expect(digestSha256(field), helloSha);
      expect(formatDigest(helloSha), field);
      expect(digestSha256(null), isNull);
      expect(digestSha256('sha-256=:AAAA:'), isNull);
      expect(digestSha256('md5=:AAAA:'), isNull);
      expect(digestSha256('sha-256=bad'), isNull);
      expect(formatDigest('zz'), isNull);
      expect(formatDigest('ab'), isNull);
      final both = 'md5=:AAAA:, sha-256=:${toBase64(sha256(hello))}:;x=1';
      expect(digestSha256(both), helloSha);
      expect(parseDigest(both).map((m) => m.algorithm), ['md5', 'sha-256']);
    });
  });

  group('canonical JSON', () {
    test('members sorted as UTF-16 code units', () {
      // U+FF5E (a BMP character) sorts after U+1F600 (a surrogate pair) in UTF-16? No:
      // the pair starts with 0xD83D, below 0xFF5E
      final value = {'～': 1, '\u{1f600}': 2, 'b': 3, 'a': 4, '': 5};
      expect(canonicalJson(value), '{"":5,"a":4,"b":3,"\u{1f600}":2,"～":1}');
    });

    test('strings escape only what JSON must', () {
      expect(
        canonicalJson('a"b\\c\n\t\r\b\f\u0001\u001f/\u007fé'),
        '"a\\"b\\\\c\\n\\t\\r\\b\\f\\u0001\\u001f/\u007fé"',
      );
    });

    test('numbers as ECMAScript writes them', () {
      expect(canonicalJson(1.0), '1');
      expect(canonicalJson(-0.0), '0');
      expect(canonicalJson(0.1), '0.1');
      expect(canonicalJson(1e21), '1e+21');
      expect(canonicalJson(1e20), '100000000000000000000');
      expect(canonicalJson(1e-6), '0.000001');
      expect(canonicalJson(1e-7), '1e-7');
      expect(canonicalJson(123456789012345680000.0), '123456789012345680000');
      expect(canonicalJson(1.5e300), '1.5e+300');
      expect(canonicalJson(-1234.5), '-1234.5');
      expect(canonicalJson(0.000123), '0.000123');
      expect(canonicalJson(9007199254740991), '9007199254740991');
    });

    test('what is not JSON is refused', () {
      expect(
        () => canonicalJson(double.nan),
        throwsA(isA<DocumentException>()),
      );
      expect(
        () => canonicalJson(double.infinity),
        throwsA(isA<DocumentException>()),
      );
      expect(() => canonicalJson(Object()), throwsA(isA<DocumentException>()));
      expect(() => canonicalJson({1: 2}), throwsA(isA<DocumentException>()));
      Object? deep = 0;
      for (var i = 0; i < 600; i++) {
        deep = [deep];
      }
      expect(() => canonicalJson(deep), throwsA(isA<DocumentException>()));
    });

    test('the bytes are the text in UTF-8', () {
      expect(canonicalBytes({'é': 1}), utf8Bytes('{"é":1}'));
    });
  });

  group('SPKI', () {
    test('what is not a certificate is refused', () {
      expect(
        () => spkiSha256Pem('nothing'),
        throwsA(isA<CertificateException>()),
      );
      expect(
        () => spkiSha256(
          Uint8List.fromList([0x30, 0x84, 0xff, 0xff, 0xff, 0xff]),
        ),
        throwsA(isA<CertificateException>()),
      );
      expect(
        () => spkiSha256(Uint8List(0)),
        throwsA(isA<CertificateException>()),
      );
      expect(
        () => spkiSha256(Uint8List.fromList([0x31, 0x00])),
        throwsA(isA<CertificateException>()),
      );
    });

    test('short form and pin', () {
      const full =
          '79315e024cf7f6e0f2553884fd098ac59df2e2a72f139d8e03b6ee62a2d13fd0';
      expect(shortFingerprint(full), '7931 5E02 4CF7 F6E0');
      expect(shortFingerprint('79315e'), isNull);
      expect(checkPin(full, full.toUpperCase()), isTrue);
      expect(checkPin(full, '0' * 64), isFalse);
      expect(
        PinMismatchException(full, '0' * 64).message,
        contains('7931 5E02 4CF7 F6E0'),
      );
    });
  });

  group('uid', () {
    test('version 4 and 7', () {
      final v4 = uuidV4(List<int>.filled(16, 0xff));
      expect(v4, 'ffffffff-ffff-4fff-bfff-ffffffffffff');
      expect(isUuid(v4), isTrue);
      final v7 = uuidV7(0x0123456789ab, List<int>.filled(10, 0));
      expect(v7, '01234567-89ab-7000-8000-000000000000');
      expect(isUuid(v7.toUpperCase()), isTrue);
      expect(isUuid('not-a-uuid'), isFalse);
      expect(isUuid('ffffffff-ffff-4fff-bfff-fffffffffffg'), isFalse);
      expect(() => uuidV4([1]), throwsArgumentError);
      expect(
        () => uuidV7(0x1000000000000, List<int>.filled(10, 0)),
        throwsArgumentError,
      );
    });
  });

  group('the schema rule', () {
    Map<String, Object?> page(int schema) => {
      'schema': schema,
      'items': <Object?>[],
      'next': null,
      'from_the_future': {
        'a': [1, 2],
      },
    };

    test('a newer schema is absent, not an error', () {
      expect(readDocument(page(2), AppsPage.fromJson), isNull);
      expect(readDocument(page(1), AppsPage.fromJson), isNotNull);
      expect(isNewer(page(2), 1), isTrue);
      expect(isNewer(page(1), 1), isFalse);
      expect(
        parseDocument(utf8Bytes(jsonEncode(page(9))), AppsPage.fromJson),
        isNull,
      );
    });

    test('a field it does not know is kept, and written back', () {
      final read = readDocument(page(1), AppsPage.fromJson)!;
      expect(read.toJson(), page(1));
    });

    test('without a schema, or with a wrong one, it is refused', () {
      for (final bad in <Object?>[
        <String, Object?>{},
        {'schema': 0},
        {'schema': '1'},
        {'schema': 1.5},
        [1],
        null,
      ]) {
        expect(
          () => readDocument(bad, AppsPage.fromJson),
          throwsA(isA<DocumentException>()),
          reason: '$bad',
        );
      }
    });

    test('a document of the wrong shape says where', () {
      final bad = {
        'schema': 1,
        'items': [
          {'id': 1},
        ],
      };
      expect(
        () => readDocument(bad, AppsPage.fromJson, location: 'apps'),
        throwsA(
          isA<DocumentException>()
              .having((e) => e.field, 'field', 'apps')
              .having((e) => e.message, 'message', contains('items[0]')),
        ),
      );
    });

    test('NewerSchemaException says it is absent', () {
      expect(
        const NewerSchemaException('apps', 3).message,
        contains('treated as absent'),
      );
    });
  });

  group('error answers', () {
    List<int> body(Map<String, Object?> m) => utf8.encode(jsonEncode(m));

    test('a status gives its kind, whatever the code', () {
      final gone = problemError(
        410,
        body({
          'schema': 1,
          'status': 410,
          'code': 'gone',
          'detail': 'cursor expired',
        }),
      );
      expect(gone.kind, ProblemKind.gone);
      expect(gone.code, 'gone');
      expect(gone.detail, 'cursor expired');
      expect(gone.message, '410 gone: cursor expired');
      final other = problemError(
        404,
        body({'schema': 1, 'status': 404, 'code': 'a_code_from_the_future'}),
      );
      expect(other.kind, ProblemKind.notFound);
      expect(other.code, isNull);
      expect(other.problem?.code, 'a_code_from_the_future');
    });

    test('401 and 403 are read by their code', () {
      ProblemKind kind(int status, String code) => problemError(
        status,
        body({'schema': 1, 'status': status, 'code': code}),
      ).kind;
      expect(kind(401, 'signature_required'), ProblemKind.signatureRequired);
      expect(kind(401, 'signature_invalid'), ProblemKind.signatureInvalid);
      expect(kind(401, 'signature_expired'), ProblemKind.signatureExpired);
      expect(kind(401, 'signature_replayed'), ProblemKind.signatureReplayed);
      expect(kind(401, 'unauthorized'), ProblemKind.unauthorized);
      expect(kind(403, 'account_frozen'), ProblemKind.accountFrozen);
      expect(kind(403, 'forbidden'), ProblemKind.forbidden);
      expect(ProblemKind.signatureReplayed.isSignature, isTrue);
      expect(ProblemKind.unauthorized.isSignature, isFalse);
    });

    test('an unreadable body still gives the status', () {
      expect(
        problemError(500, utf8.encode('<html>')).kind,
        ProblemKind.serverError,
      );
      expect(problemError(503, const []).kind, ProblemKind.unavailable);
      expect(problemError(429, const []).kind, ProblemKind.slowDown);
      expect(problemError(405, const []).kind, ProblemKind.badRequest);
      expect(problemError(302, const []).kind, ProblemKind.other);
      expect(problemError(404, const []).message, '404 error');
    });

    test('Retry-After is seconds, or nothing', () {
      expect(problemError(429, const [], '30').retryAfter, 30);
      expect(problemError(429, const [], ' 7 ').retryAfter, 7);
      expect(
        problemError(429, const [], 'Wed, 21 Oct 2026').retryAfter,
        isNull,
      );
      expect(problemError(429, const [], '-1').retryAfter, isNull);
      expect(problemError(429, const [], '12345678901').retryAfter, isNull);
    });

    test('detail is for people: bounded, without control characters', () {
      final long = 'x' * 2000;
      final e = problemError(
        400,
        body({
          'schema': 1,
          'status': 400,
          'code': 'bad_request',
          'detail': '\u001b[31m$long',
        }),
      );
      expect(e.detail, hasLength(512));
      expect(e.detail, isNot(contains('\u001b')));
      final title = problemError(
        400,
        body({
          'schema': 1,
          'status': 400,
          'code': 'bad_request',
          'title': 'Bad',
        }),
      );
      expect(title.detail, 'Bad');
    });
  });

  group('limits (SPEC.md § 13)', () {
    Object? load(String text) =>
        limits.loadJson(utf8Bytes(text), limits.jsonDocument);
    void refused(Object? input, [Pattern? why]) => expect(
      () => input is String
          ? load(input)
          : limits.loadJson(input! as Uint8List, 100),
      throwsA(
        isA<DocumentException>().having(
          (e) => e.message,
          'message',
          contains(why ?? ''),
        ),
      ),
    );

    test('a document within the limits is read', () {
      expect(
        load('{"schema": 1, "items": [1, 2.5, "é"]}'),
        isA<Map<String, Object?>>(),
      );
    });

    test('nesting beyond 16 is refused before it is parsed', () {
      expect(limits.jsonDepth('[[[]]] "[[[["'), 3);
      expect(load('[' * 16 + ']' * 16), isNotNull);
      refused('[' * 17 + ']' * 17, 'nested deeper than 16');
    });

    test('I-JSON: names given twice, integers beyond 2^53 - 1', () {
      refused('{"a": 1, "a": 2}', 'twice');
      refused('{"a": {"b": 1}, "c": {"b": 1, "b": 2}}', 'twice');
      expect(load('{"a": {"b": 1}, "c": {"b": 1}}'), isNotNull);
      refused('{"a": 9007199254740992}', 'beyond 2**53');
      refused('[-9007199254740993]', 'beyond 2**53');
      refused('[123456789012345678901234567890]', 'beyond 2**53');
      expect(load('[9007199254740991, 1e300, 1.5]'), isNotNull);
      expect(limits.ijsonProblem('{"a\\"b": 1, "a\\"b": 2}'), isNotNull);
    });

    test('a byte order mark, bad UTF-8, a lone surrogate, and not JSON', () {
      refused(
        Uint8List.fromList([0xef, 0xbb, 0xbf, 0x7b, 0x7d]),
        'byte order mark',
      );
      refused(Uint8List.fromList([0x22, 0xff, 0x22]), 'UTF-8');
      refused(r'["\ud800"]', 'surrogate');
      refused(r'{"\udc00": 1}', 'surrogate');
      expect(load(r'["😀"]'), isNotNull);
      refused('{"a": ', 'not JSON');
      refused(Uint8List(101), 'above 100');
    });

    test('strings and lists have their bounds', () {
      refused('{"x": "${'a' * 4097}"}', '4097 bytes');
      expect(load('{"x": "${'a' * 4096}"}'), isNotNull);
      // Bytes, not characters
      refused('{"x": "${'é' * 2049}"}', '4098 bytes');
      refused('{"name": "${'a' * 513}"}', 'above 512');
      refused('{"note": "${'a' * 121}"}', 'above 120');
      refused('{"profile": "${'a' * 65}"}', 'above 64');
      refused('{"tags": ["${'a' * 65}"]}', 'above 64');
      expect(
        load('{"text": "${'a' * 5000}"}'),
        isNotNull,
        reason: 'a cheat set is its own bound',
      );
      refused('{"tags": [${List.filled(33, '"a"').join(',')}]}', '33 items');
      refused('{"accept": [${List.filled(33, '"a"').join(',')}]}', '33 items');
      refused('{"items": [${List.filled(1001, '1').join(',')}]}', '1001 items');
    });

    test('the files a port requires are counted through the groups', () {
      String file(String n) => '{"path": "$n"}';
      final many = List.generate(257, (i) => file('f$i')).join(',');
      refused('{"port": {"requires_data": [$many]}}', '257 files');
      final groups =
          '{"one_of": [[${List.generate(200, (i) => file('a$i')).join(',')}], '
          '[${List.generate(57, (i) => file('b$i')).join(',')}]]}';
      refused('{"port": {"requires_data": [$groups]}}', '257 files');
      expect(load('{"port": {"requires_data": [${file('a')}]}}'), isNotNull);
    });

    test('clip and printable keep to characters', () {
      expect(limits.clip('héllo', 2), 'h');
      expect(limits.clip('héllo', 3), 'hé');
      expect(limits.clip('😀😀', 5), '😀');
      expect(limits.clip('abc', 10), 'abc');
      expect(limits.printable('a\u0000b\nc\u007fd\u009fe', 100), 'ab\ncde');
      expect(limits.utf8Length('a€😀'), 1 + 3 + 4);
    });
  });

  group('vocabularies', () {
    final package = {
      'format': 'zip',
      'size': 1,
      'sha256': '0' * 64,
      'manifest_sha256': '0' * 64,
      'file': 'f',
    };
    test('an unknown kind is an app, an unknown assets is user_owned', () {
      Homebrew homebrew(String? kind) => Homebrew.fromJson({
        'id': 'org.example.tool',
        'platform': 'switch',
        'kind': ?kind,
        'name': 'Tool',
        'version': '1.0',
        'build': 1,
        'package': package,
      });
      expect(homebrew('emulator').effectiveKind, 'emulator');
      expect(homebrew('hologram').effectiveKind, 'app');
      expect(homebrew(null).effectiveKind, 'app');
    });

    test('an unknown assets is user_owned', () {
      Port port(String assets) => Port.fromJson({
        'original': {'name': 'Old Game'},
        'engine': {'name': 'engine', 'version': '1'},
        'data_root': '/switch/x/',
        'assets': assets,
        'requires_data': <Object?>[],
      });
      expect(port('free_external').effectiveAssets, 'free_external');
      expect(port('from_the_future').effectiveAssets, 'user_owned');
    });

    test('an unknown genre is other, once', () {
      final h = Homebrew.fromJson({
        'id': 'org.example.tool',
        'platform': 'switch',
        'name': 'Tool',
        'genres': ['puzzle', 'time-travel', 'time-travel', 'wombat'],
        'version': '1.0',
        'build': 1,
        'package': package,
      });
      expect(h.effectiveGenres, ['puzzle', 'other']);
      expect(h.genres, ['puzzle', 'time-travel', 'time-travel', 'wombat']);
    });

    test('ids', () {
      expect(isHomebrewId('org.example.tool'), isTrue);
      expect(isHomebrewId('tool'), isFalse);
      expect(isHomebrewId('Org.example'), isFalse);
      expect(isHomebrewId('${'a' * 120}.bbbbbbb'), isTrue);
      expect(isHomebrewId('${'a' * 130}.b'), isFalse);
      expect(isPlatform('switch'), isTrue);
      expect(isPlatform('Switch'), isFalse);
      expect(kinds, contains('sysmodule'));
      expect(families, hasLength(16));
      expect(codeAlphabet, hasLength(32));
    });
  });

  group('profiles', () {
    test('the Switch is complete, the others are drafts, some have none', () {
      expect(profiles.profile('switch')?.draft, isFalse);
      expect(profiles.profile('linux')?.draft, isTrue);
      expect(profiles.profile('xbox'), isNull);
      expect(profiles.openPlatforms, contains('xbox'));
      expect(profiles.profile('linux')?.installsApps, isFalse);
      expect(profiles.profile('android')?.dataAreas, isNull);
    });

    test('ids of a platform', () {
      expect(profiles.titleIdOk('switch', '0100ABCD00010000'), isTrue);
      expect(profiles.titleIdOk('switch', '0100ABCD00010800'), isFalse);
      expect(profiles.titleIdOk('xbox', 'whatever-1'), isTrue);
      expect(profiles.titleIdOk('xbox', 'what ever'), isFalse);
      expect(profiles.appIdOk('switch', '0100ABCD00010800', 'update'), isTrue);
      expect(profiles.appIdOk('switch', '0100ABCD00010800', 'base'), isFalse);
      expect(profiles.appIdOk('switch', '0100ABCD00010800'), isTrue);
      expect(profiles.appIdOk('vita', 'PCSE00000', 'base'), isTrue);
      expect(profiles.appIdOk('3ds', '0004000E00012345', 'update'), isTrue);
    });

    test('Switch ids', () {
      expect(profiles.switchIds('0100ABCD00010800'), (
        '0100ABCD00010000',
        profiles.SwitchKind.update,
      ));
      expect(profiles.switchIds('0100ABCD00010000'), (
        '0100ABCD00010000',
        profiles.SwitchKind.base,
      ));
      expect(profiles.switchIds('0100ABCD00010001'), (
        '0100ABCD00010000',
        profiles.SwitchKind.dlc,
      ));
      expect(profiles.switchUpdateId('0100ABCD00010000'), '0100ABCD00010800');
      expect(profiles.switchUpdateId('FFFFFFFFFFFFE000'), isNotEmpty);
      expect(
        () => profiles.switchIds('0100abcd00010000'),
        throwsA(isA<DocumentException>()),
      );
      expect(
        () => profiles.switchUpdateId('0100ABCD00010800'),
        throwsA(isA<DocumentException>()),
      );
    });

    test('paths', () {
      final p = profiles.profile('switch')!;
      expect(
        profiles.singleFilePath(p, 'nro', 'org.example.tool', 'tool.nro'),
        '/switch/org.example.tool/org.example.tool.nro',
      );
      expect(
        profiles.singleFilePath(p, 'ovl', 'x.y', 'a.ovl'),
        '/switch/.overlays/a.ovl',
      );
      expect(profiles.singleFilePath(p, 'zip', 'x.y', 'a.zip'), isNull);
      expect(profiles.singleFilePath(p, 'exe', 'x.y', 'a.exe'), isNull);
      final (free, consent) = profiles.roots(p, 'x.y');
      expect(free, ['/switch/x.y/', '/config/x.y/']);
      expect(consent, ['/atmosphere/', '/switch/.overlays/']);
    });

    test('cheat paths', () {
      expect(
        profiles.cheatPath(
          'switch',
          '0100ABCD00010000',
          buildId: 'AABBCCDDEEFF00112233445566778899',
        ),
        '/atmosphere/contents/0100ABCD00010000/cheats/AABBCCDDEEFF0011.txt',
      );
      expect(
        profiles.cheatPath('3ds', '0004000000012345'),
        '/cheats/0004000000012345.txt',
      );
      expect(
        () => profiles.cheatPath('switch', '0100ABCD00010000'),
        throwsA(isA<DocumentException>()),
      );
      expect(
        () => profiles.cheatPath('linux', 'x'),
        throwsA(isA<DocumentException>()),
      );
    });

    test('versions', () {
      expect(profiles.switchVersionCode('v196608'), 196608);
      expect(profiles.switchVersionCode(' 65536 '), 65536);
      expect(
        () => profiles.switchVersionCode('v4294967296'),
        throwsA(isA<DocumentException>()),
      );
      expect(
        () => profiles.switchVersionCode('v'),
        throwsA(isA<DocumentException>()),
      );
      expect(profiles.appVerCode('01.23'), 123);
      expect(
        () => profiles.appVerCode('1.23'),
        throwsA(isA<DocumentException>()),
      );
      expect(profiles.n3dsVersionName(2069), '2.1.5');
      expect(
        () => profiles.n3dsVersionName(65536),
        throwsA(isA<DocumentException>()),
      );
    });
  });

  group('variants', () {
    test('a package named [LZ4] takes the firmware layer', () {
      expect(requiresOfName('switch', 'Game [LZ4].NSP'), switchLz4Requires);
      expect(requiresOfName('switch', 'dir/Game [lz4].nsp'), switchLz4Requires);
      expect(requiresOfName('switch', 'Game.nsp'), isNull);
      expect(requiresOfName('3ds', 'Game [LZ4].nsp'), isNull);
      expect(requiresOfName('switch', 'Game [LZ4].nsz'), isNull);
    });

    test('requires without duplicates, in order', () {
      expect(uniqueTokens(['b', 'a', 'b', 'c', 'a']), ['b', 'a', 'c']);
    });
  });

  group('errors', () {
    test('each says what happened', () {
      expect(const DocumentException('no', 'a.b').toString(), 'a.b: no');
      expect(const DocumentException('no').toString(), 'no');
      expect(const TransportException('down').toString(), 'transport: down');
      expect(const IntegrityException('size').toString(), 'integrity: size');
      expect(
        const GenerationChangedException('a', 'b').message,
        contains('generation a is now b'),
      );
      expect(const UnexpectedResponseException('a redirect', 302).status, 302);
      expect(
        const ConsentRequiredException('x').toString(),
        contains('consent'),
      );
      expect(
        const RefusedBackupException('x').toString(),
        contains('refused backup'),
      );
      expect(
        const InsecureTransportException('x').toString(),
        contains('insecure'),
      );
    });
  });
}
