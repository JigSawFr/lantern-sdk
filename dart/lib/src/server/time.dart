// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// Dates: RFC 3339 read to Unix seconds, and Unix seconds written as RFC 3339
/// and as an HTTP date.
library;

final RegExp _rfc3339 = RegExp(
  r'^(\d{4})-(\d{2})-(\d{2})[Tt](\d{2}):(\d{2}):(\d{2})(?:\.\d+)?'
  r'(?:[Zz]|([+-])(\d{2}):(\d{2}))$',
);

String _two(int n) => n.toString().padLeft(2, '0');

/// Unix seconds as `2026-10-10T12:00:00Z`.
String formatRfc3339(int unix) {
  final t = DateTime.fromMillisecondsSinceEpoch(unix * 1000, isUtc: true);
  return '${t.year.toString().padLeft(4, '0')}-${_two(t.month)}-${_two(t.day)}'
      'T${_two(t.hour)}:${_two(t.minute)}:${_two(t.second)}Z';
}

/// Unix seconds as an HTTP date (`Sun, 06 Nov 1994 08:49:37 GMT`).
String formatHttpDate(int unix) {
  const days = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'];
  const months = [
    'Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', //
    'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec',
  ];
  final t = DateTime.fromMillisecondsSinceEpoch(unix * 1000, isUtc: true);
  return '${days[t.weekday - 1]}, ${_two(t.day)} ${months[t.month - 1]} '
      '${t.year.toString().padLeft(4, '0')} '
      '${_two(t.hour)}:${_two(t.minute)}:${_two(t.second)} GMT';
}

/// An RFC 3339 date as Unix seconds; `null` when it is not one.
int? parseRfc3339(String text) {
  final m = _rfc3339.firstMatch(text);
  if (m == null) {
    return null;
  }
  final month = int.parse(m[2]!);
  final day = int.parse(m[3]!);
  final hour = int.parse(m[4]!);
  final minute = int.parse(m[5]!);
  final second = int.parse(m[6]!);
  if (month < 1 ||
      month > 12 ||
      day < 1 ||
      day > 31 ||
      hour > 23 ||
      minute > 59 ||
      second > 60) {
    return null;
  }
  var unix =
      DateTime.utc(
        int.parse(m[1]!),
        month,
        day,
        hour,
        minute,
        second > 59 ? 59 : second,
      ).millisecondsSinceEpoch ~/
      1000;
  if (second == 60) {
    unix += 1;
  }
  if (m[7] != null) {
    final offset = int.parse(m[8]!) * 3600 + int.parse(m[9]!) * 60;
    unix -= m[7] == '+' ? offset : -offset;
  }
  return unix;
}
