// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

part of 'client.dart';

/// Backups encrypted on the device (SPEC.md § 9.4): the archive is sealed
/// with a [SaveKey] before it leaves, and opened after it comes back; the
/// server keeps bytes it cannot read, and the key never leaves the device
/// (L-9.4-2).
extension ClientEncryptedSaves on Client {
  /// Sends a backup encrypted on the device, in one request: [archive] is
  /// sealed with [key] (a new file key and nonce each time, from the client's
  /// entropy), the bytes and `Content-Digest` are the encrypted ones, the key
  /// id goes in `Lantern-Save-Encryption`. `meta.profile` and `meta.note` stay
  /// in clear: leave them out unless the user wants them shown (L-9.4-6).
  ///
  /// Throws as [saveUpload].
  Future<Save> saveUploadEncrypted(
    String titleId,
    Uint8List archive,
    SaveKey key, {
    SaveMeta meta = const SaveMeta(),
    String? platform,
  }) async {
    final header = await newHeader(key, _options.entropy);
    final sealed = await encryptBackup(key, archive, header);
    return _saveUpload(titleId, sealed, meta, platform, key.keyId);
  }

  /// Sends a backup encrypted on the device by resumable upload (SPEC.md
  /// § 9.3): as [saveUploadResumable], on the encrypted bytes.
  Future<Save> saveUploadEncryptedResumable(
    String titleId,
    Uint8List archive,
    SaveKey key, {
    SaveMeta meta = const SaveMeta(),
    String? platform,
    int retries = 3,
  }) => saveUploadEncryptedResumableFrom(
    titleId,
    archive.length,
    (start, end) async => Uint8List.sublistView(archive, start, end),
    key,
    meta: meta,
    platform: platform,
    retries: retries,
  );

  /// As [saveUploadEncryptedResumable], from an archive of [length] bytes that
  /// [read] gives by range (`start` included, `end` excluded; a file read with
  /// `RandomAccessFile`): the archive is read and sealed one chunk at a time,
  /// so neither it nor the encrypted backup is held whole. It is read twice,
  /// once for the backup's SHA-256 and once to send it.
  Future<Save> saveUploadEncryptedResumableFrom(
    String titleId,
    int length,
    Future<Uint8List> Function(int start, int end) read,
    SaveKey key, {
    SaveMeta meta = const SaveMeta(),
    String? platform,
    int retries = 3,
  }) async {
    final header = await newHeader(key, _options.entropy);
    final source = await SealedSource.open(key, header, length, read);
    return _saveUploadResumable(
      titleId,
      source.size,
      await source.sha256Hex(),
      source.readAt,
      meta,
      platform,
      retries,
      key.keyId,
    );
  }

  /// A backup encrypted on the device: its bytes checked against its `sha256`
  /// and `size`, then opened with [key]. The archive comes back only when
  /// every chunk opened.
  ///
  /// Throws a [RefusedBackupException] for a backup that is not of this scheme
  /// or this key, or that does not open (restore nothing of it, L-9.4-1); any
  /// error of [saveDownload].
  Future<Uint8List> saveDownloadEncrypted(Save save, SaveKey key) async {
    final archive = BytesBuilder(copy: false);
    await saveDownloadEncryptedTo(save, key, MemorySink(), (chunk) async {
      archive.add(chunk);
    });
    return archive.takeBytes();
  }

  /// As [saveDownloadEncrypted], with the encrypted bytes held by [sink] (a
  /// `FileSink` keeps them on disk) and the archive given to [write] a chunk at
  /// a time: neither is held whole in memory. Returns the archive's size.
  ///
  /// A chunk is written once it opens: when this throws, what [write] got is
  /// not an archive. Write to a temporary file and keep it only on success
  /// (L-9.4-1).
  Future<int> saveDownloadEncryptedTo(
    Save save,
    SaveKey key,
    DownloadSink sink,
    Future<void> Function(Uint8List chunk) write,
  ) async {
    final encryption = save.encryption;
    if (encryption == null) {
      throw const RefusedBackupException(
        'not a backup encrypted with lantern-save-e2e-1',
      );
    }
    if (encryption.scheme != e2eScheme) {
      throw RefusedBackupException(
        'the scheme ${encryption.scheme}, not $e2eScheme',
      );
    }
    if (encryption.keyId != key.keyId) {
      throw RefusedBackupException(
        'a backup of the key ${encryption.keyId}, not of ${key.keyId}',
      );
    }
    await saveDownload(save, sink);
    var written = 0;
    await for (final chunk in decryptStream(key, sink.held())) {
      await write(chunk);
      written += chunk.length;
    }
    return written;
  }
}
