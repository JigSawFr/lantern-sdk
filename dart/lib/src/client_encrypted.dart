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
  }) async {
    final header = await newHeader(key, _options.entropy);
    final sealed = await encryptBackup(key, archive, header);
    return _saveUploadResumable(
      titleId,
      sealed,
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
    final sink = MemorySink();
    await saveDownload(save, sink);
    return decryptBackup(key, sink.bytes);
  }
}
