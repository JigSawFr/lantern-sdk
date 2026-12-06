// SPDX-License-Identifier: MIT

namespace Lantern;

public sealed partial class LanternClient
{
    /// <summary>
    /// Encrypts a save's archive with <paramref name="key"/> on the device and uploads it (SPEC.md § 9.4): the
    /// server holds a backup it cannot read, under the key's id.
    /// </summary>
    public Task<Save> SaveUploadEncryptedAsync(
        string titleId,
        ReadOnlyMemory<byte> archive,
        SaveKey key,
        SaveMeta? meta = null,
        string? platform = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(key);
        var sealedBytes = E2e.Encrypt(key, archive.ToArray(), E2e.NewHeader(key, _options.Entropy));
        return SaveUploadCoreAsync(titleId, sealedBytes, meta ?? new SaveMeta(), platform, key.KeyId, cancellationToken);
    }

    /// <summary>The same, in chunks that resume after a cut connection (SPEC.md § 9.3).</summary>
    public Task<Save> SaveUploadEncryptedResumableAsync(
        string titleId,
        ReadOnlyMemory<byte> archive,
        SaveKey key,
        SaveMeta? meta = null,
        string? platform = null,
        int retries = 3,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(key);
        var sealedBytes = E2e.Encrypt(key, archive.ToArray(), E2e.NewHeader(key, _options.Entropy));
        return SaveUploadResumableCoreAsync(titleId, sealedBytes, meta ?? new SaveMeta(), platform, retries, key.KeyId, cancellationToken);
    }

    /// <summary>Downloads a backup and decrypts it with <paramref name="key"/>: the save's zip archive.</summary>
    /// <exception cref="RefusedBackupException">It is not an encrypted backup of this key, or it was changed.</exception>
    public async Task<byte[]> SaveDownloadEncryptedAsync(Save save, SaveKey key, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(save);
        ArgumentNullException.ThrowIfNull(key);
        var encryption = save.Encryption
            ?? throw new RefusedBackupException("not a backup encrypted with lantern-save-e2e-1");
        if (encryption.Scheme != Documents.E2eScheme)
        {
            throw new RefusedBackupException(Text.Format($"the scheme {encryption.Scheme}, not {Documents.E2eScheme}"));
        }

        if (encryption.KeyId != key.KeyId)
        {
            throw new RefusedBackupException(Text.Format($"a backup of the key {encryption.KeyId}, not of {key.KeyId}"));
        }

        var sink = new MemorySink();
        await SaveDownloadAsync(save, sink, false, cancellationToken).ConfigureAwait(false);
        return E2e.Decrypt(key, sink.Bytes);
    }
}
