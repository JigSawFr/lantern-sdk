// SPDX-License-Identifier: MIT

using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

namespace Lantern;

/// <summary>What a save's upload says about it (SPEC.md § 9.1); every field is optional.</summary>
public sealed partial record SaveMeta
{
    /// <summary><c>account</c>, <c>device</c>, <c>bcat</c>, <c>cache</c> or <c>other</c>.</summary>
    public string? Kind { get; init; }

    /// <summary>The slot: 1 to 64 letters, digits, <c>.</c>, <c>_</c> and <c>-</c>.</summary>
    public string? Slot { get; init; }

    /// <summary>The game's version code when the save was made.</summary>
    public long? GameVersionCode { get; init; }

    /// <summary>The profile (user) the save is of, 64 bytes at most.</summary>
    public string? Profile { get; init; }

    /// <summary>A note, 120 bytes at most.</summary>
    public string? Note { get; init; }

    [GeneratedRegex("^[A-Za-z0-9._-]{1,64}\\z", RegexOptions.CultureInvariant)]
    private static partial Regex SlotPattern();

    /// <summary>Checks what the specification limits.</summary>
    /// <exception cref="DocumentException">A field breaks its rule.</exception>
    public void Check()
    {
        if (Kind is { } kind && !Vocabulary.SaveKinds.Contains(kind))
        {
            throw new DocumentException("kind", "kind is account, device, bcat, cache or other");
        }

        if (Slot is { } slot && !SlotPattern().IsMatch(slot))
        {
            throw new DocumentException("slot", "a slot is 1 to 64 letters, digits, . _ and -");
        }

        if (GameVersionCode is < 0)
        {
            throw new DocumentException("game_version_code", "a version code is not negative");
        }

        foreach (var (name, value, cap) in new[] { ("profile", Profile, Limits.MaxProfile), ("note", Note, Limits.MaxNote) })
        {
            if (value is not null && Encoding.UTF8.GetByteCount(value) > cap)
            {
                throw new DocumentException(name, Text.Format($"{name} is {cap} bytes at most"));
            }
        }
    }
}

/// <summary>Where a resumable upload stands (SPEC.md § 9.3).</summary>
/// <param name="Offset">The bytes the server holds.</param>
/// <param name="Length">The upload's length.</param>
/// <param name="ChunkSize">The size of a chunk the server takes.</param>
public sealed record UploadState(long Offset, long Length, long ChunkSize);

public sealed partial class LanternClient
{
    private List<(string Name, string Value)> SavePlatform(string? platform)
    {
        if (platform is null && _options.Platform is null)
        {
            throw new DocumentException("platform", "a save needs a platform (SPEC.md § 4.3)");
        }

        return PlatformQuery(platform);
    }

    /// <summary>The account's saves (SPEC.md § 9.1), of one title when <paramref name="titleId"/> is given.</summary>
    public Task<Saves> SavesAsync(string? titleId = null, string? platform = null, CancellationToken cancellationToken = default)
    {
        var query = PlatformQuery(platform);
        if (titleId is not null)
        {
            CheckId(titleId, "title_id");
            query.Add(("title_id", titleId));
        }

        return GetAsync(new Call("saves", "/saves") { Query = query }, Saves.FromJson, cancellationToken);
    }

    /// <summary>
    /// A save's archive into <paramref name="sink"/>, checked against its <c>sha256</c> and <c>size</c> (SPEC.md
    /// § 9.2); a partial one is resumed when <paramref name="resume"/>.
    /// </summary>
    public async Task SaveDownloadAsync(Save save, IDownloadSink sink, bool resume = false, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(save);
        CheckId(save.TitleId, "title_id");
        CheckId(save.SaveId, "save_id");
        if (save.Size < 0)
        {
            throw new DocumentException("size", "a negative size");
        }

        var url = await ApiUrlAsync(
            "/saves/" + Origins.Quote(save.TitleId) + "/" + Origins.Quote(save.SaveId), cancellationToken).ConfigureAwait(false)
            + "?platform=" + Origins.Quote(save.Platform);
        await DownloadAsync(url, sink, new Expected(save.Sha256, save.Size), resume, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Deletes a save (SPEC.md § 9.2).</summary>
    public async Task SaveDeleteAsync(string titleId, string saveId, string? platform = null, CancellationToken cancellationToken = default)
    {
        CheckId(titleId, "title_id");
        CheckId(saveId, "save_id");
        var call = new Call("save delete", "/saves/" + Origins.Quote(titleId) + "/" + Origins.Quote(saveId))
        {
            Method = "DELETE",
            Query = SavePlatform(platform),
            Statuses = [],
            EmptyStatuses = [204],
        };
        await SendAsync(call, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Uploads a save's zip archive in one request (SPEC.md § 9.1).</summary>
    public Task<Save> SaveUploadAsync(
        string titleId,
        ReadOnlyMemory<byte> archive,
        SaveMeta? meta = null,
        string? platform = null,
        CancellationToken cancellationToken = default) =>
        SaveUploadCoreAsync(titleId, archive.ToArray(), meta ?? new SaveMeta(), platform, null, cancellationToken);

    private Task<Save> SaveUploadCoreAsync(
        string titleId, byte[] archive, SaveMeta meta, string? platform, string? keyId, CancellationToken cancellationToken)
    {
        CheckId(titleId, "title_id");
        meta.Check();
        var call = new Call("save upload", "/saves/" + Origins.Quote(titleId))
        {
            Method = "POST",
            Query = SavePlatform(platform),
            Statuses = [201],
            Body = archive,
        };
        call.Headers.Add(("Content-Type", "application/zip"));
        call.Headers.Add(("Content-Digest", Digests.FormatDigest(Digests.Sha256Hex(archive))));
        if (keyId is not null)
        {
            call.Headers.Add(("Lantern-Save-Encryption", Documents.E2eScheme + "; key_id=" + keyId));
        }

        if (meta.Kind is not null)
        {
            call.Headers.Add(("Lantern-Save-Kind", meta.Kind));
        }

        if (meta.Slot is not null)
        {
            call.Headers.Add(("Lantern-Save-Slot", meta.Slot));
        }

        if (meta.GameVersionCode is { } code)
        {
            call.Headers.Add(("Lantern-Game-Version", code.ToString(CultureInfo.InvariantCulture)));
        }

        if (meta.Profile is not null)
        {
            call.Headers.Add(("Lantern-Profile", Origins.Quote(meta.Profile)));
        }

        if (meta.Note is not null)
        {
            call.Headers.Add(("Lantern-Note", Origins.Quote(meta.Note)));
        }

        return GetAsync(call, Save.FromJson, cancellationToken);
    }

    /// <summary>Starts a resumable upload (SPEC.md § 9.3): the server says where to send the chunks.</summary>
    public Task<Upload> UploadStartAsync(
        string titleId,
        ReadOnlyMemory<byte> archive,
        SaveMeta? meta = null,
        string? platform = null,
        CancellationToken cancellationToken = default) =>
        UploadStartCoreAsync(titleId, archive.Length, Digests.Sha256Hex(archive.ToArray()), meta ?? new SaveMeta(), platform, null, cancellationToken);

    private async Task<Upload> UploadStartCoreAsync(
        string titleId, long size, string sha256, SaveMeta meta, string? platform, string? keyId, CancellationToken cancellationToken)
    {
        CheckId(titleId, "title_id");
        meta.Check();
        var request = new UploadRequest
        {
            Schema = Documents.Schema,
            Size = size,
            Sha256 = sha256,
            Kind = meta.Kind,
            Slot = meta.Slot,
            GameVersionCode = meta.GameVersionCode,
            Profile = meta.Profile,
            Note = meta.Note,
            Encryption = keyId is null ? null : new Encryption { Scheme = Documents.E2eScheme, KeyId = keyId },
        };
        var call = new Call("upload start", "/saves/" + Origins.Quote(titleId) + "/uploads")
        {
            Method = "POST",
            Query = SavePlatform(platform),
            Statuses = [201],
            Body = Json(request.ToJson()),
            JsonBody = true,
        };
        var upload = await GetAsync(call, Upload.FromJson, cancellationToken).ConfigureAwait(false);

        // The upload's address is on the server's origin, or it is refused.
        _ = OnOriginUrl(upload.UploadValue, "upload start");

        // The chunks are bounded where `chunk_size` is read: never one of the server's choosing.
        if (upload.ChunkSize is < 1 or > Limits.MaxUploadChunk)
        {
            throw new DocumentException("upload start", "chunk_size");
        }

        return upload;
    }

    /// <summary>Where an upload stands: how much the server holds (SPEC.md § 9.3).</summary>
    public async Task<UploadState> UploadStateAsync(string upload, CancellationToken cancellationToken = default)
    {
        var call = new Call("upload state", string.Empty)
        {
            Method = "HEAD",
            Url = OnOriginUrl(upload, "upload state"),
            Statuses = [],
            EmptyStatuses = [204],
        };
        var reply = await SendAsync(call, cancellationToken).ConfigureAwait(false);
        long Number(string name) =>
            long.TryParse(reply.Headers[name]?.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var value)
                ? value
                : throw new UnexpectedResponseException(Text.Format($"upload state: no {name}"), reply.Status);

        var state = new UploadState(Number("Upload-Offset"), Number("Upload-Length"), Number("Lantern-Chunk-Size"));
        return state.ChunkSize is < 1 or > Limits.MaxUploadChunk
            ? throw new UnexpectedResponseException(Text.Format($"upload state: a Lantern-Chunk-Size of {state.ChunkSize}"), reply.Status)
            : state;
    }

    /// <summary>
    /// Sends the chunk that starts at <paramref name="offset"/>. The save when the upload is complete, <c>null</c>
    /// when more is expected (SPEC.md § 9.3).
    /// </summary>
    public async Task<Save?> UploadChunkAsync(string upload, long offset, ReadOnlyMemory<byte> chunk, CancellationToken cancellationToken = default)
    {
        var call = new Call("upload chunk", string.Empty)
        {
            Method = "PATCH",
            Url = OnOriginUrl(upload, "upload chunk"),
            Statuses = [201],
            EmptyStatuses = [204],
            Body = chunk.ToArray(),
        };
        call.Headers.Add(("Upload-Offset", offset.ToString(CultureInfo.InvariantCulture)));
        call.Headers.Add(("Content-Type", "application/offset+octet-stream"));
        var reply = await SendAsync(call, cancellationToken).ConfigureAwait(false);
        return reply.Status == 201 ? Document(reply.Body, "upload chunk", Save.FromJson) : null;
    }

    /// <summary>Abandons an upload: the server drops what it holds (SPEC.md § 9.3).</summary>
    public async Task UploadAbandonAsync(string upload, CancellationToken cancellationToken = default)
    {
        var call = new Call("upload abandon", string.Empty)
        {
            Method = "DELETE",
            Url = OnOriginUrl(upload, "upload abandon"),
            Statuses = [],
            EmptyStatuses = [204],
        };
        await SendAsync(call, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Uploads a save in chunks and picks up where the server stands after a cut connection or a refused offset
    /// (SPEC.md § 9.3), up to <paramref name="retries"/> times.
    /// </summary>
    public Task<Save> SaveUploadResumableAsync(
        string titleId,
        ReadOnlyMemory<byte> archive,
        SaveMeta? meta = null,
        string? platform = null,
        int retries = 3,
        CancellationToken cancellationToken = default) =>
        SaveUploadResumableBytesAsync(titleId, archive.ToArray(), meta ?? new SaveMeta(), platform, retries, cancellationToken);

    private Task<Save> SaveUploadResumableBytesAsync(
        string titleId, byte[] archive, SaveMeta meta, string? platform, int retries, CancellationToken cancellationToken) =>
        SaveUploadResumableCoreAsync(
            titleId,
            archive.Length,
            Digests.Sha256Hex(archive),
            (offset, max) => archive.AsMemory((int)Math.Min(offset, archive.Length), (int)(Math.Min(offset + max, archive.Length) - Math.Min(offset, archive.Length))).ToArray(),
            meta,
            platform,
            retries,
            null,
            cancellationToken);

    /// <summary>The resumable upload, from a function that gives the bytes at an offset: the body is read a chunk at a time.</summary>
    private async Task<Save> SaveUploadResumableCoreAsync(
        string titleId, long size, string sha256, Func<long, int, byte[]> body, SaveMeta meta, string? platform, int retries, string? keyId, CancellationToken cancellationToken)
    {
        var started = await UploadStartCoreAsync(titleId, size, sha256, meta, platform, keyId, cancellationToken).ConfigureAwait(false);
        var offset = Math.Max(started.Offset, 0);
        var failures = 0;
        while (true)
        {
            var chunk = body(offset, (int)Math.Min(started.ChunkSize, int.MaxValue));
            var end = offset + chunk.Length;
            try
            {
                var save = await UploadChunkAsync(started.UploadValue, offset, chunk, cancellationToken).ConfigureAwait(false);
                if (save is not null)
                {
                    return save;
                }

                offset = end;
            }
            catch (Exception error) when (error is TransportException or ProblemException { Kind: ProblemKind.Conflict })
            {
                failures++;
                if (failures > retries)
                {
                    throw;
                }

                offset = (await UploadStateAsync(started.UploadValue, cancellationToken).ConfigureAwait(false)).Offset;
            }
        }
    }
}
