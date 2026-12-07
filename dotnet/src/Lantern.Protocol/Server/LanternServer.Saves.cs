// SPDX-License-Identifier: MIT

using System.Globalization;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace Lantern.Server;

/// <summary>
/// The routes of the families <c>saves</c> (SPEC.md § 9) and <c>encrypted_saves</c> (§ 9.4): backups the account's devices
/// send, in one request or in chunks. The event <c>save</c> (§ 18.2) comes with the family <c>events</c>.
/// </summary>
public sealed partial class LanternServer
{
    /// <summary>The first 8 bytes of an encrypted backup.</summary>
    private static readonly byte[] SaveMagic = Encoding.UTF8.GetBytes("LTNE2E01");

    [GeneratedRegex(@"^[A-Za-z0-9._-]{1,64}\z", RegexOptions.CultureInvariant)]
    private static partial Regex SlotPattern();

    [GeneratedRegex(@"^[0-9a-f]{16}\z", RegexOptions.CultureInvariant)]
    private static partial Regex KeyIdPattern();

    [GeneratedRegex(@"^[0-9]+\z", RegexOptions.CultureInvariant)]
    private static partial Regex DigitsPattern();

    /// <summary>The scheme of end-to-end encrypted backups (SPEC.md § 9.4).</summary>
    private const string SaveScheme = "lantern-save-e2e-1";

    /// <summary>A header of UTF-8 text, percent-encoded (SPEC.md § 9.2): <c>null</c> when absent or empty.</summary>
    private static string? TextHeader(ServerRequest request, string name, int limit)
    {
        var raw = request.Headers[name];
        if (raw is null)
        {
            return null;
        }

        var value = PercentDecode(raw) ?? throw ServerProblemException.BadRequest(Text.Format($"{name} is UTF-8, percent-encoded."));
        if (Text.Printable(value, limit) != value || value.Contains('\n', StringComparison.Ordinal))
        {
            throw ServerProblemException.BadRequest(Text.Format($"{name}: {limit} bytes at most, without control characters."));
        }

        return value.Length == 0 ? null : value;
    }

    /// <summary>
    /// A backup's first bytes (SPEC.md § 9.1, § 9.4): a zip in clear; encrypted, the header of <c>lantern-save-e2e-1</c>
    /// with its key id, nothing more being read of it.
    /// </summary>
    private static void CheckArchive(ReadOnlySpan<byte> head, Encryption? encryption)
    {
        static bool Starts(ReadOnlySpan<byte> head, ReadOnlySpan<byte> prefix, int at = 0) =>
            head.Length >= at + prefix.Length && head.Slice(at, prefix.Length).SequenceEqual(prefix);

        if (encryption is not null)
        {
            var id = Convert.FromHexString(encryption.KeyId);
            if (!Starts(head, SaveMagic) || !Starts(head, id, 8))
            {
                throw ServerProblemException.BadRequest("An encrypted backup begins with LTNE2E01 and its key id (SPEC.md § 9.4).");
            }

            return;
        }

        // A file's record, or the end of an empty archive (Annex A).
        if (!Starts(head, [0x50, 0x4b, 0x03, 0x04]) && !Starts(head, [0x50, 0x4b, 0x05, 0x06]))
        {
            throw ServerProblemException.BadRequest("A save is a zip archive (SPEC.md § 9.1).");
        }
    }

    private static ServerProblemException DigestMismatch(string detail) =>
        new(422, "digest_mismatch", detail, "Digest mismatch");

    /// <summary>A backup's fields, as they come, to check and complete.</summary>
    private sealed record Fields
    {
        public string? Kind { get; init; }

        public string? Slot { get; init; }

        public long? Version { get; init; }

        public string? Profile { get; init; }

        public string? Note { get; init; }

        public Encryption? Encryption { get; init; }
    }

    private SaveOptions SavesOf() => _saves ?? throw NotOffered;

    /// <summary>Erases an account's backups and uploads (SPEC.md § 5.7, L-5.7-7).</summary>
    private async Task ForgetSavesAsync(string name, CancellationToken ct)
    {
        if (_saves is { } saves)
        {
            await _savesLock.RunAsync(async () =>
            {
                await saves.Store.ForgetAsync(name, ct).ConfigureAwait(false);
                return 0;
            }).ConfigureAwait(false);
        }
    }

    private static string Owner(Caller caller) =>
        caller.Name ?? throw ServerProblemException.Unauthorized("Pair this device first.");

    /// <summary>The platform a save is written for, 400 without one (L-4.3-4), and the title id in its form.</summary>
    private static string SaveTarget(ServerRequest request, Dictionary<string, string> q, string titleId)
    {
        var platform = PlatformOf(request, q, required: true) ?? string.Empty;
        return platform == "web" || !Profiles.TitleIdOk(platform, titleId)
            ? throw ServerProblemException.BadRequest(Text.Format($"Not a title id of {platform}."))
            : platform;
    }

    /// <summary>
    /// A backup's encryption (SPEC.md § 9.4): <c>lantern-save-e2e-1</c> with a key id; 400 for another, and for any when
    /// the server keeps no encrypted backup (L-9.4-5).
    /// </summary>
    private Encryption? EncryptionOf(Encryption? encryption)
    {
        if (encryption is null)
        {
            return null;
        }

        if (!SavesOf().Encrypted)
        {
            throw ServerProblemException.BadRequest("This server keeps no encrypted backup (SPEC.md § 9.4).");
        }

        return encryption.Scheme != SaveScheme || !KeyIdPattern().IsMatch(encryption.KeyId)
            ? throw ServerProblemException.BadRequest(Text.Format($"encryption is {{scheme: {SaveScheme}, key_id: 16 hex digits}} (SPEC.md § 9.4)."))
            : new Encryption { Scheme = encryption.Scheme, KeyId = encryption.KeyId };
    }

    /// <summary>A backup's document, its fields checked (SPEC.md § 9.1, § 13); its <c>save_id</c> and <c>created</c> are given now.</summary>
    private Save Backup(Caller caller, string platform, string titleId, long size, string sha256, Fields fields)
    {
        if (fields.Kind is { } kind && !Vocabulary.SaveKinds.Contains(kind))
        {
            throw ServerProblemException.BadRequest(Text.Format($"kind is {string.Join(", ", Vocabulary.SaveKinds)}."));
        }

        if (fields.Slot is { } slot && !SlotPattern().IsMatch(slot))
        {
            throw ServerProblemException.BadRequest("slot is 1 to 64 letters, digits, '.', '_' and '-'.");
        }

        if (fields.Version is < 0)
        {
            throw ServerProblemException.BadRequest("game_version_code is an integer, 0 or more.");
        }

        foreach (var (value, limit, what) in new[] { (fields.Profile, Limits.MaxProfile, "profile"), (fields.Note, Limits.MaxNote, "note") })
        {
            if (value is not null && Text.Printable(value, limit) != value)
            {
                throw ServerProblemException.BadRequest(Text.Format($"{what}: {limit} bytes at most, without control characters."));
            }
        }

        return new Save
        {
            Platform = platform,
            TitleId = titleId,
            SaveId = NewSaveId(),
            Created = ServerTime.FormatRfc3339(Now()),
            Size = size,
            Sha256 = sha256,
            Slot = fields.Slot,
            Kind = fields.Kind,
            GameVersionCode = fields.Version,
            Profile = string.IsNullOrEmpty(fields.Profile) ? null : fields.Profile,
            Note = string.IsNullOrEmpty(fields.Note) ? null : fields.Note,
            Device = caller.Device,
            Encryption = fields.Encryption,
        };
    }

    private string NewSaveId() => "s_" + Signatures.ToBase64Url(Random(PairingGate().Auth.Entropy, 9));

    /// <summary>
    /// Follows a backup that was kept: the oldest beyond <c>kept</c> per title and platform are dropped (SPEC.md § 9.1).
    /// Called under the saves' lock.
    /// </summary>
    /// <summary>A backup kept: its event (SPEC.md § 18.2).</summary>
    private void SavedEvent(string owner, Save save)
    {
        var data = new JsonObject
        {
            ["platform"] = save.Platform,
            ["title_id"] = save.TitleId,
            ["save_id"] = save.SaveId,
            ["created"] = save.Created,
        };
        if (save.Device is not null)
        {
            data["device"] = save.Device;
        }

        Record("save", data, new EventAudience { User = owner, Platform = save.Platform });
    }

    private async Task PruneAsync(string owner, Save save, CancellationToken ct)
    {
        var saves = SavesOf();
        var ofTitle = (await saves.Store.SavesAsync(owner, ct).ConfigureAwait(false))
            .Where(o => o.Platform == save.Platform && o.TitleId == save.TitleId)
            .ToList();
        for (var i = 0; i < ofTitle.Count - saves.Limits.Kept; i++)
        {
            await saves.Store.DropSaveAsync(owner, ofTitle[i].SaveId, ct).ConfigureAwait(false);
        }
    }

    /// <summary><c>GET &lt;base&gt;/v1/saves?platform=&amp;title_id=</c> (SPEC.md § 9.1): the account's backups, newest first per title (L-9.1-1).</summary>
    private async Task<ServerReply> SaveListAsync(ServerRequest request, Caller caller, CancellationToken ct)
    {
        var q = Query(request);
        var platform = PlatformOf(request, q, required: false);
        var titleId = q.GetValueOrDefault("title_id");
        if (titleId is not null && !Vocabulary.CoreIdPattern().IsMatch(titleId))
        {
            throw ServerProblemException.BadRequest("title_id is 1 to 128 letters, digits, '.', '_' and '-'.");
        }

        var owner = Owner(caller);
        var saves = SavesOf();
        var kept = await _savesLock.RunAsync(async () => await saves.Store.SavesAsync(owner, ct).ConfigureAwait(false)).ConfigureAwait(false);

        // The later kept first among those of one second
        var found = kept
            .Select((save, index) => (Index: index, Save: save))
            .Where(e => (platform is null || e.Save.Platform == platform) && (titleId is null || e.Save.TitleId == titleId))
            .OrderBy(e => e.Save.Platform, StringComparer.Ordinal)
            .ThenBy(e => e.Save.TitleId, StringComparer.Ordinal)
            .ThenByDescending(e => e.Save.Created, StringComparer.Ordinal)
            .ThenByDescending(e => e.Index)
            .Select(e => e.Save)
            .ToList();
        return JsonReply(request, 200, new Saves { Schema = Documents.Schema, SavesValue = found }.ToJson());
    }

    /// <summary><c>POST &lt;base&gt;/v1/saves/{title_id}</c>: a save in one request (SPEC.md § 9.2).</summary>
    private async Task<ServerReply> SavePostAsync(ServerRequest request, Caller caller, string titleId, CancellationToken ct)
    {
        var q = Query(request);
        var saves = SavesOf();
        var platform = SaveTarget(request, q, titleId);
        var header = request.Headers["Content-Digest"]
            ?? throw ServerProblemException.BadRequest("Content-Digest: sha-256=:<base64>: is required (SPEC.md § 9.2).");
        var announced = Digests.DigestSha256(header);
        if (announced.Length == 0)
        {
            throw ServerProblemException.BadRequest("Content-Digest gives no sha-256 this server reads.");
        }

        long? version = null;
        var rawVersion = request.Headers["Lantern-Game-Version"]?.Trim();
        if (rawVersion is not null)
        {
            version = DigitsPattern().IsMatch(rawVersion) && long.TryParse(rawVersion, NumberStyles.None, CultureInfo.InvariantCulture, out var n)
                ? n
                : throw ServerProblemException.BadRequest("Lantern-Game-Version is an integer.");
        }

        Encryption? encryption = null;
        var rawEncryption = request.Headers["Lantern-Save-Encryption"];
        if (rawEncryption is not null)
        {
            var cut = rawEncryption.IndexOf(';', StringComparison.Ordinal);
            var scheme = cut < 0 ? rawEncryption : rawEncryption[..cut];
            var keyId = string.Empty;
            if (cut >= 0)
            {
                foreach (var part in rawEncryption[(cut + 1)..].Split(';'))
                {
                    var eq = part.IndexOf('=', StringComparison.Ordinal);
                    if (eq >= 0 && part[..eq].Trim() == "key_id")
                    {
                        keyId = part[(eq + 1)..].Trim();
                        break;
                    }
                }
            }

            encryption = EncryptionOf(new Encryption { Scheme = scheme.Trim(), KeyId = keyId });
        }

        var kind = request.Headers["Lantern-Save-Kind"];
        var slot = request.Headers["Lantern-Save-Slot"];
        var fields = new Fields
        {
            Kind = string.IsNullOrEmpty(kind) ? null : kind,
            Slot = string.IsNullOrEmpty(slot) ? null : slot,
            Version = version,
            Profile = TextHeader(request, "Lantern-Profile", Limits.MaxProfile),
            Note = TextHeader(request, "Lantern-Note", Limits.MaxNote),
            Encryption = encryption,
        };
        if (request.Body.Length > saves.Limits.Body)
        {
            throw new ServerProblemException(
                413, "too_large", Text.Format($"At most {saves.Limits.Body} bytes in one request: upload it (SPEC.md § 9.3)."));
        }

        var save = Backup(caller, platform, titleId, request.Body.Length, announced, fields);
        if (Digests.Sha256Hex(request.Body.Span) != announced)
        {
            throw DigestMismatch("The body does not match its Content-Digest.");
        }

        CheckArchive(request.Body.Span[..Math.Min(request.Body.Length, 16)], save.Encryption);
        var owner = Owner(caller);
        await _savesLock.RunAsync(async () =>
        {
            await saves.Store.KeepAsync(owner, save, request.Body, ct).ConfigureAwait(false);
            await PruneAsync(owner, save, ct).ConfigureAwait(false);
            return 0;
        }).ConfigureAwait(false);
        SavedEvent(owner, save);
        return JsonReply(request, 201, Docs.Replied(save.ToJson()));
    }

    /// <summary>Drops the uploads not finished in time (SPEC.md § 9.3). Called under the saves' lock.</summary>
    private async Task PurgeUploadsAsync(CancellationToken ct)
    {
        var saves = SavesOf();
        foreach (var upload in await saves.Store.UploadsAsync(ct).ConfigureAwait(false))
        {
            if (upload.Expires <= Now())
            {
                await saves.Store.AbandonAsync(upload.Id, ct).ConfigureAwait(false);
            }
        }
    }

    /// <summary>The uploads an account may hold open at once (the Rust server's limit).</summary>
    private const int UploadsOpen = 16;

    /// <summary><c>POST &lt;base&gt;/v1/saves/{title_id}/uploads</c> (SPEC.md § 9.3).</summary>
    private async Task<ServerReply> UploadOpenAsync(ServerRequest request, Caller caller, string titleId, CancellationToken ct)
    {
        var q = Query(request);
        var saves = SavesOf();
        var raw = DocumentOf(request);
        var body = Model("An upload is {schema, size, sha256, kind?, slot?, …}.", () => UploadRequest.FromJson(raw));
        var platform = SaveTarget(request, q, titleId);
        if (body.Size < 0 || !Vocabulary.IsLowerSha256(body.Sha256))
        {
            throw ServerProblemException.BadRequest("size is an integer, 0 or more, and sha256 a lower-case hex SHA-256.");
        }

        if (body.Size > saves.Limits.Size)
        {
            throw new ServerProblemException(413, "too_large", Text.Format($"A save is {saves.Limits.Size} bytes at most here."));
        }

        var encryption = EncryptionOf(body.Encryption);
        var save = Backup(caller, platform, titleId, body.Size, body.Sha256, new Fields
        {
            Kind = body.Kind,
            Slot = body.Slot,
            Version = body.GameVersionCode,
            Profile = body.Profile,
            Note = body.Note,
            Encryption = encryption,
        });
        var expires = Now() + saves.Limits.Upload;
        var id = "u_" + Signatures.ToBase64Url(Random(PairingGate().Auth.Entropy, 18));
        var session = new UploadSession(id, Owner(caller), save, expires);
        await _savesLock.RunAsync(async () =>
        {
            await PurgeUploadsAsync(ct).ConfigureAwait(false);
            if ((await saves.Store.UploadsAsync(ct).ConfigureAwait(false)).Count(u => u.User == session.User) >= UploadsOpen)
            {
                throw ServerProblemException.SlowDown(3600, Text.Format($"At most {UploadsOpen} uploads open at once: finish or abandon one."));
            }

            await saves.Store.OpenUploadAsync(session, ct).ConfigureAwait(false);
            return 0;
        }).ConfigureAwait(false);
        var address = Base + "/v1/uploads/" + id;
        var reply = JsonReply(request, 201, new Upload
        {
            Schema = Documents.Schema,
            UploadValue = address,
            ChunkSize = saves.Limits.Chunk,
            Offset = 0,
            Expires = ServerTime.FormatRfc3339(expires),
        }.ToJson());
        reply.Headers.Set("Location", address);
        reply.Headers.Set("Cache-Control", "no-store");
        return reply;
    }

    /// <summary>
    /// <c>HEAD</c>, <c>PATCH</c> and <c>DELETE &lt;base&gt;/v1/uploads/{id}</c>: where an upload stands, a chunk of it, its
    /// abandonment (SPEC.md § 9.3). Only the account that opened it sees it.
    /// </summary>
    private async Task<ServerReply> UploadRouteAsync(ServerRequest request, Caller caller, string id, CancellationToken ct)
    {
        var saves = SavesOf();
        var owner = Owner(caller);
        return await _savesLock.RunAsync(async () =>
        {
            var session = await saves.Store.UploadAsync(id, ct).ConfigureAwait(false);
            if (session is not null && session.Expires <= Now())
            {
                await saves.Store.AbandonAsync(id, ct).ConfigureAwait(false);
                session = null;
            }

            if (session is null || session.User != owner)
            {
                throw ServerProblemException.NotFound("No such upload: it finished, expired or was abandoned.");
            }

            switch (request.Method)
            {
                case "DELETE":
                    Query(request);
                    await saves.Store.AbandonAsync(id, ct).ConfigureAwait(false);
                    return NoContent(request);
                case "HEAD":
                    Query(request);
                    var reply = NoContent(request);
                    reply.Headers
                        .Set("Upload-Offset", Text.Format($"{session.Offset}"))
                        .Set("Upload-Length", Text.Format($"{session.Save.Size}"))
                        .Set("Lantern-Chunk-Size", Text.Format($"{saves.Limits.Chunk}")); // § 9.3
                    return reply;
                default:
                    return await UploadChunkAsync(request, saves, session, ct).ConfigureAwait(false);
            }
        }).ConfigureAwait(false);
    }

    private async Task<ServerReply> UploadChunkAsync(ServerRequest request, SaveOptions saves, UploadSession session, CancellationToken ct)
    {
        Query(request);
        var contentType = (request.Headers["Content-Type"] ?? string.Empty).Split(';')[0].Trim().ToLowerInvariant();
        if (contentType != "application/offset+octet-stream")
        {
            throw ServerProblemException.BadRequest("A chunk is application/offset+octet-stream (SPEC.md § 9.3).");
        }

        var rawOffset = request.Headers["Upload-Offset"]?.Trim() ?? string.Empty;
        if (!DigitsPattern().IsMatch(rawOffset) || !long.TryParse(rawOffset, NumberStyles.None, CultureInfo.InvariantCulture, out var offset))
        {
            throw ServerProblemException.BadRequest("Upload-Offset is the chunk's offset, an integer.");
        }

        if (request.Body.Length > saves.Limits.Chunk)
        {
            throw new ServerProblemException(413, "too_large", Text.Format($"A chunk is {saves.Limits.Chunk} bytes at most here."));
        }

        // A chunk's own Content-Digest was checked with the request (422 `digest_mismatch`).
        if (offset != session.Offset)
        {
            throw new ServerProblemException(409, "conflict", Text.Format($"This upload is at {session.Offset}: resume from there."))
                .WithHeader("Upload-Offset", Text.Format($"{session.Offset}"));
        }

        var size = session.Save.Size;
        if (session.Offset + request.Body.Length > size)
        {
            throw ServerProblemException.BadRequest(Text.Format($"This chunk goes past the upload's size, {size} bytes."));
        }

        var received = await saves.Store.AppendAsync(session.Id, request.Body, ct).ConfigureAwait(false);
        var headers = new Headers();
        headers.Set("Upload-Offset", Text.Format($"{received}"));
        SetCaching(headers, request);
        if (received < size)
        {
            return new ServerReply(204, headers);
        }

        var (digest, head) = await saves.Store.UploadDigestAsync(session.Id, ct).ConfigureAwait(false);
        ServerProblemException? refused = null;
        if (digest == session.Save.Sha256)
        {
            try
            {
                CheckArchive(head, session.Save.Encryption);
            }
            catch (ServerProblemException problem)
            {
                refused = problem;
            }
        }
        else
        {
            refused = DigestMismatch("The archive's SHA-256 is not the one announced; the upload was discarded.");
        }

        if (refused is not null)
        {
            await saves.Store.AbandonAsync(session.Id, ct).ConfigureAwait(false);
            throw refused;
        }

        var json = session.Save.ToJson();
        json["save_id"] = NewSaveId();
        json["created"] = ServerTime.FormatRfc3339(Now());
        var done = Save.FromJson(System.Text.Json.JsonSerializer.SerializeToElement(json));
        await saves.Store.KeepUploadAsync(session.Id, done, ct).ConfigureAwait(false);
        await PruneAsync(session.User, done, ct).ConfigureAwait(false);
        SavedEvent(session.User, done);
        var reply = JsonReply(request, 201, Docs.Replied(done.ToJson()));
        reply.Headers.Set("Upload-Offset", Text.Format($"{received}"));
        return reply;
    }

    /// <summary><c>GET</c>, <c>HEAD</c> and <c>DELETE &lt;base&gt;/v1/saves/{title_id}/{save_id}</c> (SPEC.md § 9.1, L-9.1-3).</summary>
    private async Task<ServerReply> SaveOneAsync(ServerRequest request, Caller caller, string titleId, string saveId, CancellationToken ct)
    {
        var q = Query(request);
        var platform = PlatformOf(request, q, required: false);
        var saves = SavesOf();
        var owner = Owner(caller);
        return await _savesLock.RunAsync(async () =>
        {
            var found = (await saves.Store.SavesAsync(owner, ct).ConfigureAwait(false))
                .Any(o => o.SaveId == saveId && o.TitleId == titleId && (platform is null || o.Platform == platform));
            var gone = ServerProblemException.NotFound("No such save backup.");
            if (!found)
            {
                throw gone;
            }

            if (request.Method == "DELETE")
            {
                await saves.Store.DropSaveAsync(owner, saveId, ct).ConfigureAwait(false);
                return NoContent(request);
            }

            var file = await saves.Store.ArchiveAsync(owner, saveId, ct).ConfigureAwait(false) ?? throw gone;
            return ServeFile(request, file);
        }).ConfigureAwait(false);
    }
}
