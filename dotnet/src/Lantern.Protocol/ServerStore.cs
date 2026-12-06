// SPDX-License-Identifier: MIT

using System.Text.Json;
using System.Text.Json.Nodes;

namespace Lantern;

/// <summary>
/// What a client keeps of a server it paired with, by its <c>uid</c> (SPEC.md § 5.2 to § 5.4): where it is, the
/// fingerprint of the key it pinned (<see cref="Spki"/>, SHA-256 hex, empty when a CA vouches for its certificate),
/// its token, the device key the token is bound to (<see cref="Key"/>: its secret seed, base64; empty for a
/// bearer-only token), the scopes and rating cap the token carries, and when it paired. The fields this library does
/// not know are kept in <see cref="Extra"/> and written back. The token and the key are secrets: a store keeps them
/// where the system protects them, and <see cref="ToString"/> shows neither.
/// </summary>
public sealed class ServerRecord
{
    private static readonly HashSet<string> Known =
        ["uid", "url", "token", "name", "spki", "key", "scopes", "bound", "rating_cap", "paired"];

    /// <summary>The server's <c>uid</c>.</summary>
    public required string Uid { get; init; }

    /// <summary>The server's origin.</summary>
    public required string Url { get; init; }

    /// <summary>The token.</summary>
    public required string Token { get; init; }

    /// <summary>The server's name, as it said at pairing.</summary>
    public string Name { get; init; } = string.Empty;

    /// <summary>The pinned key (SHA-256 hex), or empty.</summary>
    public string Spki { get; init; } = string.Empty;

    /// <summary>The seed of the device key (base64), or empty.</summary>
    public string Key { get; init; } = string.Empty;

    /// <summary>The scopes the token carries.</summary>
    public IReadOnlyList<string> Scopes { get; init; } = [];

    /// <summary>Whether the token is bound to <see cref="Key"/>.</summary>
    public bool Bound { get; init; }

    /// <summary>The token's rating cap as the server sent it, or <c>null</c>.</summary>
    public JsonObject? RatingCap { get; init; }

    /// <summary>When it paired (RFC 3339, UTC).</summary>
    public string Paired { get; init; } = string.Empty;

    /// <summary>The fields this version does not know, kept.</summary>
    public IReadOnlyDictionary<string, JsonNode?> Extra { get; init; } = new Dictionary<string, JsonNode?>();

    /// <summary>Reads a record.</summary>
    /// <exception cref="DocumentException">It lacks a <c>uid</c>, a <c>url</c> or a <c>token</c>.</exception>
    public static ServerRecord FromJson(JsonElement data)
    {
        string? Str(string key) =>
            data.ValueKind == JsonValueKind.Object && data.TryGetProperty(key, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;
        var uid = Str("uid");
        var url = Str("url");
        var token = Str("token");
        if (uid is null || url is null || token is null)
        {
            throw new DocumentException("server record", "a server record has a uid, a url and a token");
        }

        var scopes = new List<string>();
        if (data.TryGetProperty("scopes", out var s) && s.ValueKind == JsonValueKind.Array)
        {
            scopes.AddRange(s.EnumerateArray().Where(e => e.ValueKind == JsonValueKind.String).Select(e => e.GetString()!));
        }

        JsonObject? cap = null;
        if (data.TryGetProperty("rating_cap", out var c) && c.ValueKind == JsonValueKind.Object)
        {
            cap = JsonNode.Parse(c.GetRawText())?.AsObject();
        }

        var extra = new Dictionary<string, JsonNode?>();
        foreach (var property in data.EnumerateObject().Where(p => !Known.Contains(p.Name)))
        {
            extra[property.Name] = JsonNode.Parse(property.Value.GetRawText());
        }

        return new ServerRecord
        {
            Uid = uid,
            Url = url,
            Token = token,
            Name = Str("name") ?? string.Empty,
            Spki = Str("spki") ?? string.Empty,
            Key = Str("key") ?? string.Empty,
            Scopes = scopes,
            Bound = data.TryGetProperty("bound", out var b) && b.ValueKind == JsonValueKind.True,
            RatingCap = cap,
            Paired = Str("paired") ?? string.Empty,
            Extra = extra,
        };
    }

    /// <summary>The record as JSON, with the fields it did not know.</summary>
    public JsonObject ToJson()
    {
        var o = new JsonObject();
        foreach (var (key, value) in Extra.Where(e => !Known.Contains(e.Key)))
        {
            o[key] = value?.DeepClone();
        }

        o["uid"] = Uid;
        o["url"] = Url;
        o["token"] = Token;
        o["name"] = Name;
        if (Spki.Length > 0)
        {
            o["spki"] = Spki;
        }

        if (Key.Length > 0)
        {
            o["key"] = Key;
        }

        o["scopes"] = new JsonArray([.. Scopes.Select(s => (JsonNode?)JsonValue.Create(s))]);
        o["bound"] = Bound;
        o["paired"] = Paired;
        if (RatingCap is not null)
        {
            o["rating_cap"] = RatingCap.DeepClone();
        }

        return o;
    }

    /// <summary>Does not show the token or the key.</summary>
    public override string ToString() => Text.Format($"ServerRecord(uid={Uid} url={Url} spki={Spki} bound={Bound})");
}

/// <summary>
/// Where a client keeps the servers it paired with: their tokens and device keys are secrets, so a store keeps them
/// where the system protects them (a keychain, a file only its owner reads).
/// </summary>
public interface IServerStore
{
    /// <summary>A server by its <c>uid</c>, or <c>null</c>.</summary>
    Task<ServerRecord?> GetAsync(string uid, CancellationToken cancellationToken = default);

    /// <summary>Every server, by <c>uid</c>.</summary>
    Task<IReadOnlyList<ServerRecord>> ListAsync(CancellationToken cancellationToken = default);

    /// <summary>Keeps a server, replacing the one of the same <c>uid</c>.</summary>
    Task SaveAsync(ServerRecord record, CancellationToken cancellationToken = default);

    /// <summary>Forgets a server.</summary>
    Task ForgetAsync(string uid, CancellationToken cancellationToken = default);
}

/// <summary>Keeps servers in memory.</summary>
public sealed class MemoryServerStore : IServerStore
{
    private readonly Dictionary<string, ServerRecord> _servers = [];
    private readonly Lock _lock = new();

    /// <inheritdoc />
    public Task<ServerRecord?> GetAsync(string uid, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            return Task.FromResult(_servers.GetValueOrDefault(uid));
        }
    }

    /// <inheritdoc />
    public Task<IReadOnlyList<ServerRecord>> ListAsync(CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            return Task.FromResult<IReadOnlyList<ServerRecord>>([.. _servers.Values.OrderBy(r => r.Uid, StringComparer.Ordinal)]);
        }
    }

    /// <inheritdoc />
    public Task SaveAsync(ServerRecord record, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(record);
        lock (_lock)
        {
            _servers[record.Uid] = record;
        }

        return Task.CompletedTask;
    }

    /// <inheritdoc />
    public Task ForgetAsync(string uid, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            _servers.Remove(uid);
        }

        return Task.CompletedTask;
    }
}

/// <summary>A file of a newer <c>schema</c> than this library reads: read as absent and never written over (SPEC.md § 3.2).</summary>
public sealed class NewerOnDiskException : LanternException
{
    /// <summary>Makes the error.</summary>
    public NewerOnDiskException()
        : base("the file is of a newer schema: not written over")
    {
    }
}

/// <summary>
/// Keeps servers in a JSON file, readable by its owner alone: <c>{"schema": 1, "servers": {"&lt;uid&gt;": {…}}}</c>.
/// A file of a newer schema is read as absent and never written over (<see cref="NewerOnDiskException"/>); the keys
/// this library does not know, the file's and each record's, are kept.
/// </summary>
public sealed class FileServerStore(string path) : IServerStore, IDisposable
{
    private readonly SemaphoreSlim _lock = new(1, 1);

    /// <summary>The file.</summary>
    public string Path { get; } = path;

    /// <inheritdoc />
    public void Dispose() => _lock.Dispose();

    private async Task<(JsonObject Document, JsonObject Servers, bool Readable)> ReadAsync(CancellationToken cancellationToken)
    {
        if (!File.Exists(Path))
        {
            return (new JsonObject(), new JsonObject(), true);
        }

        var raw = await File.ReadAllBytesAsync(Path, cancellationToken).ConfigureAwait(false);
        JsonNode? parsed;
        try
        {
            parsed = JsonNode.Parse(raw);
        }
        catch (JsonException error)
        {
            throw new DocumentException(Path, "not JSON: " + Text.Clip(error.Message, 120));
        }

        if (parsed is not JsonObject document
            || document["schema"] is not JsonValue sv || !sv.TryGetValue<long>(out var schema) || schema < 1)
        {
            throw new DocumentException(Path, "no integer schema");
        }

        if (schema > Documents.Schema)
        {
            return (document, new JsonObject(), false);
        }

        return (document, document["servers"] as JsonObject ?? new JsonObject(), true);
    }

    /// <inheritdoc />
    public async Task<ServerRecord?> GetAsync(string uid, CancellationToken cancellationToken = default)
    {
        await _lock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var (_, servers, _) = await ReadAsync(cancellationToken).ConfigureAwait(false);
            return servers[uid] is JsonObject o ? TryRead(o) : null;
        }
        finally
        {
            _lock.Release();
        }
    }

    private static ServerRecord? TryRead(JsonObject o)
    {
        try
        {
            return ServerRecord.FromJson(JsonSerializer.SerializeToElement(o));
        }
        catch (DocumentException)
        {
            return null;
        }
    }

    /// <inheritdoc />
    public async Task<IReadOnlyList<ServerRecord>> ListAsync(CancellationToken cancellationToken = default)
    {
        await _lock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var (_, servers, _) = await ReadAsync(cancellationToken).ConfigureAwait(false);
            return
            [
                .. servers.Select(e => e.Value is JsonObject o ? TryRead(o) : null)
                    .OfType<ServerRecord>()
                    .OrderBy(r => r.Uid, StringComparer.Ordinal),
            ];
        }
        finally
        {
            _lock.Release();
        }
    }

    private async Task UpdateAsync(string uid, ServerRecord? record, CancellationToken cancellationToken)
    {
        await _lock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var (document, servers, readable) = await ReadAsync(cancellationToken).ConfigureAwait(false);
            if (!readable)
            {
                throw new NewerOnDiskException();
            }

            if (record is null)
            {
                servers.Remove(uid);
            }
            else
            {
                servers[uid] = record.ToJson();
            }

            document["schema"] = Documents.Schema;
            document["servers"] = servers;
            await WriteAtomicAsync(document.ToJsonString(), cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _lock.Release();
        }
    }

    /// <inheritdoc />
    public Task SaveAsync(ServerRecord record, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(record);
        return UpdateAsync(record.Uid, record, cancellationToken);
    }

    /// <inheritdoc />
    public Task ForgetAsync(string uid, CancellationToken cancellationToken = default) => UpdateAsync(uid, null, cancellationToken);

    /// <summary>Writes through a temporary file, readable by its owner alone.</summary>
    private async Task WriteAtomicAsync(string text, CancellationToken cancellationToken)
    {
        var dir = System.IO.Path.GetDirectoryName(System.IO.Path.GetFullPath(Path))!;
        Directory.CreateDirectory(dir);
        var temporary = System.IO.Path.Combine(dir, ".lantern-" + Guid.NewGuid().ToString("N"));
        try
        {
            var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write };
            if (!OperatingSystem.IsWindows())
            {
                options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
            }

            await using (var stream = new FileStream(temporary, options))
            {
                await stream.WriteAsync(System.Text.Encoding.UTF8.GetBytes(text), cancellationToken).ConfigureAwait(false);
            }

            File.Move(temporary, Path, overwrite: true);
        }
        finally
        {
            if (File.Exists(temporary))
            {
                File.Delete(temporary);
            }
        }
    }
}
