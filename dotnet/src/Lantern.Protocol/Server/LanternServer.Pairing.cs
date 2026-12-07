// SPDX-License-Identifier: MIT

using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace Lantern.Server;

/// <summary>A device that waits for approval (SPEC.md § 5.2).</summary>
/// <param name="Id">The pairing's id (<c>pr_…</c>), which an approval names.</param>
/// <param name="Code">The code the device shows, as it shows it (<c>ABCD-EFGH</c>).</param>
/// <param name="Device">The device's name.</param>
/// <param name="Scopes">The scopes it asks for.</param>
/// <param name="KeyFingerprint">The short fingerprint of the key the device sent, for a person to compare with the one it shows (SPEC.md § 5.4), or <c>null</c> without a key.</param>
/// <param name="Created">When it asked, Unix seconds.</param>
/// <param name="Expires">When the code ends, Unix seconds.</param>
public sealed record PendingPairing(
    string Id,
    string Code,
    string Device,
    IReadOnlyList<string> Scopes,
    string? KeyFingerprint,
    long Created,
    long Expires)
{
    // The code is what a person approves a device by: it is kept out of logs and debugger output.
    private bool PrintMembers(System.Text.StringBuilder builder)
    {
        builder.Append(System.Globalization.CultureInfo.InvariantCulture,
            $"Id = {Id}, Code = ***, Device = {Device}, KeyFingerprint = {KeyFingerprint}, Created = {Created}, Expires = {Expires}");
        return true;
    }
}

/// <summary>
/// Pairing, the server's side (SPEC.md § 5.2, § 5.3, § 5.4): a code a device shows, a poll address that gives its
/// token once, and the calls an approval makes. The approval itself is the application's: no password goes through
/// the server's routes.
/// </summary>
public sealed partial class LanternServer
{
    /// <summary>The most pairings that wait at once.</summary>
    private const int PendingLimit = 1000;

    /// <summary>The symbols of a pairing code.</summary>
    private const int CodeSymbols = 8;

    private const int FormLimit = 8192;

    /// <summary>The pairings that wait, oldest first (the application shows them to whoever approves).</summary>
    public IReadOnlyList<PendingPairing> PendingPairings()
    {
        if (_gate is not { } gate)
        {
            return [];
        }

        lock (gate.Table)
        {
            gate.Table.Purge(Now());
            return
            [
                .. gate.Table.Entries.Values
                    .Where(e => e.Phase is Waiting)
                    .Select(e => e.View())
                    .OrderBy(p => p.Created)
                    .ThenBy(p => p.Id, StringComparer.Ordinal),
            ];
        }
    }

    /// <summary>
    /// The waiting pairing a person typed the code of (SPEC.md § 5.2), or <c>null</c>. A wrong code counts against
    /// <paramref name="from"/>, the address that tried: past the limit this throws a 429
    /// <see cref="ServerProblemException"/>.
    /// </summary>
    public PendingPairing? PairingByCode(string code, string? from = null)
    {
        ArgumentNullException.ThrowIfNull(code);
        var gate = PairingGate();
        var now = Now();
        var key = Unmap(from);
        var wanted = PairingText.Typed(code);
        lock (gate.Table)
        {
            gate.Table.Purge(now);
            var wait = gate.Table.Attempts.Wait(key, now);
            if (wait > 0)
            {
                throw ServerProblemException.SlowDown(wait, "Too many attempts at a code from this address.");
            }

            PendingPairing? found = null;
            foreach (var entry in gate.Table.Entries.Values)
            {
                if (entry.Phase is Waiting && CryptographicOperations.FixedTimeEquals(Utf8(entry.Code), Utf8(wanted)))
                {
                    found = entry.View();
                    break;
                }
            }

            if (found is null)
            {
                gate.Table.Attempts.Record(key, now);
            }

            return found;
        }
    }

    /// <summary>
    /// Approves the pairing <paramref name="id"/> for the account <paramref name="account"/> (SPEC.md § 5.2): the
    /// device gets a token at its next poll. <paramref name="scopes"/>, when given, narrows what the device asked;
    /// the account's own scopes narrow it too. Returns the scopes granted.
    /// </summary>
    /// <exception cref="ServerProblemException">There is no such account or pairing, the account is frozen or holds none of the scopes, or the token could not be kept.</exception>
    public async Task<IReadOnlyList<string>> ApprovePairingAsync(
        string id,
        string account,
        IReadOnlyList<string>? scopes = null,
        RatingCap? ratingCap = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(id);
        ArgumentNullException.ThrowIfNull(account);
        var gate = PairingGate();
        var holder = await gate.Auth.Accounts.AccountAsync(account, cancellationToken).ConfigureAwait(false)
            ?? throw ServerProblemException.NotFound("No such account.");
        if (holder.Frozen)
        {
            throw new ServerProblemException(403, "account_frozen", "This account may do nothing for now.");
        }

        var stored = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        Entry entry;
        string token;
        TokenRecord record;
        List<string> granted;
        lock (gate.Table)
        {
            gate.Table.Purge(Now());
            entry = gate.Table.Entries.Values.FirstOrDefault(e => e.Id == id && e.Phase is Waiting)
                ?? throw ServerProblemException.NotFound("No such pairing is waiting.");
            granted = [.. entry.Scopes.Where(s => (scopes is null || scopes.Contains(s)) && holder.Scopes.Contains(s))];
            if (granted.Count == 0)
            {
                throw ServerProblemException.BadRequest("The account holds none of the scopes this device asks for.");
            }

            (token, record) = NewToken(gate, holder.Name, entry.Device, granted, entry.Key, ratingCap, null);

            // The phase changes before anything is awaited: a second approval of the same pairing finds it no
            // longer waiting.
            entry.Phase = new Approved(token, granted, ratingCap, stored.Task);
        }

        try
        {
            await gate.Auth.Tokens.InsertAsync(TokenStore.Hash(token), record, cancellationToken).ConfigureAwait(false);
            stored.SetResult();
        }
        catch (Exception error)
        {
            // Whatever stopped the store, no token was kept: the device must not be left approved.
            lock (gate.Table)
            {
                entry.Phase = Waiting.Instance;
            }

            stored.SetException(error);
            if (error is OperationCanceledException)
            {
                throw;
            }

            throw Failed(new ServerRequest(string.Empty, string.Empty), error);
        }

        return granted;
    }

    /// <summary>Refuses the pairing <paramref name="id"/>: the device is told so at its next poll. Whether one was waiting.</summary>
    public bool RefusePairing(string id)
    {
        ArgumentNullException.ThrowIfNull(id);
        if (_gate is not { } gate)
        {
            return false;
        }

        lock (gate.Table)
        {
            gate.Table.Purge(Now());
            var entry = gate.Table.Entries.Values.FirstOrDefault(e => e.Id == id && e.Phase is Waiting);
            if (entry is null)
            {
                return false;
            }

            entry.Phase = Refused.Instance;
            return true;
        }
    }

    private Gate PairingGate() => _gate ?? throw ServerProblemException.NotFound("This server does not pair.");

    private (string Token, TokenRecord Record) NewToken(
        Gate gate,
        string account,
        string device,
        IReadOnlyList<string> granted,
        byte[]? key,
        RatingCap? ratingCap,
        string? invitation)
    {
        var now = Now();
        var token = "et_" + Signatures.ToBase64Url(Random(gate.Auth.Entropy, 32));
        var lifetime = gate.Auth.TokenLifetime;
        var record = new TokenRecord
        {
            Id = "d_" + Convert.ToHexStringLower(Random(gate.Auth.Entropy, 8)),
            Account = account,
            Device = device,
            Scopes = granted,
            Created = now,
            Expires = lifetime is { } l ? now + l : null,
            Key = key,
            RatingCap = ratingCap,
            Invitation = invitation,
        };
        return (token, record);
    }

    private static byte[] Random(Action<Span<byte>> entropy, int bytes)
    {
        var buffer = new byte[bytes];
        entropy(buffer);
        return buffer;
    }

    /// <summary>A device's key as the pairing request sends it, or <c>null</c> when it is not one SPEC.md § 5.4 accepts.</summary>
    private static byte[]? DeviceKey(JsonElement value)
    {
        if (value.ValueKind != JsonValueKind.Object ||
            !value.TryGetProperty("alg", out var alg) || alg.ValueKind != JsonValueKind.String || alg.GetString() != Signatures.Alg ||
            !value.TryGetProperty("public_key", out var field) || field.ValueKind != JsonValueKind.String)
        {
            return null;
        }

        var text = field.GetString()!;
        if (text.Length != 44 || !text.EndsWith('='))
        {
            return null;
        }

        var raw = PeerRules.FromBase64(text);
        return raw is { Length: 32 } && Signatures.AcceptableDeviceKey(raw) ? raw : null;
    }

    /// <summary>
    /// The address as the limits on pairing know it: an IPv4 address that came as an IPv6 one is the IPv4 address, and
    /// an IPv6 address is its /64 (a host owns a whole /64, so the limits count it once, as the Rust server does).
    /// </summary>
    internal static string? Unmap(string? address)
    {
        if (address is null)
        {
            return null;
        }

        var lower = address.ToLowerInvariant();
        if (lower.StartsWith("::ffff:", StringComparison.Ordinal) && Ipv4Form.IsMatch(lower[7..]))
        {
            return lower[7..];
        }

        var scope = address.IndexOf('%', StringComparison.Ordinal);
        if (System.Net.IPAddress.TryParse(scope < 0 ? address : address[..scope], out var ip)
            && ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6)
        {
            if (ip.IsIPv4MappedToIPv6)
            {
                return ip.MapToIPv4().ToString();
            }

            Span<byte> bytes = stackalloc byte[16];
            ip.TryWriteBytes(bytes, out _);
            bytes[8..].Clear();
            return new System.Net.IPAddress(bytes).ToString() + "/64";
        }

        return address;
    }

    private static string HtmlEscape(string text) => text
        .Replace("&", "&amp;", StringComparison.Ordinal)
        .Replace("<", "&lt;", StringComparison.Ordinal)
        .Replace(">", "&gt;", StringComparison.Ordinal)
        .Replace("\"", "&quot;", StringComparison.Ordinal)
        .Replace("'", "&#39;", StringComparison.Ordinal);

    /// <summary><c>POST &lt;base&gt;/v1/pairing</c> (SPEC.md § 5.2): a device asks for a code.</summary>
    private async Task<ServerReply> PairStartAsync(ServerRequest request, CancellationToken ct)
    {
        var gate = PairingGate();
        Query(request);
        var raw = DocumentOf(request, AnonymousBodyLimit);
        var device = raw.TryGetProperty("device", out var named) && named.ValueKind == JsonValueKind.String
            ? named.GetString()!.Trim()
            : string.Empty;
        if (device.Length == 0 || Encoding.UTF8.GetByteCount(device) > 512 || device.Any(char.IsControl))
        {
            throw ServerProblemException.BadRequest("device is the device's name, 512 bytes at most, without control characters.");
        }

        if (!raw.TryGetProperty("scopes", out var asked) || asked.ValueKind != JsonValueKind.Array ||
            asked.EnumerateArray().Any(s => s.ValueKind != JsonValueKind.String))
        {
            throw ServerProblemException.BadRequest("scopes is a list of scopes.");
        }

        var named2 = asked.EnumerateArray().Select(s => s.GetString()!).ToHashSet(StringComparer.Ordinal);
        var wanted = Vocabulary.Scopes.Where(named2.Contains).ToList();
        if (wanted.Count == 0)
        {
            throw ServerProblemException.BadRequest(Text.Format($"scopes names none of {string.Join(", ", Vocabulary.Scopes)}."));
        }

        byte[]? key = null;
        if (raw.TryGetProperty("key", out var field))
        {
            key = DeviceKey(field)
                ?? throw ServerProblemException.BadRequest("key is {alg: ed25519, public_key: the 32 bytes of an Ed25519 key, base64}.");
        }

        if (key is null && !gate.Auth.BearerOnly)
        {
            throw new ServerProblemException(
                400,
                "key_required",
                "This server binds every token to a device key: send one (key: {alg: ed25519, public_key}, SPEC.md § 5.4).");
        }

        var from = Unmap(request.Remote);
        var now = Now();
        var table = gate.Table;
        lock (table)
        {
            table.Purge(now);
            var wait = table.Rate.Hit(from, now);
            if (wait > 0)
            {
                throw ServerProblemException.SlowDown(wait, "Too many pairing requests from this address.");
            }
        }

        Redeemed? invited = null;
        if (raw.TryGetProperty("invitation", out var invitation) && invitation.ValueKind != JsonValueKind.Null)
        {
            if (invitation.ValueKind != JsonValueKind.String)
            {
                throw ServerProblemException.BadRequest("invitation is the code an admin gave (SPEC.md § 5.5).");
            }

            int attempt;
            lock (table)
            {
                attempt = table.Attempts.Wait(from, now);
            }

            if (attempt > 0)
            {
                throw ServerProblemException.SlowDown(attempt, "Too many attempts at invitations from this address.");
            }

            // A full table is known before the invitation is used up and a token stored for nobody to take.
            lock (table)
            {
                if (table.Entries.Count >= PendingLimit)
                {
                    throw ServerProblemException.SlowDown(table.Interval, "Too many pairings are waiting; try again later.");
                }
            }

            invited = gate.Auth.Admin is { } admin
                ? await RedeemAsync(gate, admin, PairingText.Typed(invitation.GetString()!), wanted, now, ct).ConfigureAwait(false)
                : null;
            if (invited is null)
            {
                lock (table)
                {
                    table.Attempts.Record(from, now);
                }

                throw new ServerProblemException(410, "gone", "This invitation is unknown, expired, revoked or used up (SPEC.md § 5.5).");
            }
        }

        string code;
        string poll;
        string id;
        Phase phase = Waiting.Instance;
        if (invited is not null)
        {
            // An invitation approves at once (SPEC.md § 5.5): the first poll gives the token.
            var (token, record) = NewToken(gate, invited.Account, device, invited.Scopes, key, invited.RatingCap, invited.Invitation);
            await gate.Auth.Tokens.InsertAsync(TokenStore.Hash(token), record, ct).ConfigureAwait(false);
            phase = new Approved(token, invited.Scopes, invited.RatingCap, Task.CompletedTask);
        }

        lock (table)
        {
            if (table.Entries.Count >= PendingLimit)
            {
                throw ServerProblemException.SlowDown(table.Interval, "Too many pairings are waiting; try again later.");
            }

            do
            {
                code = new string([.. Random(gate.Auth.Entropy, CodeSymbols).Select(b => Vocabulary.CodeAlphabet[b & 31])]);
            }
            while (table.Entries.Values.Any(e => e.Code == code));

            poll = "p_" + Signatures.ToBase64Url(Random(gate.Auth.Entropy, 24));
            id = "pr_" + Signatures.ToBase64Url(Random(gate.Auth.Entropy, 9));
            table.Entries[poll] = new Entry(id, code, device, wanted, key, phase, now, now + table.Expires);
        }

        if (invited is null)
        {
            // A pairing waiting for approval (SPEC.md § 18.2): for the administration
            var waiting = new JsonObject { ["id"] = id, ["code"] = code, ["device"] = device };
            if (key is not null)
            {
                waiting["key"] = Signatures.ShortKeyFingerprint(key);
            }

            waiting["expires"] = ServerTime.FormatRfc3339(now + table.Expires);
            Record("pairing", waiting);
        }

        var verify = Origin(request) + gate.Auth.PairPath;
        var shown = PairingText.Shown(code);
        var reply = JsonReply(
            request,
            200,
            new PairingCode
            {
                Schema = Documents.Schema,
                VerifyComplete = verify + "?code=" + shown,
                Code = shown,
                Verify = verify,
                Poll = Base + "/v1/pairing/" + poll,
                Interval = table.Interval,
                Expires = table.Expires,
            }.ToJson());
        reply.Headers.Set("Cache-Control", "no-store");
        return reply;
    }

    /// <summary>
    /// What redeeming an invitation gives (SPEC.md § 5.5): the account, the scopes (those the device asked, that the
    /// invitation and the account hold), its cap and id; <c>null</c> for an invitation that is unknown, expired,
    /// revoked or used up.
    /// </summary>
    private static async Task<Redeemed?> RedeemAsync(Gate gate, IAccountAdmin admin, string code, IReadOnlyList<string> asked, long now, CancellationToken ct)
    {
        AccountInvitation? found = null;
        foreach (var i in await admin.InvitationsAsync(ct).ConfigureAwait(false))
        {
            if (CryptographicOperations.FixedTimeEquals(Utf8(PairingText.Typed(i.Code)), Utf8(code)) && i.Redeemable(now))
            {
                found = i;
            }
        }

        if (found is null)
        {
            return null;
        }

        var account = await gate.Auth.Accounts.AccountAsync(found.User, ct).ConfigureAwait(false);
        if (account is null)
        {
            return null;
        }

        var invitation = found;
        List<string> scopes = [.. asked.Where(s => invitation.Scopes.Contains(s) && account.Scopes.Contains(s))];
        if (scopes.Count == 0)
        {
            throw ServerProblemException.BadRequest("The invitation holds none of the scopes this device asks for.");
        }

        var redeemed = await admin.RedeemAsync(code, now, ct).ConfigureAwait(false);
        return redeemed is null ? null : new Redeemed(redeemed.User, scopes, redeemed.RatingCap, redeemed.Id);
    }

    private sealed record Redeemed(string Account, IReadOnlyList<string> Scopes, RatingCap? RatingCap, string Invitation);

    /// <summary><c>GET &lt;base&gt;/v1/pairing/{poll}</c> (SPEC.md § 5.2): the device asks whether it was approved. The token comes once.</summary>
    private async Task<ServerReply> PairPollAsync(ServerRequest request, string poll, CancellationToken ct)
    {
        _ = ct;
        var gate = PairingGate();
        Query(request);
        var table = gate.Table;
        byte[]? key;
        lock (table)
        {
            table.Purge(Now());
            key = table.Entries.GetValueOrDefault(poll)?.Key;
        }

        if (key is { } bound)
        {
            CheckSignature(request, bound, withToken: false);
        }

        Entry entry;
        Phase phase;
        lock (table)
        {
            var now = Now();
            table.Purge(now);
            entry = table.Entries.GetValueOrDefault(poll)
                ?? throw ServerProblemException.Gone("Refused, expired, already collected or unknown.");

            // `interval` counts from the last poll answered, never from one refused (L-5.2-15): a client that waits
            // Retry-After, the time left, is answered.
            var gap = (table.Interval * 4 + 4) / 5;
            if (entry.Polled is { } polled && now - polled < gap)
            {
                throw ServerProblemException.SlowDown((int)(gap - (now - polled)), Text.Format($"Poll every {table.Interval} seconds."));
            }

            entry.Polled = now;
            phase = entry.Phase;
            if (phase is Refused or Approved)
            {
                table.Entries.Remove(poll);
            }
        }

        switch (phase)
        {
            case Refused:
                throw new ServerProblemException(410, "gone", "The user refused this device.", "Pairing refused");
            case Approved approved:
                await approved.Stored.ConfigureAwait(false);
                var lifetime = gate.Auth.TokenLifetime;
                var reply = JsonReply(
                    request,
                    200,
                    new PairingToken
                    {
                        Schema = Documents.Schema,
                        Token = approved.Token,
                        Scopes = approved.Granted,
                        Expires = lifetime,
                        Bound = entry.Key is not null,
                        RatingCap = approved.RatingCap,
                    }.ToJson());
                reply.Headers.Set("Cache-Control", "no-store");
                return reply;
            default:
                var waiting = new Headers();
                waiting.Set("Cache-Control", "no-store");
                waiting.Set("Content-Length", "0");
                return new ServerReply(202, waiting);
        }
    }

    /// <summary>The origin the caller called, from <c>Host</c>: where the pairing page is.</summary>
    private static string Origin(ServerRequest request)
    {
        var host = request.Headers["Host"]?.Trim() ?? string.Empty;
        if (host.Length == 0 || HostBad.IsMatch(host))
        {
            throw ServerProblemException.BadRequest("Name the host you call: send Host.");
        }

        return (request.Secure ? "https" : "http") + "://" + host.ToLowerInvariant();
    }

    /// <summary>
    /// The page at <c>auth.pair_path</c>: a person types the code the device shows, and where the application has
    /// them signed in (<see cref="IApprover"/>), approves.
    /// </summary>
    private async Task<ServerReply> PairPageAsync(ServerRequest request, CancellationToken ct)
    {
        try
        {
            var gate = PairingGate();
            var approver = gate.Auth.Approver is not null;
            string body;
            switch (request.Method)
            {
                case "GET" or "HEAD":
                    body = await PairViewAsync(request, gate, ct).ConfigureAwait(false);
                    break;
                case "POST" when approver:
                    body = await PairDecideAsync(request, gate, ct).ConfigureAwait(false);
                    break;
                default:
                    throw ServerProblemException.MethodNotAllowed(approver ? ["GET", "HEAD", "POST"] : ["GET", "HEAD"]);
            }

            var bytes = Encoding.UTF8.GetBytes(body);
            var headers = new Headers();
            headers.Set("Content-Type", "text/html; charset=utf-8");
            headers.Set("Cache-Control", "no-store");
            headers.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'");
            headers.Set("X-Content-Type-Options", "nosniff");
            headers.Set("Referrer-Policy", "no-referrer");
            headers.Set("Content-Length", Text.Format($"{bytes.Length}"));
            return new ServerReply(200, headers, request.Method == "HEAD" ? EmptyBody.Instance : new BytesBody(bytes));
        }
        catch (ServerProblemException problem)
        {
            return ProblemReply(request, problem);
        }
    }

    private static string PairHtml(string inner) =>
        "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">" +
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">" +
        "<meta name=\"referrer\" content=\"no-referrer\"><title>Pair a device</title>" +
        "<style>body{font:1rem/1.5 system-ui,sans-serif;max-width:34rem;margin:2rem auto;padding:0 1rem}" +
        "code,dd{font-family:ui-monospace,monospace}dt{font-weight:600;margin-top:.75rem}fieldset{margin:1rem 0}" +
        "button{font:inherit;margin-right:.5rem}</style>" +
        "</head><body><main><h1>Pair a device</h1>" + inner + "</main></body></html>\n";

    private static async Task<string?> PairAccountAsync(Gate gate, ServerRequest request, CancellationToken ct)
    {
        if (gate.Auth.Approver is not { } approver)
        {
            return null;
        }

        var name = await approver.AccountAsync(request, ct).ConfigureAwait(false);
        return name is null || await gate.Auth.Accounts.AccountAsync(name, ct).ConfigureAwait(false) is null ? null : name;
    }

    private async Task<string> PairViewAsync(ServerRequest request, Gate gate, CancellationToken ct)
    {
        var q = Query(request);
        var code = q.GetValueOrDefault("code") ?? string.Empty;
        PendingPairing? found = null;
        var looked = false;
        if (PairingText.Typed(code).Length > 0)
        {
            looked = true;
            found = PairingByCode(code, request.Remote);
        }

        var account = await PairAccountAsync(gate, request, ct).ConfigureAwait(false);
        var body = new StringBuilder();
        if (found is not null)
        {
            body.Append(CultureInfo.InvariantCulture, $"<dl><dt>Code</dt><dd>{HtmlEscape(found.Code)}</dd><dt>Device</dt><dd>{HtmlEscape(found.Device)}</dd><dt>Asks for</dt><dd>{HtmlEscape(string.Join(", ", found.Scopes))}</dd>");
            if (found.KeyFingerprint is { } fingerprint)
            {
                body.Append(CultureInfo.InvariantCulture, $"<dt>Device key</dt><dd>{HtmlEscape(fingerprint)}</dd>");
            }

            body.Append("</dl>");
        }
        else if (looked)
        {
            body.Append("<p>No device waits with this code: it may have expired. Start again on the device.</p>");
        }

        if (gate.Auth.Fingerprint is { } own)
        {
            body.Append(CultureInfo.InvariantCulture, $"<dl><dt>This server's key</dt><dd>{HtmlEscape(own)}</dd></dl><p>Approve the device only if this fingerprint is the one the device shows.</p>");
        }
        else
        {
            body.Append("<p>Approve the device only if the code and the device name are the ones it shows.</p>");
        }

        if (account is not null && found is not null)
        {
            var held = (await gate.Auth.Accounts.AccountAsync(account, ct).ConfigureAwait(false))?.Scopes ?? [];
            var token = _forms.Seal("a", new JsonObject { ["p"] = found.Id, ["a"] = account, ["t"] = Now() });
            body.Append(CultureInfo.InvariantCulture, $"<p>Signed in as <b>{HtmlEscape(account)}</b>. Opening this page approved nothing.</p><form method=\"post\"><input type=\"hidden\" name=\"form\" value=\"{HtmlEscape(token)}\"><fieldset><legend>Let this device use</legend>");
            var offered = 0;
            foreach (var scope in found.Scopes.Where(held.Contains))
            {
                offered++;
                var s = HtmlEscape(scope);
                body.Append(CultureInfo.InvariantCulture, $"<label><input type=\"checkbox\" name=\"scope\" value=\"{s}\" checked> {s}</label><br>");
            }

            if (offered == 0)
            {
                body.Append("<p>This account holds none of what the device asks for.</p>");
            }

            body.Append("</fieldset>");
            if (offered > 0)
            {
                body.Append("<button name=\"action\" value=\"approve\">Approve</button>");
            }

            body.Append("<button name=\"action\" value=\"refuse\">Refuse</button></form>");
        }
        else if (account is not null)
        {
            body.Append(CultureInfo.InvariantCulture, $"<p>Signed in as <b>{HtmlEscape(account)}</b>. Opening this page approves nothing.</p>");
        }
        else if (gate.Auth.Approver is not null)
        {
            body.Append("<p>Opening this page approves nothing: sign in to this server to approve the device.</p>");
        }
        else
        {
            body.Append("<p>Opening this page approves nothing: approve the device where you sign in to this server.</p>");
        }

        body.Append("<form method=\"get\"><label>Code <input name=\"code\" autocomplete=\"off\" autocapitalize=\"characters\" spellcheck=\"false\" maxlength=\"40\"></label> <button type=\"submit\">Show the device</button></form>");
        return PairHtml(body.ToString());
    }

    private async Task<string> PairDecideAsync(ServerRequest request, Gate gate, CancellationToken ct)
    {
        var essence = (request.Headers["Content-Type"] ?? string.Empty).Split(';')[0].Trim().ToLowerInvariant();
        if (essence != "application/x-www-form-urlencoded")
        {
            throw ServerProblemException.BadRequest("The body is application/x-www-form-urlencoded.");
        }

        if (request.Body.Length > FormLimit)
        {
            throw new ServerProblemException(413, "too_large", Text.Format($"At most {FormLimit} bytes here."));
        }

        var account = await PairAccountAsync(gate, request, ct).ConfigureAwait(false)
            ?? throw new ServerProblemException(401, "unauthorized", "Sign in to this server to approve a device.");
        var form = string.Empty;
        var action = string.Empty;
        var granted = new List<string>();
        foreach (var pair in Encoding.Latin1.GetString(request.Body.Span).Split('&'))
        {
            var cut = pair.IndexOf('=', StringComparison.Ordinal);
            var name = PercentDecode(cut < 0 ? pair : pair[..cut], plus: true);
            var value = cut < 0 ? string.Empty : PercentDecode(pair[(cut + 1)..], plus: true);
            if (name is null || value is null)
            {
                continue;
            }

            switch (name)
            {
                case "form":
                    form = value;
                    break;
                case "action":
                    action = value;
                    break;
                case "scope":
                    granted.Add(value);
                    break;
            }
        }

        var id = FormPairing(form, account, gate.Auth.PairExpires)
            ?? throw new ServerProblemException(
                403,
                "forbidden",
                "This form is not one this server gave you, or it is too old: open the page again.");
        switch (action)
        {
            case "approve":
                var given = await ApprovePairingAsync(id, account, granted, cancellationToken: ct).ConfigureAwait(false);
                return PairHtml(CultureInfo.InvariantCulture, $"<p>Approved: the device may use {HtmlEscape(string.Join(", ", given))}. It collects its token by itself.</p>");
            case "refuse":
                return RefusePairing(id)
                    ? PairHtml("<p>Refused: the device is told so.</p>")
                    : throw ServerProblemException.NotFound("No such pairing is waiting.");
            default:
                throw ServerProblemException.BadRequest("The action is approve or refuse.");
        }
    }

    private static string PairHtml(IFormatProvider provider, FormattableString inner) => PairHtml(inner.ToString(provider));

    /// <summary>The pairing a form of the page was given for, if it is one this server gave to <paramref name="account"/> not more than <paramref name="lifetime"/> seconds ago.</summary>
    private string? FormPairing(string token, string account, int lifetime)
    {
        if (_forms.Open("a", token) is not JsonObject payload)
        {
            return null;
        }

        var now = Now();
        return payload["a"] is JsonValue a && a.TryGetValue<string>(out var who) && who == account &&
               payload["t"] is JsonValue t && t.TryGetValue<long>(out var given) && given <= now && now - given <= lifetime &&
               payload["p"] is JsonValue p && p.TryGetValue<string>(out var id)
            ? id
            : null;
    }

    [GeneratedRegex(@"^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+\z", RegexOptions.CultureInvariant)]
    private static partial Regex Ipv4Pattern();

    [GeneratedRegex(@"[/?#@ \t]", RegexOptions.CultureInvariant)]
    private static partial Regex HostBadPattern();

    private static readonly Regex Ipv4Form = Ipv4Pattern();
    private static readonly Regex HostBad = HostBadPattern();

    private abstract class Phase;

    private sealed class Waiting : Phase
    {
        public static Waiting Instance { get; } = new();
    }

    private sealed class Approved(string token, IReadOnlyList<string> granted, RatingCap? ratingCap, Task stored) : Phase
    {
        public string Token { get; } = token;

        public IReadOnlyList<string> Granted { get; } = granted;

        public RatingCap? RatingCap { get; } = ratingCap;

        /// <summary>The token is kept: a poll answers once it is.</summary>
        public Task Stored { get; } = stored;
    }

    private sealed class Refused : Phase
    {
        public static Refused Instance { get; } = new();
    }

    private sealed class Entry(string id, string code, string device, IReadOnlyList<string> scopes, byte[]? key, Phase phase, long created, long until)
    {
        public string Id { get; } = id;

        public string Code { get; } = code;

        public string Device { get; } = device;

        public IReadOnlyList<string> Scopes { get; } = scopes;

        public byte[]? Key { get; } = key;

        public Phase Phase { get; set; } = phase;

        public long Created { get; } = created;

        public long Until { get; } = until;

        public long? Polled { get; set; }

        public PendingPairing View() => new(
            Id,
            PairingText.Shown(Code),
            Device,
            Scopes,
            Key is { } k ? Signatures.ShortKeyFingerprint(k) : null,
            Created,
            Until);
    }

    /// <summary>Counts what an address does in a window of time (SPEC.md § 5.2).</summary>
    private sealed class Limiter(int count, int window)
    {
        private readonly Dictionary<string, List<long>> _events = new(StringComparer.Ordinal);
        private List<long>? _unknown;

        /// <summary>How many seconds until <paramref name="key"/> may do it again; 0 when it may now.</summary>
        public int Wait(string? key, long now)
        {
            if (_events.Count > 10000)
            {
                foreach (var stale in _events.Where(e => now - e.Value[^1] >= window).Select(e => e.Key).ToList())
                {
                    _events.Remove(stale);
                }
            }

            var times = key is null ? _unknown : _events.GetValueOrDefault(key);
            if (times is null)
            {
                return 0;
            }

            while (times.Count > 0 && now - times[0] >= window)
            {
                times.RemoveAt(0);
            }

            if (times.Count >= count)
            {
                var left = window - (now - times[0]);
                return (int)Math.Max(left, 1);
            }

            return 0;
        }

        public void Record(string? key, long now)
        {
            if (key is null)
            {
                (_unknown ??= []).Add(now);
            }
            else
            {
                if (!_events.TryGetValue(key, out var times))
                {
                    _events[key] = times = [];
                }

                times.Add(now);
            }
        }

        /// <summary>Counts one more for <paramref name="key"/>, or says how long to wait.</summary>
        public int Hit(string? key, long now)
        {
            var wait = Wait(key, now);
            if (wait == 0)
            {
                Record(key, now);
            }

            return wait;
        }
    }

    private sealed class PairTable(ServerAuth auth)
    {
        public Dictionary<string, Entry> Entries { get; } = new(StringComparer.Ordinal);

        public Limiter Rate { get; } = new(auth.PairRate.Count, auth.PairRate.Window);

        public Limiter Attempts { get; } = new(auth.PairAttempts.Count, auth.PairAttempts.Window);

        public int Interval { get; } = auth.PairInterval;

        public int Expires { get; } = auth.PairExpires;

        public void Purge(long now)
        {
            foreach (var key in Entries.Where(e => e.Value.Until <= now).Select(e => e.Key).ToList())
            {
                Entries.Remove(key);
            }
        }
    }
}
