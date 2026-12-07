// SPDX-License-Identifier: MIT

using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Lantern;

/// <summary>
/// A pairing under way (SPEC.md § 5.2). Show <see cref="Code"/>, <see cref="Verify"/> and <see cref="Fingerprint"/>
/// (the short fingerprint of the key of the server the client talks to: the user compares it with the one the
/// server's page shows), and <see cref="VerifyComplete"/> as a QR code the client draws, the code and the
/// fingerprint kept next to it. Then <see cref="LanternClient.WaitForPairingAsync"/>, or
/// <see cref="LanternClient.PollPairingAsync"/> every <see cref="Interval"/>.
/// </summary>
public sealed class Pairing
{
    internal Pairing(PairingCode document, SigningKey? key, string? spki, string pollUrl, DateTimeOffset started)
    {
        Document = document;
        Key = key;
        Spki = spki;
        PollUrl = pollUrl;
        Interval = TimeSpan.FromSeconds(document.Interval);
        Started = started;
    }

    /// <summary>The server's pairing code document.</summary>
    public PairingCode Document { get; }

    /// <summary>The device key the token will be bound to; <c>null</c> for a bearer-only pairing.</summary>
    public SigningKey? Key { get; }

    /// <summary>The fingerprint of the key of the server's connection (hex); <c>null</c> over plain HTTP.</summary>
    public string? Spki { get; }

    /// <summary>The address to poll, on the server's origin.</summary>
    public string PollUrl { get; }

    /// <summary>The time between two polls.</summary>
    public TimeSpan Interval { get; }

    /// <summary>When the pairing started.</summary>
    public DateTimeOffset Started { get; }

    /// <summary>What the user types or compares.</summary>
    public string Code => Document.Code;

    /// <summary>The server's approval page.</summary>
    public string Verify => Document.Verify;

    /// <summary>The QR code's text: <see cref="Verify"/> with the code in its query.</summary>
    public string VerifyComplete => Document.VerifyComplete.Length > 0 ? Document.VerifyComplete : Document.Verify;

    /// <summary>The short fingerprint of the server's key as this client sees it; <c>null</c> over plain HTTP.</summary>
    public string? Fingerprint => Spki is null ? null : Lantern.Spki.ShortFingerprint(Spki);

    /// <summary>Whether the code has run out.</summary>
    public bool IsExpired(DateTimeOffset now) => now - Started >= TimeSpan.FromSeconds(Document.Expires);
}

/// <summary>Options of <see cref="LanternClient.PairAsync"/>.</summary>
public sealed record PairOptions
{
    /// <summary>The device key; a new one is made when <c>null</c>, unless <see cref="Bearer"/> is set.</summary>
    public SigningKey? Key { get; init; }

    /// <summary>Asks for a token bound to no key (a server may refuse it).</summary>
    public bool Bearer { get; init; }

    /// <summary>An invitation's code (SPEC.md § 5.5).</summary>
    public string? Invitation { get; init; }

    // The invitation's code is a secret: it is kept out of logs and debugger output.
    private bool PrintMembers(System.Text.StringBuilder builder)
    {
        builder.Append(System.Globalization.CultureInfo.InvariantCulture, $"Bearer = {Bearer}, Invitation = {(Invitation is null ? "null" : "***")}");
        return true;
    }
}

public sealed partial class LanternClient
{
    /// <summary>
    /// Starts a pairing (SPEC.md § 5.2): the server gives a code, and the user approves it on the server's side.
    /// Over a connection no CA vouches for (trust on first use), the key seen is pinned from here on.
    /// </summary>
    /// <param name="device">The device's name, 512 bytes at most.</param>
    /// <param name="scopes">The scopes asked for.</param>
    /// <param name="options">The device key, a bearer-only token, an invitation.</param>
    /// <param name="cancellationToken">Cancels the call.</param>
    public async Task<Pairing> PairAsync(string device, IEnumerable<string> scopes, PairOptions? options = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(device);
        ArgumentNullException.ThrowIfNull(scopes);
        options ??= new PairOptions();
        if (string.IsNullOrWhiteSpace(device) || Encoding.UTF8.GetByteCount(device) > Limits.MaxName)
        {
            throw new DocumentException("device", "device is the device's name, 512 bytes at most");
        }

        var asked = scopes.Distinct(StringComparer.Ordinal).ToList();
        if (asked.Count == 0)
        {
            throw new DocumentException("scopes", "ask for one scope at least");
        }

        if (Hello is null)
        {
            await HandshakeAsync(cancellationToken).ConfigureAwait(false);
        }

        var key = options.Key ?? (options.Bearer ? null : SigningKey.Generate(_options.Entropy));
        var request = new PairingRequest
        {
            Schema = Documents.Schema,
            Device = device,
            Scopes = asked,
            Key = key?.Document,
            Invitation = options.Invitation,
        };
        var call = new Call("pairing", "/pairing")
        {
            Method = "POST",
            Body = Encoding.UTF8.GetBytes(request.ToJson().ToJsonString()),
            JsonBody = true,
            Anonymous = true,
        };
        var reply = await SendAsync(call, cancellationToken).ConfigureAwait(false);
        var code = Document(reply.Body, "pairing", PairingCode.FromJson);
        Pairings.CheckCode(code, _root);
        var spki = LastSpki;
        if (spki is not null)
        {
            Transport.PinSeen(spki);
        }

        var poll = OnOriginUrl(code.Poll, "pairing poll");
        return new Pairing(code, key, spki, poll, DateTimeOffset.UtcNow);
    }

    /// <summary>
    /// Polls once: the token once the user approved (the client then uses it), <c>null</c> while the server waits
    /// (<c>202</c>).
    /// </summary>
    /// <exception cref="ProblemException"><c>410</c> when the code is refused, expired, collected or unknown; <c>429</c> (<c>slow_down</c>) when polled too often.</exception>
    public async Task<PairingToken?> PollPairingAsync(Pairing pairing, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(pairing);
        var call = new Call("pairing poll", string.Empty)
        {
            Url = pairing.PollUrl,
            Anonymous = true,
            Signer = pairing.Key,
            Statuses = [200, 202],
        };
        var reply = await SendAsync(call, cancellationToken).ConfigureAwait(false);
        if (reply.Status == 202)
        {
            return null;
        }

        var token = Document(reply.Body, "pairing poll", PairingToken.FromJson);
        SetToken(token.Token, token.Bound is null or true ? pairing.Key : null);
        return token;
    }

    /// <summary>
    /// Polls until the user approves, the code expires (<see cref="ProblemException"/> of kind
    /// <see cref="ProblemKind.Gone"/>) or the call is cancelled, then reads the handshake again (the account is the
    /// paired one now) and gives the record to keep; it is saved to <paramref name="store"/> when one is given.
    /// </summary>
    /// <param name="pairing">The pairing.</param>
    /// <param name="store">Where to keep the record, if anywhere.</param>
    /// <param name="wait">Waits between two polls; <see cref="Task.Delay(TimeSpan, CancellationToken)"/> by default (a test brings its own).</param>
    /// <param name="cancellationToken">Cancels the wait.</param>
    public async Task<ServerRecord> WaitForPairingAsync(
        Pairing pairing,
        IServerStore? store = null,
        Func<TimeSpan, CancellationToken, Task>? wait = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(pairing);
        wait ??= Task.Delay;
        var interval = pairing.Interval;
        while (true)
        {
            if (pairing.IsExpired(DateTimeOffset.UtcNow))
            {
                throw new ProblemException(410, ProblemKind.Gone, detail: "the pairing code expired");
            }

            PairingToken? token;
            try
            {
                token = await PollPairingAsync(pairing, cancellationToken).ConfigureAwait(false);
            }
            catch (ProblemException slow) when (slow.Kind == ProblemKind.SlowDown)
            {
                var retry = TimeSpan.FromSeconds(slow.RetryAfter ?? 0);
                interval = TimeSpan.FromTicks(Math.Max((interval + TimeSpan.FromSeconds(5)).Ticks, retry.Ticks));
                token = null;
            }

            if (token is not null)
            {
                await HandshakeAsync(cancellationToken).ConfigureAwait(false);
                var record = Record(pairing, token);
                if (store is not null)
                {
                    await store.SaveAsync(record, cancellationToken).ConfigureAwait(false);
                }

                return record;
            }

            await wait(interval, cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>
    /// What a client keeps of a server once paired (SPEC.md § 5.3): its uid, the key it pinned when no CA vouched
    /// for it, the token and the device key.
    /// </summary>
    private ServerRecord Record(Pairing pairing, PairingToken token)
    {
        var hello = Hello ?? throw new DocumentException("handshake", "no handshake yet");
        var bound = token.Bound is null or true;
        return new ServerRecord
        {
            Uid = hello.Uid,
            Url = _root + "/",
            Token = token.Token,
            Name = hello.Name,
            Spki = pairing.Spki ?? string.Empty,
            Scopes = token.Scopes,
            Paired = DateTimeOffset.UtcNow.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", System.Globalization.CultureInfo.InvariantCulture),
            Key = pairing.Key is not null && bound ? pairing.Key.SeedBase64 : string.Empty,
            Bound = token.Bound == true,
            RatingCap = token.RatingCap?.ToJson(),
        };
    }
}

/// <summary>What a client checks in a pairing code and an invitation's link before it shows or pins anything.</summary>
public static class Pairings
{
    /// <summary>
    /// Makes the checks a client makes on a pairing code before it shows anything (SPEC.md § 5.2): <c>verify</c> is an
    /// address it may open (HTTPS, or HTTP on loopback); <c>verify_complete</c> is on <c>verify</c>'s origin with the
    /// code in its query; the poll address is on the server's origin (<paramref name="root"/>).
    /// </summary>
    /// <exception cref="DocumentException">The code is not one to show.</exception>
    public static void CheckCode(PairingCode code, string root)
    {
        ArgumentNullException.ThrowIfNull(code);
        ArgumentNullException.ThrowIfNull(root);
        static DocumentException Bad(string reason) => new("pairing code", reason);
        bool ok;
        try
        {
            ok = Origins.PlainHttpAllowed(code.Verify);
        }
        catch (DocumentException)
        {
            ok = false;
        }

        if (!ok)
        {
            throw Bad(Text.Format($"verify \"{Text.Clip(code.Verify, 100)}\" is not an HTTPS address"));
        }

        if (code.VerifyComplete.Length > 0)
        {
            var same = false;
            try
            {
                same = Origins.OriginOf(code.VerifyComplete) == Origins.OriginOf(code.Verify)
                    && Uri.TryCreate(code.VerifyComplete, UriKind.Absolute, out var u)
                    && AlphaNumeric(u.Query).Contains(AlphaNumeric(code.Code), StringComparison.Ordinal);
            }
            catch (DocumentException)
            {
                // not an address: it is not the same
            }

            if (!same)
            {
                throw Bad("verify_complete is not verify's address with the code in it");
            }
        }

        if (Uri.TryCreate(code.Poll, UriKind.RelativeOrAbsolute, out var poll))
        {
            if (poll.IsAbsoluteUri)
            {
                bool onOrigin;
                try
                {
                    onOrigin = Origins.OriginOf(code.Poll) == Origins.OriginOf(root);
                }
                catch (DocumentException)
                {
                    onOrigin = false;
                }

                if (!onOrigin)
                {
                    throw Bad("the poll address is not on the server's origin");
                }
            }
        }
        else
        {
            throw Bad("the poll address is not an address");
        }

        if (code.Expires is < 1 or > 600 || code.Interval is < 1 or > 60)
        {
            throw Bad("expires is 1 to 600 seconds, interval 1 to 60");
        }
    }

    private static string AlphaNumeric(string text) =>
        new(text.ToUpperInvariant().Where(c => c is (>= '0' and <= '9') or (>= 'A' and <= 'Z')).ToArray());

    /// <summary>
    /// Reads an invitation's link (SPEC.md § 5.5): the server's origin, the invitation's code, and the fingerprint
    /// of its key when no CA vouches for its certificate (a client pins that one, without asking the user to compare).
    /// </summary>
    /// <exception cref="DocumentException">It is not an invitation's link.</exception>
    public static InvitationLink ParseInvitationLink(string link)
    {
        ArgumentNullException.ThrowIfNull(link);
        static DocumentException Bad(string reason) => new("invitation link", reason);
        bool ok;
        try
        {
            ok = Origins.PlainHttpAllowed(link);
        }
        catch (DocumentException)
        {
            ok = false;
        }

        if (!ok || !Uri.TryCreate(link, UriKind.Absolute, out var u))
        {
            throw Bad("an invitation's link is an HTTPS address");
        }

        var codes = new List<string>();
        var spkis = new List<string>();
        foreach (var pair in u.Query.TrimStart('?').Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            var eq = pair.IndexOf('=', StringComparison.Ordinal);
            var name = Uri.UnescapeDataString((eq < 0 ? pair : pair[..eq]).Replace('+', ' '));
            var value = eq < 0 ? string.Empty : Uri.UnescapeDataString(pair[(eq + 1)..].Replace('+', ' '));
            if (name == "invitation")
            {
                codes.Add(value);
            }
            else if (name == "spki")
            {
                spkis.Add(value);
            }
        }

        if (codes.Count != 1 || spkis.Count > 1)
        {
            throw Bad("an invitation's link carries one invitation code");
        }

        var code = codes[0].Trim().ToUpperInvariant();
        var symbols = code.Replace("-", string.Empty, StringComparison.Ordinal).Length;
        if (symbols is < 16 or > 32)
        {
            throw Bad("an invitation's code is 16 to 32 symbols");
        }

        string? spki = null;
        if (spkis.Count == 1)
        {
            spki = spkis[0].ToLowerInvariant();
            if (!Vocabulary.IsLowerSha256(spki))
            {
                throw Bad("spki is the server key's SHA-256, hex");
            }
        }

        return new InvitationLink(u.Scheme + "://" + u.Authority + "/", code, spki);
    }
}

/// <summary>What an invitation's link carries (SPEC.md § 5.5).</summary>
/// <param name="Url">The server's origin.</param>
/// <param name="Code">The invitation's code, upper case.</param>
/// <param name="Spki">The fingerprint of the server's key (SHA-256, hex), or <c>null</c> when the link names none.</param>
public sealed record InvitationLink(string Url, string Code, string? Spki)
{
    // The code redeems the invitation: it is kept out of logs and debugger output.
    private bool PrintMembers(System.Text.StringBuilder builder)
    {
        builder.Append(System.Globalization.CultureInfo.InvariantCulture, $"Url = {Url}, Code = ***, Spki = {Spki}");
        return true;
    }
}
