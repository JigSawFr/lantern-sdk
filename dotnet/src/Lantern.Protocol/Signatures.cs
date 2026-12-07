// SPDX-License-Identifier: MIT

using System.Globalization;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Org.BouncyCastle.Math.EC.Rfc8032;

namespace Lantern;

/// <summary>
/// Device keys and signed requests (SPEC.md § 5.4, RFC 9421): the signature base, the headers, the checks of a
/// server, and Ed25519 verification as § 8.4 asks for it (a key or an R of small order, or an S of L or more,
/// never verifies). The bytes are spelled out in <c>vectors/signatures.json</c> and <c>vectors/ed25519-refused.json</c>.
/// </summary>
public static partial class Signatures
{
    /// <summary>The label of the signature (<c>lantern</c>).</summary>
    public const string Label = "lantern";

    /// <summary>The only algorithm.</summary>
    public const string Alg = "ed25519";

    /// <summary><c>auth.skew</c> when a server announces none: 300 seconds.</summary>
    public const int DefaultSkew = 300;

    /// <summary>The lowest <c>auth.skew</c> a server may announce.</summary>
    public const int MinSkew = 60;

    /// <summary>The highest <c>auth.skew</c> a server may announce.</summary>
    public const int MaxSkew = 900;

    /// <summary>The bytes of <c>Signature-Input</c> or <c>Signature</c> a server reads at most.</summary>
    public const int HeaderLimit = 1024;

    private static readonly string[] SmallOrder =
    [
        "0100000000000000000000000000000000000000000000000000000000000000",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000080",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
    ];

    private static readonly BigInteger GroupOrder =
        (BigInteger.One << 252) + BigInteger.Parse("27742317777372353535851937790883648493", CultureInfo.InvariantCulture);

    private static readonly BigInteger FieldPrime = (BigInteger.One << 255) - 19;

    [GeneratedRegex("""^lantern=\(((?:"[a-z@-]+")(?: "[a-z@-]+")*)\);created=([0-9]{1,12});nonce="([A-Za-z0-9_-]{22,64})";keyid="([A-Za-z0-9_-]{43})";alg="ed25519"\z""", RegexOptions.CultureInvariant)]
    private static partial Regex InputPattern();

    [GeneratedRegex(@"^lantern=:([A-Za-z0-9+/]{86}==):\z", RegexOptions.CultureInvariant)]
    private static partial Regex ValuePattern();

    [GeneratedRegex(@"^[A-Za-z0-9_-]{22,64}\z", RegexOptions.CultureInvariant)]
    private static partial Regex NoncePattern();

    [GeneratedRegex(@"^(\[[0-9A-Fa-f:.]+\]|[^:\[\]]+)(?::([0-9]{1,5}))?\z", RegexOptions.CultureInvariant)]
    private static partial Regex HostPortPattern();

    [GeneratedRegex(@"[/?#@ \t]", RegexOptions.CultureInvariant)]
    private static partial Regex HostBadPattern();

    [GeneratedRegex("""^\s*lantern=\(((?:"[a-z@-]+"(?: "[a-z@-]+")*)?)\)((?:;[a-z]+=(?:"[^"]*"|[0-9]+))*)\s*\z""", RegexOptions.CultureInvariant)]
    private static partial Regex AcceptPattern();

    [GeneratedRegex("""(?:^|;)([a-z]+)=(?:"([^"]*)"|[0-9]+)""", RegexOptions.CultureInvariant)]
    private static partial Regex AcceptParamPattern();

    /// <summary>Base64url without padding.</summary>
    public static string ToBase64Url(ReadOnlySpan<byte> bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    /// <summary>The thumbprint of a key (<c>keyid</c>): the base64url of the SHA-256 of its 32 bytes.</summary>
    public static string KeyId(ReadOnlySpan<byte> publicKey) => ToBase64Url(SHA256.HashData(publicKey));

    /// <summary>The short fingerprint of a key, for people to compare: <c>21FE 31DF A154 A261</c>.</summary>
    public static string ShortKeyFingerprint(ReadOnlySpan<byte> publicKey)
    {
        var head = Convert.ToHexString(SHA256.HashData(publicKey))[..16];
        return string.Join(' ', Enumerable.Range(0, 4).Select(i => head.Substring(i * 4, 4)));
    }

    /// <summary>A nonce: 16 random bytes in base64url (22 characters).</summary>
    /// <exception cref="DocumentException"><paramref name="random"/> is not 16 bytes.</exception>
    public static string NewNonce(ReadOnlySpan<byte> random) =>
        random.Length == 16 ? ToBase64Url(random) : throw new DocumentException("nonce", "a nonce is made of 16 bytes");

    private static BigInteger LittleEndian(ReadOnlySpan<byte> bytes) => new(bytes, isUnsigned: true);

    private static bool RefusedPoint(ReadOnlySpan<byte> point)
    {
        var hex = Convert.ToHexStringLower(point);
        if (Array.IndexOf(SmallOrder, hex) >= 0)
        {
            return true;
        }

        var y = LittleEndian(point) & ((BigInteger.One << 255) - 1);
        return y >= FieldPrime;
    }

    private static readonly BigInteger CurveD =
        BigInteger.Remainder(-121665 * BigInteger.ModPow(121666, FieldPrime - 2, FieldPrime) + FieldPrime, FieldPrime);

    /// <summary>
    /// Whether <paramref name="key"/> (32 bytes) may be a device's public key (SPEC.md § 5.4): a canonical encoding
    /// of a point on the curve that is not of small order.
    /// </summary>
    public static bool AcceptableDeviceKey(ReadOnlySpan<byte> key)
    {
        if (key.Length != 32 || RefusedPoint(key))
        {
            return false;
        }

        var y = LittleEndian(key) & ((BigInteger.One << 255) - 1);
        var y2 = y * y % FieldPrime;
        var u = (y2 - 1 + FieldPrime) % FieldPrime;
        var v = (CurveD * y2 + 1) % FieldPrime;
        if (v.IsZero)
        {
            return false;
        }

        // x² = u / v must be a square in the field (Euler's criterion)
        var w = u * BigInteger.ModPow(v, FieldPrime - 2, FieldPrime) % FieldPrime;
        return w.IsZero || BigInteger.ModPow(w, (FieldPrime - 1) >> 1, FieldPrime).IsOne;
    }

    /// <summary>
    /// Verifies an Ed25519 signature as § 8.4 requires: a key or an R of small order, a key or an R that is not
    /// canonical, or an S of L or more, never verifies, whatever the equation says.
    /// </summary>
    public static bool Ed25519Verify(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature)
    {
        if (publicKey.Length != 32 || signature.Length != 64)
        {
            return false;
        }

        if (LittleEndian(signature[32..]) >= GroupOrder || RefusedPoint(publicKey) || RefusedPoint(signature[..32]))
        {
            return false;
        }

        try
        {
            return Ed25519.Verify(signature.ToArray(), 0, publicKey.ToArray(), 0, message.ToArray(), 0, message.Length);
        }
#pragma warning disable CA1031 // a point that is not on the curve, and the like: it does not verify
        catch (Exception)
#pragma warning restore CA1031
        {
            return false;
        }
    }

    /// <summary>The components a signature covers, in order (SPEC.md § 5.4).</summary>
    public static IReadOnlyList<string> SignedComponents(bool withToken, bool withBody)
    {
        var list = new List<string> { "@method", "@target-uri" };
        if (withToken)
        {
            list.Add("authorization");
        }

        if (withBody)
        {
            list.Add("content-digest");
        }

        return list;
    }

    /// <summary>The <c>@signature-params</c>: the covered components, then <c>created</c>, <c>nonce</c>, <c>keyid</c>, <c>alg</c>.</summary>
    public static string SignatureParams(IEnumerable<string> covered, long created, string nonce, string keyId)
    {
        ArgumentNullException.ThrowIfNull(covered);
        var inner = string.Join(' ', covered.Select(c => "\"" + c + "\""));
        return Text.Format($"({inner});created={created};nonce=\"{nonce}\";keyid=\"{keyId}\";alg=\"{Alg}\"");
    }

    /// <summary>The signature base (RFC 9421 § 2.5): one line per component, then the parameters, joined by <c>\n</c>.</summary>
    public static string SignatureBase(string method, string uri, string? authorization, string? digest, string parameters)
    {
        var lines = new List<string> { "\"@method\": " + method, "\"@target-uri\": " + uri };
        if (authorization is not null)
        {
            lines.Add("\"authorization\": " + authorization);
        }

        if (digest is not null)
        {
            lines.Add("\"content-digest\": " + digest);
        }

        lines.Add("\"@signature-params\": " + parameters);
        return string.Join('\n', lines);
    }

    /// <summary>
    /// The <c>@target-uri</c> of an absolute address: the scheme and host in lower case, the port only when it is
    /// not the scheme's default, the path and query as sent, without the fragment.
    /// </summary>
    /// <exception cref="DocumentException"><paramref name="url"/> is not an absolute http(s) address, or has user information.</exception>
    public static string TargetUri(string url)
    {
        ArgumentNullException.ThrowIfNull(url);
        static DocumentException Bad(string u) => new("url", Text.Clip(u, 100) + " is not an absolute http(s) URL");
        var cut = url.IndexOf("://", StringComparison.Ordinal);
        if (cut < 0)
        {
            throw Bad(url);
        }

        var scheme = url[..cut].ToLowerInvariant();
        if (scheme is not ("http" or "https"))
        {
            throw Bad(url);
        }

        var rest = url[(cut + 3)..];
        var end = rest.Length;
        foreach (var c in "/?#")
        {
            var at = rest.IndexOf(c, StringComparison.Ordinal);
            if (at >= 0 && at < end)
            {
                end = at;
            }
        }

        var authority = rest[..end];
        var tail = rest[end..];
        if (authority.Length == 0 || authority.Contains('@', StringComparison.Ordinal))
        {
            throw Bad(url);
        }

        var match = HostPortPattern().Match(authority);
        if (!match.Success)
        {
            throw Bad(url);
        }

        var host = match.Groups[1].Value.ToLowerInvariant();
        if (match.Groups[2].Success)
        {
            var n = int.Parse(match.Groups[2].Value, CultureInfo.InvariantCulture);
            if (n != (scheme == "https" ? 443 : 80))
            {
                host += ":" + n.ToString(CultureInfo.InvariantCulture);
            }
        }

        var hash = tail.IndexOf('#', StringComparison.Ordinal);
        if (hash >= 0)
        {
            tail = tail[..hash];
        }

        var q = tail.IndexOf('?', StringComparison.Ordinal);
        var path = q < 0 ? tail : tail[..q];
        var query = q < 0 ? string.Empty : tail[(q + 1)..];
        return scheme + "://" + host + (path.Length == 0 ? "/" : path) + (query.Length == 0 ? string.Empty : "?" + query);
    }

    /// <summary>The <c>@target-uri</c> of a request a server received: its scheme, its <c>Host</c> and its target.</summary>
    /// <exception cref="DocumentException">There is no <c>Host</c> a server can read.</exception>
    public static string ReceivedUri(string scheme, string host, string target)
    {
        ArgumentNullException.ThrowIfNull(host);
        ArgumentNullException.ThrowIfNull(target);
        var h = host.Trim();
        if (h.Length == 0 || HostBadPattern().IsMatch(h))
        {
            throw new DocumentException("host", "no Host this server can read");
        }

        return TargetUri(scheme + "://" + h + (target.StartsWith('/') ? string.Empty : "/") + target);
    }

    /// <summary>What the server wants signed, as an <c>Accept-Signature</c> header.</summary>
    public static string AcceptSignatureHeader(bool withToken, bool withBody, string? keyId = null)
    {
        var wanted = string.Join(' ', SignedComponents(withToken, withBody).Select(c => "\"" + c + "\""));
        var kid = keyId is null ? string.Empty : ";keyid=\"" + keyId + "\"";
        return Text.Format($"{Label}=({wanted}){kid};alg=\"{Alg}\"");
    }

    /// <summary>
    /// Reads an <c>Accept-Signature</c> (RFC 9421 § 5.1): the <c>lantern</c> member's components, <c>keyid</c> and
    /// <c>alg</c>; <c>null</c> when it has none or is not of the form.
    /// </summary>
    public static AcceptSignature? ParseAcceptSignature(string? value)
    {
        if (string.IsNullOrEmpty(value) || value.Length > HeaderLimit)
        {
            return null;
        }

        // Members are separated by a comma before another `name=`.
        var members = new List<string>();
        var start = 0;
        for (var i = 0; i < value.Length; i++)
        {
            if (value[i] != ',')
            {
                continue;
            }

            var rest = value[(i + 1)..].TrimStart();
            var n = 0;
            while (n < rest.Length && (char.IsAsciiLetterLower(rest[n]) || char.IsAsciiDigit(rest[n]) || rest[n] is '_' or '-'))
            {
                n++;
            }

            if (n > 0 && n < rest.Length && rest[n] == '=')
            {
                members.Add(value[start..i]);
                start = i + 1;
            }
        }

        members.Add(value[start..]);
        foreach (var member in members)
        {
            var m = AcceptPattern().Match(member);
            if (!m.Success)
            {
                continue;
            }

            var group = m.Groups[1].Value;
            var covered = group.Length == 0 ? [] : group.Split(' ').Select(c => c.Replace("\"", string.Empty, StringComparison.Ordinal)).ToList();
            string? keyid = null;
            string? alg = null;
            foreach (Match p in AcceptParamPattern().Matches(m.Groups[2].Value))
            {
                var text = p.Groups[2].Success && p.Groups[2].Value.Length > 0 ? p.Groups[2].Value : null;
                switch (p.Groups[1].Value)
                {
                    case "keyid":
                        keyid = text;
                        break;
                    case "alg":
                        alg = text;
                        break;
                }
            }

            return new AcceptSignature(covered, keyid, alg);
        }

        return null;
    }

    /// <summary>
    /// Checks the signature of a request that carries a bound token, in the order of SPEC.md § 5.4 (what a server
    /// does; the client's own checks of its signing use the vectors the same way).
    /// </summary>
    /// <param name="method">The method.</param>
    /// <param name="uri">The <c>@target-uri</c> as the server received it (<see cref="ReceivedUri"/>).</param>
    /// <param name="headers">The headers of the request.</param>
    /// <param name="publicKey">The 32 bytes of the key the token is bound to.</param>
    /// <param name="withToken">Whether the request carries <c>Authorization</c>.</param>
    /// <param name="withBody">Whether it has a body.</param>
    /// <param name="nonces">The nonces taken.</param>
    /// <param name="now">The server's time, in Unix seconds.</param>
    /// <param name="skew"><c>auth.skew</c>.</param>
    /// <exception cref="SignatureRefusedException">The request is refused, with the code to answer.</exception>
    public static VerifiedSignature VerifyRequest(
        string method,
        string uri,
        RequestHeaders headers,
        ReadOnlySpan<byte> publicKey,
        bool withToken,
        bool withBody,
        NonceCache nonces,
        double now,
        int skew = DefaultSkew)
    {
        ArgumentNullException.ThrowIfNull(method);
        ArgumentNullException.ThrowIfNull(headers);
        ArgumentNullException.ThrowIfNull(nonces);
        var rawInput = headers.SignatureInput;
        var rawValue = headers.Signature;
        if (string.IsNullOrEmpty(rawInput) || string.IsNullOrEmpty(rawValue))
        {
            throw new SignatureRefusedException(
                "signature_required",
                "This token is bound to a device key: sign the request (Signature-Input, Signature).");
        }

        if (rawInput.Length > HeaderLimit || rawValue.Length > HeaderLimit)
        {
            throw new SignatureRefusedException("signature_invalid", "Signature-Input and Signature are 1 KiB at most.");
        }

        var input = rawInput.Trim();
        var m = InputPattern().Match(input);
        var v = ValuePattern().Match(rawValue.Trim());
        if (!m.Success || !v.Success)
        {
            throw new SignatureRefusedException(
                "signature_invalid",
                "Signature-Input or Signature is not of the form SPEC.md § 5.4 gives (the label lantern alone, its parameters in their order).");
        }

        var covered = m.Groups[1].Value.Split(' ').Select(c => c.Replace("\"", string.Empty, StringComparison.Ordinal)).ToList();
        var wanted = SignedComponents(withToken, withBody);
        if (string.Join(' ', covered) != string.Join(' ', wanted))
        {
            throw new SignatureRefusedException(
                "signature_invalid",
                $"The signature covers {string.Join(' ', covered)}, not {string.Join(' ', wanted)}");
        }

        if (withBody && headers.ContentDigest is null)
        {
            throw new SignatureRefusedException("signature_invalid", "A signed request with a body carries its Content-Digest.");
        }

        var kid = m.Groups[4].Value;
        if (kid != KeyId(publicKey))
        {
            throw new SignatureRefusedException("signature_invalid", "keyid is not this token's key.");
        }

        var baseText = SignatureBase(
            method.ToUpperInvariant(),
            uri,
            withToken ? headers.Authorization : null,
            withBody ? headers.ContentDigest : null,
            input[(Label.Length + 1)..]);
        var signature = Convert.FromBase64String(v.Groups[1].Value);
        if (!Ed25519Verify(publicKey, Encoding.UTF8.GetBytes(baseText), signature))
        {
            throw new SignatureRefusedException(
                "signature_invalid",
                "The signature does not verify over the signature base of SPEC.md § 5.4.");
        }

        var created = long.Parse(m.Groups[2].Value, CultureInfo.InvariantCulture);
        var off = created - now;
        if (Math.Abs(off) > skew)
        {
            throw new SignatureRefusedException(
                "signature_expired",
                Text.Format($"created is {(long)off} s from this server's clock: take its Date, and sign within {skew} s."));
        }

        var nonce = m.Groups[3].Value;
        if (!nonces.Take(kid, nonce, now))
        {
            throw new SignatureRefusedException("signature_replayed", "This nonce was taken already: a new one for each request.");
        }

        return new VerifiedSignature(kid, created, nonce);
    }

    internal static bool NonceOk(string nonce) => NoncePattern().IsMatch(nonce);
}

/// <summary>The headers a signed request carries (SPEC.md § 5.4).</summary>
/// <param name="ContentDigest"><c>Content-Digest</c>, when there is a body.</param>
/// <param name="SignatureInput"><c>Signature-Input</c>.</param>
/// <param name="Signature"><c>Signature</c>.</param>
public sealed record SignedHeaders(string? ContentDigest, string SignatureInput, string Signature)
{
    /// <summary>The headers by name, ready to set on a request.</summary>
    public IReadOnlyDictionary<string, string> ToDictionary()
    {
        var map = new Dictionary<string, string>();
        if (ContentDigest is not null)
        {
            map["Content-Digest"] = ContentDigest;
        }

        map["Signature-Input"] = SignatureInput;
        map["Signature"] = Signature;
        return map;
    }
}

/// <summary>The headers of a request a server checks.</summary>
/// <param name="Authorization"><c>Authorization</c>.</param>
/// <param name="ContentDigest"><c>Content-Digest</c>.</param>
/// <param name="SignatureInput"><c>Signature-Input</c>.</param>
/// <param name="Signature"><c>Signature</c>.</param>
public sealed record RequestHeaders(string? Authorization = null, string? ContentDigest = null, string? SignatureInput = null, string? Signature = null);

/// <summary>A signature a server accepted.</summary>
/// <param name="KeyId">The key's thumbprint.</param>
/// <param name="Created">The client's time it signed with.</param>
/// <param name="Nonce">The nonce it took.</param>
public sealed record VerifiedSignature(string KeyId, long Created, string Nonce);

/// <summary>An <c>Accept-Signature</c> a server answered a refused signature with.</summary>
/// <param name="Components">The components it wants signed, in order.</param>
/// <param name="KeyId">The key it names, when it does.</param>
/// <param name="Alg">The algorithm it names, when it does.</param>
public sealed record AcceptSignature(IReadOnlyList<string> Components, string? KeyId, string? Alg);

/// <summary>
/// The nonces a server took, per key, kept for twice the skew (SPEC.md § 5.4): a request is taken once, within its
/// window, whatever the network replays. Bounded: the expired go first, and past the limit of live ones a new nonce is
/// refused (<see cref="NonceCacheFullException"/>), never one evicted before its time. One key holds three quarters of
/// the limit at most, so that a device that signs without end cannot leave the others a 429.
/// </summary>
public sealed class NonceCache
{
    private readonly Dictionary<string, double> _seen = [];
    private readonly Dictionary<string, int> _held = [];

    // Oldest first: every nonce is kept as long as another, so the order of insertion is the order of expiry
    // and the expired are at the front.
    private readonly Queue<(double Until, string Entry)> _order = new();
    private readonly Lock _lock = new();
    private readonly double _keep;
    private readonly int _limit;
    private readonly int _perKey;

    /// <summary>A cache keeping nonces for <paramref name="keep"/> seconds, at most <paramref name="limit"/> of them.</summary>
    public NonceCache(double keep = 2.0 * Signatures.DefaultSkew, int limit = 200000)
    {
        _keep = keep;
        _limit = Math.Max(limit, 1);
        _perKey = (int)(((long)_limit * 3 + 3) / 4);
    }

    /// <summary>
    /// Takes a nonce: <c>true</c> the first time within the window, <c>false</c> for a replay.
    /// </summary>
    /// <exception cref="NonceCacheFullException">The limit of live nonces is kept: this one is not taken.</exception>
    public bool Take(string keyId, string nonce, double now)
    {
        lock (_lock)
        {
            while (_order.TryPeek(out var oldest) && oldest.Until <= now)
            {
                _order.Dequeue();
                _seen.Remove(oldest.Entry);
                var owner = oldest.Entry[..oldest.Entry.IndexOf(' ', StringComparison.Ordinal)];
                if (_held[owner] <= 1)
                {
                    _held.Remove(owner);
                }
                else
                {
                    _held[owner]--;
                }
            }

            var entry = keyId + " " + nonce;
            if (_seen.ContainsKey(entry))
            {
                return false;
            }

            if (_seen.Count >= _limit || (_held.TryGetValue(keyId, out var mine) && mine >= _perKey))
            {
                throw new NonceCacheFullException();
            }

            _held[keyId] = _held.GetValueOrDefault(keyId) + 1;
            var until = now + _keep;
            _seen[entry] = until;
            _order.Enqueue((until, entry));
            return true;
        }
    }

    /// <summary>How many nonces are kept.</summary>
    public int Count
    {
        get
        {
            lock (_lock)
            {
                return _seen.Count;
            }
        }
    }
}

/// <summary>
/// A device's Ed25519 key for one server (SPEC.md § 5.4): made at pairing, its public key sent with the pairing
/// request, its seed kept with the token. The seed never leaves the object but through <see cref="SeedBase64"/>
/// (to keep it where the system protects keys); <see cref="ToString"/> shows neither.
/// </summary>
public sealed class SigningKey
{
    private readonly byte[] _seed;

    private SigningKey(byte[] seed)
    {
        _seed = seed;
        var pub = new byte[Ed25519.PublicKeySize];
        Ed25519.GeneratePublicKey(seed, 0, pub, 0);
        PublicKey = pub;
        KeyId = Signatures.KeyId(pub);
    }

    /// <summary>The 32 bytes of the public key.</summary>
    public ReadOnlyMemory<byte> PublicKey { get; }

    /// <summary>The key's thumbprint (<c>keyid</c>).</summary>
    public string KeyId { get; }

    /// <summary>The public key in base64, as the pairing request sends it.</summary>
    public string PublicKeyBase64 => Convert.ToBase64String(PublicKey.Span);

    /// <summary>The short fingerprint, for people to compare.</summary>
    public string Fingerprint => Signatures.ShortKeyFingerprint(PublicKey.Span);

    /// <summary>The secret seed in base64: what a client keeps with its token.</summary>
    public string SeedBase64 => Convert.ToBase64String(_seed);

    /// <summary>A key from its 32-byte seed.</summary>
    /// <exception cref="DocumentException">It is not 32 bytes.</exception>
    public static SigningKey FromSeed(ReadOnlySpan<byte> seed) =>
        seed.Length == 32 ? new SigningKey(seed.ToArray()) : throw new DocumentException("seed", "a device key is its 32-byte seed");

    /// <summary>A key from its seed in base64 (<see cref="SeedBase64"/>).</summary>
    /// <exception cref="DocumentException">It is not the base64 of 32 bytes.</exception>
    public static SigningKey FromSeedBase64(string seed)
    {
        ArgumentNullException.ThrowIfNull(seed);
        var raw = new byte[32 + 3];
        if (!Convert.TryFromBase64String(seed, raw, out var n) || n != 32)
        {
            throw new DocumentException("seed", "a device key is its 32-byte seed, in base64");
        }

        return new SigningKey(raw[..32]);
    }

    /// <summary>A new key, from the platform's random bytes or from <paramref name="entropy"/> when it is given.</summary>
    public static SigningKey Generate(Action<Span<byte>>? entropy = null)
    {
        var seed = new byte[32];
        if (entropy is null)
        {
            RandomNumberGenerator.Fill(seed);
        }
        else
        {
            entropy(seed);
        }

        return new SigningKey(seed);
    }

    /// <summary>The key as the pairing request carries it: <c>{"alg":"ed25519","public_key":…}</c>.</summary>
    public DeviceKey Document => new() { Alg = Signatures.Alg, PublicKey = PublicKeyBase64 };

    /// <summary>The Ed25519 signature (64 bytes) of a message.</summary>
    public byte[] Sign(ReadOnlySpan<byte> message)
    {
        var signature = new byte[Ed25519.SignatureSize];
        var m = message.ToArray();
        Ed25519.Sign(_seed, 0, m, 0, m.Length, signature, 0);
        return signature;
    }

    /// <summary>Signs a request: its method, address, the <c>Authorization</c> it carries and its body (SPEC.md § 5.4).</summary>
    /// <param name="method">The method.</param>
    /// <param name="url">The absolute address, as it is sent.</param>
    /// <param name="authorization">The <c>Authorization</c> value, or <c>null</c> for a request without a token (polling a pairing).</param>
    /// <param name="body">The body; empty for none.</param>
    /// <param name="created">The time, in Unix seconds.</param>
    /// <param name="nonce">The nonce (<see cref="Signatures.NewNonce"/>).</param>
    /// <exception cref="DocumentException">The nonce or the address is not one the protocol takes.</exception>
    public SignedHeaders SignRequest(string method, string url, string? authorization, ReadOnlySpan<byte> body, long created, string nonce)
    {
        ArgumentNullException.ThrowIfNull(method);
        ArgumentNullException.ThrowIfNull(nonce);
        if (!Signatures.NonceOk(nonce))
        {
            throw new DocumentException("nonce", "a nonce is 22 to 64 characters of base64url");
        }

        var withBody = !body.IsEmpty;
        var digest = withBody ? Digests.FormatDigest(Digests.Sha256Hex(body)) : null;
        var parameters = Signatures.SignatureParams(Signatures.SignedComponents(authorization is not null, withBody), created, nonce, KeyId);
        var baseText = Signatures.SignatureBase(method.ToUpperInvariant(), Signatures.TargetUri(url), authorization, digest, parameters);
        var signature = Sign(Encoding.UTF8.GetBytes(baseText));
        return new SignedHeaders(
            digest,
            Signatures.Label + "=" + parameters,
            Signatures.Label + "=:" + Convert.ToBase64String(signature) + ":");
    }

    /// <inheritdoc />
    public override string ToString() => "SigningKey(" + KeyId + ")";
}
