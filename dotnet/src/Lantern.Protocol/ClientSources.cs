// SPDX-License-Identifier: MIT

namespace Lantern;

/// <summary>Where a file came from.</summary>
public enum Source
{
    /// <summary>A peer of the network (§ 19.4).</summary>
    Peer,

    /// <summary>One of the file's mirrors (§ 19.2).</summary>
    Mirror,

    /// <summary>The server.</summary>
    Server,
}

/// <summary>
/// Where <see cref="LanternClient.DownloadViaAsync"/> looks for a file before it asks the server. Mirrors and peers are
/// reached through transports of their own: a mirror's certificate is checked as any site's, a peer's is its own and
/// nobody pins it (§ 19.4), so neither is the transport of the client, which pins the server's key.
/// </summary>
public sealed record Sources
{
    /// <summary>Peers to try first, in order: those that take this server's grants. A grant is asked of the server once.</summary>
    public IReadOnlyList<Peer> Peers { get; init; } = [];

    /// <summary>The transport that reaches the peers; it must accept a certificate of the peer's own (§ 19.4).</summary>
    public ITransport? PeerTransport { get; init; }

    /// <summary>
    /// The transport that reaches the mirrors; it must check certificates as a browser does. The file's own mirrors
    /// (§ 19.2) are tried after the peers.
    /// </summary>
    public ITransport? MirrorTransport { get; init; }
}

// Mirrors and peers (SPEC.md § 19): a file read from somewhere nearer than the server, checked as if the server had
// served it. They are untrusted: nothing they say (a size, a header, a redirect) decides anything, the bytes are checked
// against the server's document before anything is kept (L-19.1-1), and they get none of the server's credentials
// (L-19.1-2): no token, no signature, no cookie. A peer gets a grant (§ 19.3) and nothing else.
public sealed partial class LanternClient
{
    // The seconds a grant may live beyond peers.grant_lifetime before it is refused: the clocks of the two sides are
    // not the same to the second.
    private const int GrantSlack = 60;

    // The most peers asked of one file (L-19.5-2).
    private const int MaxPeers = 2;

    // The peers that take this server's grants and are on the LAN (§ 19.5): the grant goes to no public address an
    // advertisement names. At most MaxPeers, in order.
    private static List<Peer> PeersToAsk(string? uid, IReadOnlyList<Peer> peers)
    {
        var chosen = new List<Peer>();
        foreach (var peer in peers)
        {
            if (chosen.Count >= MaxPeers)
            {
                break;
            }

            if (uid is not null && peer.Servers.Contains(uid) && PeerRules.PlainHttpToPeer(peer.Address))
            {
                chosen.Add(peer);
            }
        }

        return chosen;
    }

    private static UnexpectedResponseException SourceFailure(string what, int status, Headers headers, byte[] body) =>
        new(
            status is >= 300 and < 400
                ? Text.Format($"{what}: a redirect ({status}), which Lantern never sends")
                : Text.Format($"{what}: status {status}"),
            status);

    /// <summary>
    /// A grant to read a file from a peer (SPEC.md § 19.3), by its SHA-256, for the scope <c>library</c>. It is checked
    /// before it is given: it names this file and its size, it is signed by the server's grant key (the handshake's
    /// <c>peers.key</c>) for this server's <c>uid</c>, and it lives <c>peers.grant_lifetime</c> seconds at most (L-19.3-2).
    /// </summary>
    /// <exception cref="ProblemException"><c>NotFound</c> for a file the server would not serve.</exception>
    /// <exception cref="UnexpectedResponseException">A grant that does not hold, or from a server that offers no peers.</exception>
    public async Task<Grant> GrantAsync(string sha256, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(sha256);
        if (!PeerRules.LowerHex(sha256))
        {
            throw new DocumentException("sha256", "64 lower-case hex digits");
        }

        var reply = await SendAsync(new Call("grant", "/grants/sha256/" + sha256), cancellationToken).ConfigureAwait(false);
        var grant = Document(reply.Body, "grant", Grant.FromJson);
        if (Hello is null)
        {
            await HandshakeAsync(cancellationToken).ConfigureAwait(false);
        }

        static UnexpectedResponseException Bad(string why) => new("grant: " + why);
        if (Hello is not { Peers: { } peers } hello)
        {
            throw Bad("a grant from a server that offers no peers");
        }

        if (PeerRules.GrantKey(peers) is null)
        {
            throw Bad("the server's grant key is not a key");
        }

        var now = (long)Math.Floor(Now);
        var payload = PeerRules.VerifyGrant(grant.GrantValue, new Dictionary<string, string> { [hello.Uid] = peers.Key }, now)
            ?? throw Bad("it does not verify with the server's grant key");
        if (grant.GrantValue.Length > PeerRules.GrantLimit)
        {
            throw Bad("above its limit");
        }

        if (grant.Sha256 != sha256 || payload.Sha256 != sha256)
        {
            throw Bad("it names another file");
        }

        if (payload.Size != grant.Size)
        {
            throw Bad("its size is not the document's");
        }

        return peers.GrantLifetime > PeerRules.GrantLifetimeLimit || payload.Exp > now + peers.GrantLifetime + GrantSlack
            ? throw Bad("it lives longer than peers.grant_lifetime")
            : grant;
    }

    /// <summary>
    /// Saves an app's file into <paramref name="sink"/> as <see cref="DownloadAppAsync"/> does, from a peer or a mirror
    /// when it can, and from the server when none gives the file (see <see cref="DownloadViaAsync"/>). Gives the source
    /// the file came from.
    /// </summary>
    public Task<Source> DownloadAppViaAsync(App app, IDownloadSink sink, Sources sources, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(app);
        return app.Size < 0
            ? throw new DocumentException("size", "a negative size")
            : DownloadViaAsync(OnOriginUrl(app.File, "download"), app.Mirrors ?? [], new Expected(app.Sha256, app.Size), sink, sources, cancellationToken);
    }

    /// <summary>
    /// A file of the library (an app's, a homebrew package's) saved into <paramref name="sink"/> from a peer or a mirror
    /// when it can, and from the server when none gives it (L-19.1-3): a source that fails, or whose bytes fail the
    /// check, is passed by. A copy a source left half done is resumed from the next one. It gives the source the file
    /// came from.
    /// </summary>
    /// <param name="url">The file's route on the server.</param>
    /// <param name="mirrors">Its own mirrors (those a client may not read are passed by).</param>
    /// <param name="expected">Its size and SHA-256 from the server's document.</param>
    /// <param name="sink">Where it goes.</param>
    /// <param name="sources">The peers and the transports to look at first.</param>
    /// <param name="cancellationToken">Cancels the call.</param>
    /// <exception cref="PinMismatchException">The server's key is not the pinned one, whatever the source (at once).</exception>
    public async Task<Source> DownloadViaAsync(
        string url,
        IReadOnlyList<Mirror> mirrors,
        Expected expected,
        IDownloadSink sink,
        Sources sources,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(url);
        ArgumentNullException.ThrowIfNull(mirrors);
        ArgumentNullException.ThrowIfNull(expected);
        ArgumentNullException.ThrowIfNull(sink);
        ArgumentNullException.ThrowIfNull(sources);
        var tried = false;
        if (sources.PeerTransport is { } peerTransport && sources.Peers.Count > 0)
        {
            Grant? grant = null;
            List<Peer> chosen = [];
            try
            {
                if (Hello is null)
                {
                    await HandshakeAsync(cancellationToken).ConfigureAwait(false);
                }

                // A grant is asked only when a peer takes this server's grants (§ 19.5): none goes to the others.
                chosen = PeersToAsk(Hello?.Uid, sources.Peers);
                if (chosen.Count > 0)
                {
                    grant = await GrantAsync(expected.Sha256, cancellationToken).ConfigureAwait(false);
                }
            }
            catch (Exception error) when (error is not (PinMismatchException or OperationCanceledException))
#pragma warning disable CA1031 // no grant: the peers are passed by
            {
            }
#pragma warning restore CA1031

            if (grant is not null && grant.Size == expected.Size)
            {
                foreach (var peer in chosen)
                {
                    string target;
                    try
                    {
                        target = PeerRules.BlobUrl(peer.Url, expected.Sha256);
                    }
                    catch (LanternException)
                    {
                        continue;
                    }

                    tried = true;
                    var extra = new Headers().Set(PeerRules.GrantHeader, grant.GrantValue);
                    if (await ReadSourceAsync(peerTransport, target, extra, sink, expected, cancellationToken).ConfigureAwait(false))
                    {
                        return Source.Peer;
                    }
                }
            }
        }

        if (sources.MirrorTransport is { } mirrorTransport)
        {
            foreach (var address in PeerRules.UsableMirrors(mirrors))
            {
                tried = true;
                if (await ReadSourceAsync(mirrorTransport, address, new Headers(), sink, expected, cancellationToken).ConfigureAwait(false))
                {
                    return Source.Mirror;
                }
            }
        }

        try
        {
            await DownloadAsync(url, sink, expected, true, cancellationToken).ConfigureAwait(false);
        }
        catch (IntegrityException) when (tried)
        {
            // What a source left half done was not the file's: the sink is clean now, and the server gives the whole.
            await DownloadAsync(url, sink, expected, true, cancellationToken).ConfigureAwait(false);
        }

        return Source.Server;
    }

    // One read of a file at an address that is not the server's: none of the server's credentials goes, a redirect is
    // not followed, and the answer is checked as the server's is. Whether it gave the file.
    private async Task<bool> ReadSourceAsync(ITransport transport, string target, Headers extra, IDownloadSink sink, Expected expected, CancellationToken cancellationToken)
    {
        try
        {
            await RunDownloadAsync(
                target,
                sink,
                expected,
                true,
                false,
                (offset, token) =>
                {
                    var headers = new Headers()
                        .Set("User-Agent", _options.UserAgent)
                        .Set("Accept", "*/*")
                        .Set("Accept-Encoding", "identity");
                    if (offset > 0)
                    {
                        headers.Set("Range", Text.Format($"bytes={offset}-"));
                    }

                    foreach (var (name, value) in extra.Entries)
                    {
                        headers.Set(name, value);
                    }

                    return transport.SendAsync(new TransportRequest("GET", target, headers), _options.Timeout, token);
                },
                SourceFailure,
                cancellationToken).ConfigureAwait(false);
            return true;
        }
        catch (Exception error) when (error is not OperationCanceledException)
#pragma warning disable CA1031 // a source that fails is passed by
        {
            return false;
        }
#pragma warning restore CA1031
    }
}
