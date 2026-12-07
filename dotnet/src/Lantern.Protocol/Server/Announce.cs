// SPDX-License-Identifier: MIT

using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text.RegularExpressions;

namespace Lantern.Server;

/// <summary>
/// Answers a client's datagram on UDP 47115 (SPEC.md § 4.1): who is here, and where. It answers only addresses of
/// a local network, and an address only so often; what it says is a hint, nothing a client trusts.
/// </summary>
public sealed class DiscoveryResponder : IAsyncDisposable
{
    private readonly Socket _socket;
    private readonly CancellationTokenSource _stop = new();
    private readonly Task _loop;

    private DiscoveryResponder(Socket socket, string uid, string name, string baseUrl, int port)
    {
        _socket = socket;
        var limiter = new DiscoveryLimiter();
        _loop = Task.Run(() => LoopAsync(uid, name, baseUrl, port, limiter));
    }

    /// <summary>The UDP port it listens on (the one asked for, or the one the system chose for 0).</summary>
    public int Port => ((IPEndPoint)_socket.LocalEndPoint!).Port;

    /// <summary>
    /// Starts answering. <paramref name="httpsPort"/> is the port of the HTTPS server the answer names. It listens
    /// on every IPv4 address unless <paramref name="host"/> says another.
    /// </summary>
    public static DiscoveryResponder Start(string uid, string name, string baseUrl, int httpsPort, int port = ServerDiscovery.Port, IPAddress? host = null)
    {
        ArgumentNullException.ThrowIfNull(uid);
        ArgumentNullException.ThrowIfNull(name);
        ArgumentNullException.ThrowIfNull(baseUrl);
        host ??= IPAddress.Any;
        var socket = new Socket(host.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
        try
        {
            socket.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
            socket.Bind(new IPEndPoint(host, port));
        }
        catch
        {
            socket.Dispose();
            throw;
        }

        return new DiscoveryResponder(socket, uid, name, baseUrl, httpsPort);
    }

    /// <summary>Stops answering.</summary>
    public async ValueTask DisposeAsync()
    {
        await _stop.CancelAsync().ConfigureAwait(false);
        _socket.Dispose();
        try
        {
            await _loop.ConfigureAwait(false);
        }
        catch (Exception e) when (e is OperationCanceledException or SocketException or ObjectDisposedException)
        {
            // The loop ended with the socket
        }

        _stop.Dispose();
    }

    private async Task LoopAsync(string uid, string name, string baseUrl, int port, DiscoveryLimiter limiter)
    {
        var buffer = new byte[Limits.MaxDatagram + 1];
        EndPoint any = new IPEndPoint(_socket.AddressFamily == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Any : IPAddress.Any, 0);
        while (!_stop.IsCancellationRequested)
        {
            SocketReceiveFromResult got;
            try
            {
                got = await _socket.ReceiveFromAsync(buffer, SocketFlags.None, any, _stop.Token).ConfigureAwait(false);
            }
            catch (Exception e) when (e is OperationCanceledException or ObjectDisposedException)
            {
                return;
            }
            catch (SocketException)
            {
                continue; // an ICMP error of an earlier answer, not the end
            }

            if (got.RemoteEndPoint is not IPEndPoint from)
            {
                continue;
            }

            var reply = DnsSd.DiscoveryReply(
                uid, name, baseUrl, port, buffer.AsSpan(0, got.ReceivedBytes), from.Address.ToString(), limiter, Environment.TickCount64);
            if (reply is not null)
            {
                try
                {
                    await _socket.SendToAsync(reply, SocketFlags.None, from, _stop.Token).ConfigureAwait(false);
                }
                catch (Exception e) when (e is SocketException or ObjectDisposedException or OperationCanceledException)
                {
                    // An answer that does not leave is not worth more
                }
            }
        }
    }
}

/// <summary>
/// Announces the server over DNS-SD (RFC 6763 over multicast DNS, SPEC.md § 4.1): <c>_lantern._tcp</c>, with
/// <c>uid</c>, <c>path</c> and <c>v</c> in the TXT record. It claims the name first (RFC 6762 § 8.1: three probes), takes
/// another when it is taken, announces twice, answers questions, and says goodbye when it stops.
/// </summary>
public sealed partial class DnssdAdvertiser : IAsyncDisposable
{
    private readonly List<(Socket Socket, bool V6)> _sockets;
    private readonly List<Task> _loops = [];
    private readonly CancellationTokenSource _stop = new();
    private readonly int _ttl;
    private readonly int _mdnsPort;
    private readonly DiscoveryLimiter _limiter = new();
    private readonly string _group;
    private readonly string _group6;
    private readonly bool _multicast;
    private readonly string _name;
    private volatile bool _probing;
    private volatile bool _conflict;
    private Advertised _advertised;
    private bool _stopped;

    private DnssdAdvertiser(Advertised advertised, List<(Socket, bool)> sockets, int ttl, int mdnsPort, string group, string group6, bool multicast, string name)
    {
        _advertised = advertised;
        _sockets = sockets;
        _ttl = ttl;
        _mdnsPort = mdnsPort;
        _group = group;
        _group6 = group6;
        _multicast = multicast;
        _name = name;
    }

    /// <summary>What it advertises now (its instance name changes when the name was taken).</summary>
    public Advertised Advertised => _advertised;

    /// <summary>
    /// Starts advertising. <paramref name="addresses"/> are those the host answers with (the local addresses of its
    /// interfaces when <c>null</c>); <paramref name="multicast"/> <c>false</c> answers on the socket without joining
    /// the group (tests on loopback).
    /// </summary>
    public static async Task<DnssdAdvertiser> StartAsync(
        string name,
        int port,
        IReadOnlyDictionary<string, string> txt,
        IReadOnlyList<string>? addresses = null,
        IpVersion ipVersion = IpVersion.All,
        string? hostname = null,
        int ttl = 120,
        bool probe = true,
        TimeSpan? probeInterval = null,
        int renames = 8,
        int mdnsPort = DnsSd.MdnsPort,
        IPAddress? host = null,
        IPAddress? host6 = null,
        string group = DnsSd.MdnsAddress,
        string group6 = DnsSd.MdnsAddress6,
        bool multicast = true,
        string service = DnsSd.ServerService,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(name);
        ArgumentNullException.ThrowIfNull(txt);
        var taken = (addresses ?? LocalAddresses(ipVersion)).Where(a => Takes(ipVersion, a)).ToList();
        var advertised = new Advertised(
            service, InstanceLabel(name, "Lantern"), HostLabel(hostname ?? Dns.GetHostName()) + ".local.", port, txt, taken);

        // What it will write is checked before any socket is opened
        _ = DnsSd.Records(advertised, 0);
        var sockets = new List<(Socket, bool)>();
        try
        {
            if (ipVersion != IpVersion.V6)
            {
                sockets.Add((Open(host ?? IPAddress.Any, mdnsPort), false));
            }

            if (ipVersion != IpVersion.V4)
            {
                try
                {
                    sockets.Add((Open(host6 ?? IPAddress.IPv6Any, mdnsPort), true));
                }
                catch (SocketException) when (ipVersion == IpVersion.All)
                {
                    // A host with no IPv6 is announced over IPv4
                }
            }
        }
        catch
        {
            foreach (var (socket, _) in sockets)
            {
                socket.Dispose();
            }

            throw;
        }

        var advertiser = new DnssdAdvertiser(advertised, sockets, ttl, mdnsPort, group, group6, multicast, name);
        if (multicast)
        {
            advertiser.Join();
        }

        foreach (var s in sockets)
        {
            advertiser._loops.Add(Task.Run(() => advertiser.ListenAsync(s.Item1, s.Item2), CancellationToken.None));
        }

        if (multicast)
        {
            try
            {
                if (probe)
                {
                    await advertiser.ClaimAsync(probeInterval ?? TimeSpan.FromMilliseconds(250), renames, cancellationToken).ConfigureAwait(false);
                }
            }
            catch
            {
                // Not announced, so no goodbye either: it would wipe what the other holder of the name says
                await advertiser.CloseAsync().ConfigureAwait(false);
                throw;
            }

            advertiser.Announce();
        }

        return advertiser;
    }

    /// <summary>The local addresses of this host's interfaces that a network of this kind may reach (private, link-local, unique-local, carrier-grade).</summary>
    public static IReadOnlyList<string> LocalAddresses(IpVersion ipVersion = IpVersion.All)
    {
        var found = new HashSet<string>(StringComparer.Ordinal);
        foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
        {
            foreach (var info in nic.GetIPProperties().UnicastAddresses)
            {
                var text = info.Address.ToString().Split('%')[0];
                if (!IPAddress.IsLoopback(info.Address) && DnsSd.IsLocalAddress(text) && Takes(ipVersion, text))
                {
                    found.Add(text);
                }
            }
        }

        return [.. found];
    }

    /// <summary>A name as a DNS label: letters, digits, spaces and hyphens, 63 bytes at most; <paramref name="fallback"/> when nothing is left.</summary>
    public static string InstanceLabel(string name, string fallback)
    {
        ArgumentNullException.ThrowIfNull(name);
        var label = Text.Clip(NotLabel().Replace(name, "-"), 63).Trim();
        return label.Length == 0 ? fallback : label;
    }

    /// <summary>Stops: it says goodbye (the records with a time to live of zero), and closes its sockets.</summary>
    public async ValueTask DisposeAsync()
    {
        if (_stopped)
        {
            return;
        }

        if (_multicast)
        {
            Unsolicited(0);
        }

        await CloseAsync().ConfigureAwait(false);
    }

    private static bool Takes(IpVersion version, string address) =>
        version == IpVersion.All || (version == IpVersion.V6) == address.Contains(':', StringComparison.Ordinal);

    private static Socket Open(IPAddress host, int port)
    {
        var socket = new Socket(host.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
        try
        {
            socket.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
            if (host.AddressFamily == AddressFamily.InterNetworkV6)
            {
                socket.DualMode = false;
            }

            socket.Bind(new IPEndPoint(host, port));
            return socket;
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }

    private static string RenamedFor(string name, int n)
    {
        var suffix = Text.Format($" ({n})");
        return Text.Clip(InstanceLabel(name, "Lantern"), 63 - suffix.Length).Trim() + suffix;
    }

    private static string HostLabel(string name)
    {
        var mapped = NotHostChar().Replace(name.Split('.')[0], "-").Trim('-');
        var label = Text.Clip(mapped, 63);
        return label.Length == 0 ? "lantern" : label;
    }

    private void Join()
    {
        foreach (var (socket, v6) in _sockets)
        {
            try
            {
                if (!v6)
                {
                    socket.SetSocketOption(SocketOptionLevel.IP, SocketOptionName.MulticastTimeToLive, 255);
                    socket.SetSocketOption(SocketOptionLevel.IP, SocketOptionName.AddMembership, new MulticastOption(IPAddress.Parse(_group)));
                }
                else
                {
                    socket.SetSocketOption(SocketOptionLevel.IPv6, SocketOptionName.MulticastTimeToLive, 255);
                    foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
                    {
                        try
                        {
                            var index = nic.GetIPProperties().GetIPv6Properties()?.Index ?? 0;
                            if (index > 0)
                            {
                                socket.SetSocketOption(SocketOptionLevel.IPv6, SocketOptionName.AddMembership, new IPv6MulticastOption(IPAddress.Parse(_group6), index));
                            }
                        }
                        catch (Exception e) when (e is SocketException or NetworkInformationException)
                        {
                            // An interface that takes no group is not the others lost
                        }
                    }
                }
            }
            catch (SocketException)
            {
                // Likewise
            }
        }
    }

    private async Task ListenAsync(Socket socket, bool v6)
    {
        var buffer = new byte[9001];
        EndPoint any = new IPEndPoint(v6 ? IPAddress.IPv6Any : IPAddress.Any, 0);
        while (!_stop.IsCancellationRequested)
        {
            SocketReceiveFromResult got;
            try
            {
                got = await socket.ReceiveFromAsync(buffer, SocketFlags.None, any, _stop.Token).ConfigureAwait(false);
            }
            catch (Exception e) when (e is OperationCanceledException or ObjectDisposedException)
            {
                return;
            }
            catch (SocketException)
            {
                // A socket that keeps failing is not read in a tight loop
                try
                {
                    await Task.Delay(100, _stop.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    return;
                }

                continue;
            }

            if (got.RemoteEndPoint is IPEndPoint from)
            {
                try
                {
                    Receive(socket, v6, buffer.AsSpan(0, got.ReceivedBytes), from);
                }
#pragma warning disable CA1031 // one datagram that breaks the answer must not stop the listener
                catch (Exception e) when (e is not OperationCanceledException)
#pragma warning restore CA1031
                {
                    // dropped: the next datagram is read
                }
            }
        }
    }

    private void Receive(Socket socket, bool v6, ReadOnlySpan<byte> data, IPEndPoint from)
    {
        // Only a host of the local network is heard (RFC 6762 § 2): a datagram from elsewhere is spoofed or misrouted,
        // and one probe from there would otherwise force every rename and fail the start
        if (!DnsSd.IsLocalAddress(from.Address.ToString()))
        {
            return;
        }

        if (_probing)
        {
            if (DnsSd.ConflictsWith(_advertised, data))
            {
                _conflict = true;
            }

            return;
        }

        if (_stopped)
        {
            return;
        }

        var query = DnsSd.ReadQuery(data);
        if (query is null)
        {
            return;
        }

        var legacy = from.Port != _mdnsPort;
        var ttl = legacy ? Math.Min(_ttl, 10) : _ttl;
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var records = new List<byte[]>();
        var unicast = legacy;
        foreach (var q in query.Questions)
        {
            var answers = DnsSd.AnswerTo(_advertised, q, ttl);
            if (answers.Count > 0 && q.Unicast)
            {
                unicast = true;
            }

            foreach (var r in answers)
            {
                if (seen.Add(Convert.ToHexString(r)))
                {
                    records.Add(r);
                }
            }
        }

        if (records.Count == 0)
        {
            return;
        }

        if (unicast)
        {
            // One address cannot turn this server into a flood towards a victim (L-4.1-3)
            if (!_limiter.Allow(from.Address.ToString(), Environment.TickCount64))
            {
                return;
            }

            // A legacy unicast answer repeats the question and the query's ID (RFC 6762 § 6.7)
            Send(socket, legacy ? DnsSd.Respond(query.Id, records, query.Section) : DnsSd.Respond(0, records), from);
            return;
        }

        Send(socket, DnsSd.Respond(0, records), new IPEndPoint(IPAddress.Parse(v6 ? _group6 : _group), _mdnsPort));
    }

    private static void Send(Socket socket, byte[] message, IPEndPoint to)
    {
        try
        {
            socket.SendTo(message, to);
        }
        catch (Exception e) when (e is SocketException or ObjectDisposedException)
        {
            // An answer that does not leave is not worth more
        }
    }

    private void SendAll(byte[] message)
    {
        foreach (var (socket, v6) in _sockets)
        {
            Send(socket, message, new IPEndPoint(IPAddress.Parse(v6 ? _group6 : _group), _mdnsPort));
        }
    }

    private async Task ClaimAsync(TimeSpan interval, int renames, CancellationToken ct)
    {
        for (var n = 1; ; n++)
        {
            _probing = true;
            _conflict = false;
            try
            {
                // A first wait of a part of an interval keeps hosts that start together apart (§ 8.1)
                await Task.Delay(TimeSpan.FromTicks((long)(Random.Shared.NextDouble() * interval.Ticks)), ct).ConfigureAwait(false);
                for (var i = 0; i < 3 && !_conflict; i++)
                {
                    SendAll(DnsSd.Probe(_advertised));
                    await Task.Delay(interval, ct).ConfigureAwait(false);
                }
            }
            finally
            {
                _probing = false;
            }

            if (!_conflict)
            {
                return;
            }

            if (n > renames)
            {
                throw new InvalidOperationException(Text.Format($"{_name}: the name is taken, and so are the {renames} that follow"));
            }

            _advertised = _advertised.Named(RenamedFor(_name, n + 1));
        }
    }

    private void Unsolicited(int ttl)
    {
        var r = DnsSd.Records(_advertised, ttl);
        SendAll(DnsSd.Respond(0, [r.Pointer, r.Srv, r.Txt, .. r.A, .. r.Aaaa]));
    }

    private void Announce()
    {
        Unsolicited(_ttl);

        // Twice, a second apart (§ 8.3), for a network that loses a datagram
        _ = Task.Run(async () =>
        {
            try
            {
                await Task.Delay(TimeSpan.FromSeconds(1), _stop.Token).ConfigureAwait(false);
                Unsolicited(_ttl);
            }
            catch (OperationCanceledException)
            {
                // Stopped before the second announcement
            }
        });
    }

    private async Task CloseAsync()
    {
        _stopped = true;
        await _stop.CancelAsync().ConfigureAwait(false);
        foreach (var (socket, _) in _sockets)
        {
            socket.Dispose();
        }

        foreach (var loop in _loops)
        {
            try
            {
                await loop.ConfigureAwait(false);
            }
            catch (Exception e) when (e is OperationCanceledException or SocketException or ObjectDisposedException)
            {
                // The loop ended with the socket
            }
        }

        _stop.Dispose();
    }

    [GeneratedRegex(@"[^\p{L}\p{N} -]", RegexOptions.CultureInvariant)]
    private static partial Regex NotLabel();

    [GeneratedRegex("[^A-Za-z0-9-]", RegexOptions.CultureInvariant)]
    private static partial Regex NotHostChar();
}
