// SPDX-License-Identifier: MIT

using System.Text;
using System.Text.Json.Nodes;

namespace Lantern.Tests;

/// <summary>A transport that answers from a function: no network, every request kept.</summary>
internal sealed class FakeTransport(Func<TransportRequest, TransportResponse> answer) : ITransport
{
    public List<TransportRequest> Requests { get; } = [];

    public List<string> Pinned { get; } = [];

    public Task<TransportResponse> SendAsync(TransportRequest request, TimeSpan timeout, CancellationToken cancellationToken = default)
    {
        Requests.Add(request);
        return Task.FromResult(answer(request));
    }

    public void PinSeen(string spki) => Pinned.Add(spki);
}

/// <summary>What a fake server says: JSON answers with the headers a server gives.</summary>
internal static class Say
{
    public const string Host = "https://shelf.example.org";

    public static TransportResponse Json(int status, string body, string? spki = null, double? date = null, params (string, string)[] more)
    {
        var headers = new Headers().Set("Content-Type", "application/json");
        if (date is { } d)
        {
            headers.Set("Date", DateTimeOffset.FromUnixTimeSeconds((long)d).ToString("ddd, dd MMM yyyy HH:mm:ss 'GMT'", System.Globalization.CultureInfo.InvariantCulture));
        }

        foreach (var (name, value) in more)
        {
            headers.Set(name, value);
        }

        return TransportResponse.Bytes(status, headers, Encoding.UTF8.GetBytes(body), spki);
    }

    public static string Handshake(Action<JsonObject>? change = null)
    {
        var o = JsonNode.Parse(Spec.ExampleText("handshake"))!.AsObject();
        change?.Invoke(o);
        return o.ToJsonString();
    }

    public static string Problem(int status, string code, string title = "Refused") =>
        new JsonObject { ["schema"] = 1, ["type"] = "https://lantern.boreale.dev/errors/" + code.Replace('_', '-'), ["title"] = title, ["status"] = status, ["code"] = code }.ToJsonString();

    public static string PairingCode(string poll = "/api/lantern/v1/pairing/p_4Fh2", Action<JsonObject>? change = null)
    {
        var o = JsonNode.Parse(Spec.ExampleText("pairing-code"))!.AsObject();
        o["verify"] = Host + "/pair";
        o["verify_complete"] = Host + "/pair?code=KQ4M-7TXD";
        o["poll"] = poll;
        change?.Invoke(o);
        return o.ToJsonString();
    }

    public static string Token(Action<JsonObject>? change = null)
    {
        var o = JsonNode.Parse(Spec.ExampleText("pairing-token"))!.AsObject();
        change?.Invoke(o);
        return o.ToJsonString();
    }

    public static RequestHeaders Signed(TransportRequest request) => new(
        request.Headers["Authorization"],
        request.Headers["Content-Digest"],
        request.Headers["Signature-Input"],
        request.Headers["Signature"]);
}

/// <summary>A client on a fake server, and the answers of its routes.</summary>
internal static class Shelf
{
    public const string Api = Say.Host + "/api/lantern/v1";

    public static LanternClient Client(FakeTransport transport) =>
        new(Say.Host, transport, new ClientOptions { Platform = "switch", Clock = () => 1_793_345_400, Entropy = Counting });

    /// <summary>Entropy that counts up, so that two runs make the same keys.</summary>
    public static void Counting(Span<byte> buffer)
    {
        for (var i = 0; i < buffer.Length; i++)
        {
            buffer[i] = (byte)(i + 1);
        }
    }

    public static string Path(TransportRequest request) => new Uri(request.Url).AbsolutePath;

    public static string Query(TransportRequest request) => new Uri(request.Url).Query.TrimStart('?');

    public static FakeTransport Serve(Func<TransportRequest, TransportResponse> routes) =>
        new(r => r.Url == Say.Host + "/.well-known/lantern" ? Say.Json(200, Say.Handshake()) : routes(r));

    public static TransportResponse Doc(string example, Action<JsonObject>? change = null, int status = 200)
    {
        var o = JsonNode.Parse(Spec.ExampleText(example))!.AsObject();
        change?.Invoke(o);
        return Say.Json(status, o.ToJsonString());
    }

    public static TransportResponse None(int status, params (string, string)[] headers)
    {
        var h = new Headers();
        foreach (var (name, value) in headers)
        {
            h.Set(name, value);
        }

        return TransportResponse.Bytes(status, h, Array.Empty<byte>());
    }

    public static TransportResponse Bytes(byte[] data, int status = 200) =>
        TransportResponse.Bytes(status, new Headers().Set("Repr-Digest", Digests.FormatDigest(Digests.Sha256Hex(data))), data);

    public static JsonNode Body(TransportRequest request) => JsonNode.Parse(request.Body.Span)!;
}
