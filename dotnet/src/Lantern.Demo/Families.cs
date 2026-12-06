// SPDX-License-Identifier: MIT

using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Lantern.Server;

namespace Lantern.Demo;

/// <summary>What <c>--families</c> prints: the families the demo's server offers to a device it paired.</summary>
internal static class Families
{
    private const string Host = "127.0.0.1:8080";

    /// <summary>The scopes the demo's account holds.</summary>
    public static readonly string[] Held = ["library", "cheats.write", "saves", "requests", "admin", "sync.read", "sync.write"];

    public static async Task<string> RunAsync()
    {
        var counter = 0;
        void Entropy(Span<byte> buffer)
        {
            counter++;
            for (var i = 0; i < buffer.Length; i++)
            {
                buffer[i] = (byte)((counter + i) % 251);
            }
        }

        var accounts = new MemoryAccounts();
        accounts.Insert(new AccountInfo("demo", Held));
        var server = new LanternServer(
            DemoLibrary.Create(),
            new ServerOptions
            {
                Uid = DemoLibrary.Uid,
                Name = "Demo shelf",
                Base = DemoLibrary.Base,
                Auth = new ServerAuth(accounts, new MemoryTokens()) { Entropy = Entropy, Admin = accounts },
                Entropy = Entropy,
                Saves = new SaveOptions(new MemorySaves()),
                Requests = new MemoryRequests(),
                Sync = new MemorySyncStore(),
                Events = new EventOptions(),
                Peers = new PeersOptions(),
            });
        var seed = new byte[32];
        for (var i = 0; i < seed.Length; i++)
        {
            seed[i] = (byte)(i + 9);
        }

        var key = SigningKey.FromSeed(seed);
        var code = await CallAsync(
            server,
            "POST",
            DemoLibrary.Base + "/v1/pairing",
            body: new JsonObject
            {
                ["schema"] = 1,
                ["device"] = "Families console",
                ["scopes"] = new JsonArray([.. Held.Where(s => s != "cheats.write").Select(s => (JsonNode?)s)]),
                ["key"] = key.Document.ToJson(),
            });
        await server.ApprovePairingAsync(server.PendingPairings().Single().Id, "demo");
        var poll = new Uri(code["poll"]!.GetValue<string>()).AbsolutePath;
        var collected = await CallAsync(server, "GET", poll, Sign(key, "GET", poll, null, ref counter));
        var token = collected["token"]!.GetValue<string>();
        var root = DemoLibrary.Base + "/v1/";
        var hello = Handshake.FromJson(JsonDocument.Parse((await CallAsync(server, "GET", root, Sign(key, "GET", root, token, ref counter))).ToJsonString()).RootElement);
        return new JsonObject
        {
            ["families"] = new JsonArray([.. Vocabulary.Families.Select(f => (JsonNode?)f)]),
            ["server"] = new JsonArray([.. Vocabulary.Families.Where(f => hello.Features.GetValueOrDefault(f) > 0).Select(f => (JsonNode?)f)]),
        }.ToJsonString();
    }

    private static Headers Sign(SigningKey key, string method, string path, string? token, ref int counter)
    {
        var nonce = new byte[16];
        for (var i = 0; i < nonce.Length; i++)
        {
            nonce[i] = (byte)(counter++ % 251);
        }

        var signed = key.SignRequest(
            method,
            "http://" + Host + path,
            token is null ? null : "Bearer " + token,
            [],
            DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
            Signatures.NewNonce(nonce));
        var headers = Headers.Of(signed.ToDictionary());
        if (token is not null)
        {
            headers.Set("Authorization", "Bearer " + token);
        }

        return headers;
    }

    private static async Task<JsonObject> CallAsync(LanternServer server, string method, string path, Headers? extra = null, JsonObject? body = null)
    {
        var headers = new Headers();
        headers.Set("Host", Host);
        byte[] bytes = [];
        if (body is not null)
        {
            headers.Set("Content-Type", "application/json");
            bytes = Encoding.UTF8.GetBytes(body.ToJsonString());
        }

        foreach (var (name, value) in extra?.Entries ?? [])
        {
            headers.Set(name, value);
        }

        var reply = await server.HandleAsync(new ServerRequest(method, path) { Headers = headers, Body = bytes, Remote = "127.0.0.1" });
        var text = Encoding.UTF8.GetString(await reply.BytesAsync());
        if (reply.Status >= 400)
        {
            throw new InvalidOperationException($"{method} {path}: {reply.Status} {text}");
        }

        return text.Length == 0 ? [] : JsonNode.Parse(text)!.AsObject();
    }
}
