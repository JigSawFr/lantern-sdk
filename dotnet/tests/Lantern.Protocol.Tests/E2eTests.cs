// SPDX-License-Identifier: MIT

using System.Text;
using System.Text.Json;
using Xunit;

namespace Lantern.Tests;

/// <summary>End-to-end encrypted backups (SPEC.md § 9.4) against the vectors <c>encrypted-saves</c>.</summary>
public sealed class E2eTests
{
    private static readonly JsonElement File = Spec.Vectors("encrypted-saves");

    private static byte[] Hex(JsonElement v) => Convert.FromHexString(v.GetString()!);

    private static byte[] Archive(JsonElement v) =>
        v.ValueKind == JsonValueKind.String
            ? Hex(v)
            : [.. Enumerable.Range(0, v.GetProperty("size").GetInt32()).Select(i => (byte)(i % 251))];

    private static byte[] Backup(JsonElement v)
    {
        var key = SaveKey.FromBytes(Hex(v.GetProperty("save_key")));
        var header = E2e.MakeHeader(key, Hex(v.GetProperty("file_key")), Hex(v.GetProperty("wrap_nonce")));
        Assert.Equal(v.GetProperty("header").GetString(), Convert.ToHexStringLower(header));
        return E2e.Encrypt(key, Archive(v.GetProperty("archive")), header);
    }

    [Fact]
    public void HkdfAndXChaCha20Poly1305AreTheVectors()
    {
        var primitives = File.GetProperty("primitives");
        foreach (var v in primitives.GetProperty("hkdf_sha256").EnumerateArray())
        {
            var okm = E2e.Hkdf(Hex(v.GetProperty("ikm")), Encoding.UTF8.GetBytes(v.GetProperty("info").GetString()!), v.GetProperty("length").GetInt32(), Hex(v.GetProperty("salt")));
            Assert.Equal(v.GetProperty("okm").GetString(), Convert.ToHexStringLower(okm));
        }

        foreach (var v in primitives.GetProperty("xchacha20poly1305").EnumerateArray())
        {
            var key = Hex(v.GetProperty("key"));
            var nonce = Hex(v.GetProperty("nonce"));
            var aad = Hex(v.GetProperty("aad"));
            var sealedBytes = E2e.Seal(key, nonce, Hex(v.GetProperty("plaintext")), aad);
            Assert.Equal(v.GetProperty("sealed").GetString(), Convert.ToHexStringLower(sealedBytes));
            Assert.Equal(Hex(v.GetProperty("plaintext")), E2e.Open(key, nonce, sealedBytes, aad));
            sealedBytes[0] ^= 1;
            Assert.Null(E2e.Open(key, nonce, sealedBytes, aad));
            Assert.Null(E2e.Open(key, nonce, [1, 2], aad));
        }

        Assert.Throws<DocumentException>(() => E2e.Seal(new byte[31], new byte[24], [], []));
        Assert.Throws<DocumentException>(() => E2e.Seal(new byte[32], new byte[23], [], []));
    }

    [Fact]
    public void ASaveKeyHasItsIdWrappingKeyPhraseAndQr()
    {
        foreach (var v in File.GetProperty("keys").EnumerateArray())
        {
            var key = SaveKey.FromBytes(Hex(v.GetProperty("save_key")));
            Assert.Equal(v.GetProperty("key_id").GetString(), key.KeyId);
            Assert.Equal(v.GetProperty("wrapping_key").GetString(), Convert.ToHexStringLower(key.WrappingKey));
            Assert.Equal(v.GetProperty("phrase").GetString(), key.Phrase);
            Assert.Equal(v.GetProperty("qr").GetString(), key.Qr);
            Assert.Equal(key.Raw, SaveKey.FromPhrase(key.Phrase).Raw);
            Assert.Equal(key.Raw, SaveKey.FromQr(key.Qr).Raw);
            Assert.DoesNotContain(v.GetProperty("save_key").GetString()!, key.ToString(), StringComparison.Ordinal);
        }

        Assert.Throws<DocumentException>(() => SaveKey.FromQr("LANTERN-KEY:222J62S6"));
        Assert.Throws<DocumentException>(() => SaveKey.FromBytes(new byte[31]));
    }

    [Fact]
    public void ANewKeyComesFromTheCallersRandomBytes()
    {
        var key = SaveKey.Generate(buffer =>
        {
            for (var i = 0; i < buffer.Length; i++)
            {
                buffer[i] = (byte)i;
            }
        });
        Assert.Equal("35fc8ba7d2ac8329", key.KeyId);
        Assert.Equal(32, SaveKey.Generate().Raw.Length);
    }

    [Fact]
    public void PhrasesAreAcceptedOrRefusedAsTheVectorsSay()
    {
        foreach (var v in File.GetProperty("phrases").EnumerateArray())
        {
            var phrase = v.GetProperty("phrase").GetString()!;
            if (v.GetProperty("accepted").GetBoolean())
            {
                Assert.Equal("15d65cfba86a1bce", SaveKey.FromPhrase(phrase).KeyId);
            }
            else
            {
                Assert.Throws<DocumentException>(() => SaveKey.FromPhrase(phrase));
            }
        }
    }

    [Fact]
    public void BackupsAreTheVectorsBytesAndOpenAgain()
    {
        foreach (var v in File.GetProperty("backups").EnumerateArray())
        {
            var data = Backup(v);
            Assert.Equal(v.GetProperty("size").GetInt32(), data.Length);
            Assert.Equal(E2e.EncryptedSize(Archive(v.GetProperty("archive")).Length), data.Length);
            Assert.Equal(v.GetProperty("sha256").GetString(), Digests.Sha256Hex(data));
            var key = SaveKey.FromBytes(Hex(v.GetProperty("save_key")));
            Assert.Equal(key.KeyId, E2e.KeyIdOf(data));
            Assert.Equal(Archive(v.GetProperty("archive")), E2e.Decrypt(key, data));
            if (v.TryGetProperty("chunk_tags", out var tags))
            {
                var all = tags.EnumerateArray().ToArray();
                for (var i = 0; i < all.Length; i++)
                {
                    var end = i + 1 == all.Length ? data.Length : E2e.HeaderSize + ((i + 1) * (E2e.ChunkSize + E2e.TagSize));
                    Assert.Equal(all[i].GetString(), Convert.ToHexStringLower(data[(end - E2e.TagSize)..end]));
                }
            }
        }
    }

    [Fact]
    public void ABackupThatWasChangedDoesNotOpen()
    {
        var byName = File.GetProperty("backups").EnumerateArray().ToDictionary(b => b.GetProperty("name").GetString()!);
        var two = Backup(byName["Two chunks: 65,536 and 100 bytes"]);
        foreach (var v in File.GetProperty("refused").EnumerateArray())
        {
            var data = v.GetProperty("backup").ValueKind == JsonValueKind.Null
                ? [0x50, 0x4b, 5, 6, .. new byte[18]]
                : Backup(byName[v.GetProperty("backup").GetString()!]);
            var op = v.GetProperty("operation").GetString()!;
            var key = SaveKey.FromBytes(Hex(v.GetProperty("save_key")));
            if (op.StartsWith("flip bit 0 of byte ", StringComparison.Ordinal))
            {
                data[int.Parse(op["flip bit 0 of byte ".Length..], System.Globalization.CultureInfo.InvariantCulture)] ^= 1;
            }
            else if (op == "flip bit 0 of the last byte")
            {
                data[^1] ^= 1;
            }
            else if (op == "drop the last byte")
            {
                data = data[..^1];
            }
            else if (op.StartsWith("keep the first ", StringComparison.Ordinal))
            {
                data = two[..(88 + 65552)];
            }
            else if (op == "append 16 zero bytes")
            {
                data = [.. data, .. new byte[16]];
            }
            else if (op == "swap the two chunks")
            {
                const int size = E2e.ChunkSize + E2e.TagSize;
                data = [.. data[..E2e.HeaderSize], .. data[(E2e.HeaderSize + size)..], .. data[E2e.HeaderSize..(E2e.HeaderSize + size)]];
            }
            else if (op == "read with the second key")
            {
                key = SaveKey.FromBytes(new byte[32]);
            }

            Assert.False(v.GetProperty("opens").GetBoolean());
            Assert.Equal(v.GetProperty("sha256").GetString(), Digests.Sha256Hex(data));
            Assert.Throws<RefusedBackupException>(() => E2e.Decrypt(key, data));
        }
    }
}
