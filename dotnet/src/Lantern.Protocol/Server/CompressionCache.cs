// SPDX-License-Identifier: MIT

namespace Lantern.Server;

/// <summary>
/// A small cache of compressed documents (SPEC.md § 2.1): a document a library serves again and again (the apps
/// list, a catalog page) is compressed once, not once per request. The key is the SHA-256 of the uncompressed
/// document and the coding, so a changed document is a new entry and an old one is never served in its place.
/// </summary>
internal sealed class CompressionCache(int maxEntries = 64, int maxBytes = 8 * 1024 * 1024, int maxEntry = 2 * 1024 * 1024)
{
    private readonly object gate = new();
    private readonly Dictionary<string, byte[]> entries = [];
    private readonly Queue<string> order = new();
    private int bytes;

    /// <summary>The number of entries kept.</summary>
    public int Count
    {
        get
        {
            lock (gate)
            {
                return entries.Count;
            }
        }
    }

    /// <summary>
    /// The compressed form of the document with digest <paramref name="digest"/> in <paramref name="coding"/>: the one
    /// kept, else what <paramref name="compress"/> gives, which is then kept (the oldest entries go out first, and
    /// none above the size limit is kept). Two requests that compress the same new document at once keep one.
    /// </summary>
    public byte[] Packed(string digest, string coding, Func<byte[]> compress)
    {
        var key = digest + "-" + coding;
        lock (gate)
        {
            if (entries.TryGetValue(key, out var kept))
            {
                return kept;
            }
        }

        // Compressing happens outside the lock.
        var made = compress();
        if (made.Length <= maxEntry)
        {
            lock (gate)
            {
                if (entries.TryAdd(key, made))
                {
                    order.Enqueue(key);
                    bytes += made.Length;
                    while (entries.Count > maxEntries || bytes > maxBytes)
                    {
                        var oldest = order.Dequeue();
                        bytes -= entries[oldest].Length;
                        entries.Remove(oldest);
                    }
                }
            }
        }

        return made;
    }
}
