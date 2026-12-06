// SPDX-License-Identifier: MIT

using System.Text;

namespace Lantern.Tests;

/// <summary>A body that arrives in the chunks it is given, then ends, or never does (a stream that stays open).</summary>
internal sealed class ChunkedBody(IEnumerable<byte[]> chunks, bool hang) : Stream
{
    private readonly Queue<byte[]> _chunks = new(chunks);

    public override bool CanRead => true;

    public override bool CanSeek => false;

    public override bool CanWrite => false;

    public override long Length => throw new NotSupportedException();

    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        if (_chunks.Count > 0)
        {
            var chunk = _chunks.Dequeue();
            var n = Math.Min(chunk.Length, buffer.Length);
            chunk.AsMemory(0, n).CopyTo(buffer);
            if (n < chunk.Length)
            {
                var rest = new Queue<byte[]>(_chunks);
                _chunks.Clear();
                _chunks.Enqueue(chunk[n..]);
                foreach (var next in rest)
                {
                    _chunks.Enqueue(next);
                }
            }

            return n;
        }

        if (hang)
        {
            await Task.Delay(Timeout.Infinite, cancellationToken);
        }

        return 0;
    }

    public override int Read(byte[] buffer, int offset, int count) => ReadAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();

    public override void Flush()
    {
    }

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

    /// <summary>An event stream answer: the texts arrive one by one.</summary>
    public static TransportResponse Events(IEnumerable<string> chunks, bool hang = false) =>
        new(200, new Headers().Set("Content-Type", "text/event-stream"), new ChunkedBody(chunks.Select(Encoding.UTF8.GetBytes), hang));
}
