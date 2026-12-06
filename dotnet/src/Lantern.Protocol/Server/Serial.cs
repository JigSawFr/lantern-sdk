// SPDX-License-Identifier: MIT

namespace Lantern.Server;

/// <summary>
/// Runs one body at a time, in the order asked: a store's reads and writes that must not interleave (a count, then an
/// addition) go through one.
/// </summary>
internal sealed class Serial
{
    private readonly Lock _lock = new();
    private Task _tail = Task.CompletedTask;

    public async Task<T> RunAsync<T>(Func<Task<T>> body)
    {
        var done = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        Task before;
        lock (_lock)
        {
            before = _tail;
            _tail = done.Task;
        }

        await before.ConfigureAwait(false);
        try
        {
            return await body().ConfigureAwait(false);
        }
        finally
        {
            done.SetResult();
        }
    }
}
