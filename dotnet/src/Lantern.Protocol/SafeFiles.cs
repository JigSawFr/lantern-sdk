// SPDX-License-Identifier: MIT

namespace Lantern;

/// <summary>
/// Files written the way the library means them: a part that is never opened through a link planted at its name,
/// made for its owner alone, and a file that is published only once it is on disk, from a name nobody can guess.
/// </summary>
internal static class SafeFiles
{
    private const UnixFileMode Private = UnixFileMode.UserRead | UnixFileMode.UserWrite;
    private const UnixFileMode Published = Private | UnixFileMode.GroupRead | UnixFileMode.OtherRead;

    /// <summary>Refuses a link, or anything but a regular file, at <paramref name="path"/>: a link would redirect the write.</summary>
    internal static void RefuseLink(string path)
    {
        var info = new FileInfo(path);
        if (info.LinkTarget is not null || (info.Exists && info.Attributes.HasFlag(FileAttributes.Directory)) || Directory.Exists(path))
        {
            throw new IOException(path + " is a link or a folder: it is not written through");
        }
    }

    /// <summary>The part of a download, for appending: made for its owner alone when it is new.</summary>
    internal static FileStream AppendPart(string part, int bufferSize = 1, bool useAsync = true)
    {
        RefuseLink(part);
        var options = new FileStreamOptions
        {
            Mode = FileMode.Append,
            Access = FileAccess.Write,
            Share = FileShare.None,
            BufferSize = bufferSize,
            Options = useAsync ? FileOptions.Asynchronous : FileOptions.None,
        };
        if (!OperatingSystem.IsWindows())
        {
            options.UnixCreateMode = Private;
        }

        return new FileStream(part, options);
    }

    /// <summary>Makes what <paramref name="part"/> holds durable, then renames it to <paramref name="dest"/>.</summary>
    internal static void Commit(string part, string dest)
    {
        RefuseLink(part);
        if (!File.Exists(part))
        {
            // an empty file never had a chunk to append: its part is made here
            AppendPart(part, useAsync: false).Dispose();
        }

        using (var file = new FileStream(part, FileMode.Open, FileAccess.Write, FileShare.Read))
        {
            file.Flush(flushToDisk: true);
        }

        File.Move(part, dest, overwrite: true);
    }

    /// <summary>
    /// Writes <paramref name="data"/> at <paramref name="path"/> through a temporary file of an unguessable name in
    /// its folder (made new, flushed to disk), then renames it over the file: a reader sees the old file or the new
    /// one. A link at <paramref name="path"/> is replaced, not followed.
    /// </summary>
    internal static async Task WriteAtomicAsync(string path, ReadOnlyMemory<byte> data, bool published, CancellationToken cancellationToken = default)
    {
        var folder = Path.GetDirectoryName(Path.GetFullPath(path))!;
        Directory.CreateDirectory(folder);
        var temporary = Path.Combine(folder, "." + Path.GetFileName(path) + "." + Guid.NewGuid().ToString("N") + ".tmp");
        try
        {
            await using (var stream = Create(temporary, published))
            {
                await stream.WriteAsync(data, cancellationToken).ConfigureAwait(false);
                await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
                stream.Flush(flushToDisk: true);
            }

            File.Move(temporary, path, overwrite: true);
        }
        finally
        {
            if (File.Exists(temporary))
            {
                File.Delete(temporary);
            }
        }
    }

    /// <summary>
    /// A file made new at <paramref name="path"/> (<c>CreateNew</c>, which never follows a link): what is there is
    /// deleted first (a link is deleted, not what it points to).
    /// </summary>
    internal static FileStream CreateReplacing(string path, bool published)
    {
        File.Delete(path);
        return Create(path, published);
    }

    private static FileStream Create(string path, bool published)
    {
        var options = new FileStreamOptions
        {
            Mode = FileMode.CreateNew,
            Access = FileAccess.Write,
            Share = FileShare.None,
            Options = FileOptions.Asynchronous,
        };
        if (!OperatingSystem.IsWindows())
        {
            options.UnixCreateMode = published ? Published : Private;
        }

        return new FileStream(path, options);
    }
}
