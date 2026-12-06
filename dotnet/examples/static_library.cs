#:project ../src/Lantern.Protocol/Lantern.Protocol.csproj

// A static library: a library written as plain files (GitHub Pages, a NAS, a USB stick), then read back.
//
//     dotnet run examples/static_library.cs -- [folder]
//
// SPEC.md § 21. The files are the documents a live server sends, each with its SHA-256, and a handshake at
// `lantern.json`: a client reads them with no server code behind them. Serve the folder with any web server, or open
// it as a folder.

using Lantern;
using Lantern.Server;

var folder = args.Length > 0 ? args[0] : Path.Combine(Path.GetTempPath(), "shelf-on-a-stick");

var library = new MemoryLibrary("/api/lantern");
library.AddAppBytes(
    new App
    {
        Id = string.Empty,
        Platform = "switch",
        TitleId = "0100ABCD00010000",
        AppId = "0100ABCD00010000",
        Type = "base",
        VersionCode = 0,
        VersionName = "1.0.0",
        Name = "Frost Garden",
        Size = 0,
        Format = "nsp",
        Sha256 = string.Empty,
        File = string.Empty,
    },
    "a made-up game"u8.ToArray());

var summary = await StaticExport.ExportStaticAsync(library, folder, "3d5c7e1a-0b2f-4c6d-9e8a-1f2b3c4d5e6f", "Shelf on a stick");
Console.WriteLine($"wrote {summary.Documents} documents and {summary.Files} files to {folder}");

var shelf = await StaticLibrary.OpenAsync(new FolderSource(folder));
var apps = await shelf.AppsAsync("switch");
Console.WriteLine($"{shelf.Handshake.Name}: {string.Join(", ", apps.Select(a => a.Name))}");

var sink = new MemorySink();
await shelf.DownloadAppAsync(apps[0], sink);   // checked by its size and SHA-256 before it is committed
Console.WriteLine($"downloaded {apps[0].Name}: {sink.Bytes.Length} bytes");
return 0;
