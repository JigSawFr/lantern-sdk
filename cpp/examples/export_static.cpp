// A static library (SPEC.md § 21): the demo's library written as plain files, for a web host, a USB key or an
// SD card, with no server at all.
//
//     export_static OUT [--page-size N] [--language CODE] [--name NAME]
//     python3 spec/conformance/run.py --static OUT
//
// Over the POSIX adapter's folder (adapters/posix/posix_static.hpp); an app gives its own StaticSink, and the
// time it generates at: the core has no clock. The files are the documents a server sends, so that a client
// reads them with StaticLibrary (static_library.hpp) and no server code behind them.
#include <array>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <string>
#include <string_view>

#include <lantern/lantern.hpp>

#include "demo_library.hpp"
#include "posix_static.hpp"

namespace
{

int report(const lantern::Error& error)
{
    std::fprintf(
        stderr, "export_static: %.*s\n", static_cast<int>(error.detail().size()), error.detail().data());
    return 1;
}

std::string utc_now()
{
    const std::time_t now = std::time(nullptr);
    std::tm parts {};
    gmtime_r(&now, &parts);
    std::array<char, 32> text {};
    std::strftime(text.data(), text.size(), "%Y-%m-%dT%H:%M:%SZ", &parts);
    return text.data();
}

} // namespace

int main(int argc, char** argv)
{
    std::string out;
    std::string language = "en";
    std::string name     = "Demo shelf";
    lantern::StaticExportOptions options;
    for (int i = 1; i < argc; ++i)
    {
        const std::string_view argument = argv[i];
        if (argument == "--page-size" && i + 1 < argc)
            options.page_size = static_cast<std::size_t>(std::strtoul(argv[++i], nullptr, 10));
        else if (argument == "--language" && i + 1 < argc)
            language = argv[++i];
        else if (argument == "--name" && i + 1 < argc)
            name = argv[++i];
        else if (out.empty() && !argument.starts_with("--"))
            out = argument;
        else
        {
            std::fprintf(
                stderr, "usage: export_static OUT [--page-size N] [--language CODE] [--name NAME]\n");
            return 2;
        }
    }
    if (out.empty())
    {
        std::fprintf(stderr, "usage: export_static OUT [--page-size N] [--language CODE] [--name NAME]\n");
        return 2;
    }

    // The library: apps that do not exist, with their titles, homebrew, cheat sets and chunk indexes
    lantern::MemoryLibrary library(lantern::demo::base);
    if (auto filled = lantern::demo::fill(library); !filled)
        return report(filled.error());

    auto sink = lantern::posix::DirectoryStaticSink::open(out);
    if (!sink)
        return report(sink.error());
    const std::string generated = utc_now();
    options.uid                 = lantern::demo::uid;
    options.name                = name;
    options.language            = language;
    options.generated           = generated;
    options.software_name       = "lantern-sdk C++ demo";
    options.software_version    = "0.1";
    auto done                   = lantern::export_static_library(library, *sink, options);
    if (!done)
        return report(done.error());
    std::string platforms;
    for (const lantern::String& platform : done->platforms)
        platforms.append(platforms.empty() ? "" : ", ").append(platform);
    std::printf("export_static: %zu document(s), %zu file(s) and %zu chunk index(es) written to %s (%s)\n",
        done->documents, done->files, done->indexes, out.c_str(), platforms.c_str());
    return 0;
}
