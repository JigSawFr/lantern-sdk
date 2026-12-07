// A request target, any bytes: split into a path and a query's parameters, percent-decoded, or refused,
// never a crash; what is kept has no control character, and a path is not empty.
#include <cstddef>
#include <cstdint>
#include <string_view>

#include <lantern/server.hpp>

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size)
{
    const std::string_view target(reinterpret_cast<const char*>(data), size);
    const auto parsed = lantern::parse_target(target);
    if (!parsed)
        return 0;
    const auto clean = [](std::string_view text)
    {
        for (const char c : text)
            if (static_cast<unsigned char>(c) < 0x20 || c == 0x7F)
                return false;
        return true;
    };
    if (parsed->path.empty() || parsed->path[0] != '/' || !clean(parsed->path))
        __builtin_trap();
    for (const auto& [name, value] : parsed->query)
        if (!clean(name) || !clean(value))
            __builtin_trap();
    return 0;
}
