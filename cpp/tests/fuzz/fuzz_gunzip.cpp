// A gzip stream, any bytes: gunzip never crashes, never writes past its
// cap (a bomb stops at the limit with an error), and what it gives is no
// longer than the cap.
#include <cstddef>
#include <cstdint>
#include <span>

#include <lantern/inflate.hpp>

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size)
{
    constexpr std::size_t cap = 1U << 16;
    lantern::String out;
    const auto result = lantern::gunzip(std::as_bytes(std::span(data, size)), cap, out);
    if (result && out.size() > cap)
        __builtin_trap();
    return 0;
}
