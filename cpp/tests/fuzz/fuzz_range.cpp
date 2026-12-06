// A Range header, any bytes, over a file of a size taken from the input:
// never a crash; a range that is satisfied lies inside the file.
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string_view>

#include <lantern/byte_range.hpp>

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size)
{
    if (size < 8)
        return 0;
    std::uint64_t file = 0;
    std::memcpy(&file, data, 8);
    const std::string_view value(reinterpret_cast<const char*>(data + 8), size - 8);
    const auto parsed = lantern::parse_range_header(value, file);
    if (parsed.verdict == lantern::RangeVerdict::satisfiable)
        if (file == 0 || parsed.first > parsed.last || parsed.last >= file)
            __builtin_trap();
    return 0;
}
