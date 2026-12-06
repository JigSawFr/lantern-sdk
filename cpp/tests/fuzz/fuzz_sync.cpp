// What a sync collection holds, any bytes: a wish, an installed record and
// a timestamp are read or refused, never a crash; a timestamp read writes
// back to the same instant.
#include <cstddef>
#include <cstdint>
#include <string_view>

#include <lantern/sync.hpp>

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size)
{
    const std::string_view text(reinterpret_cast<const char*>(data), size);
    (void)lantern::read_wish(text);
    (void)lantern::read_installed(text);
    (void)lantern::is_sync_collection(text);
    if (const auto time = lantern::parse_sync_time(text))
    {
        lantern::String out;
        lantern::format_sync_time(*time, out);
        const auto again = lantern::parse_sync_time(std::string_view(out.data(), out.size()));
        if (!again || *again != *time)
            __builtin_trap();
    }
    return 0;
}
