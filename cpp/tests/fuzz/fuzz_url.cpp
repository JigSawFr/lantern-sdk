// A URL, any bytes: split_url and resolve_url never crash; a URL that
// splits has a scheme, a host, a target that starts with "/" and holds no
// control character or space (a server's URL must not inject into the
// request line), and a reference that resolves gives a URL that splits too.
#include <cstddef>
#include <cstdint>
#include <string_view>

#include <lantern/url.hpp>

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size)
{
    if (size == 0)
        return 0;
    const std::size_t cut = data[0] % size;
    const std::string_view all(reinterpret_cast<const char*>(data + 1), size - 1);
    const std::string_view first = all.substr(0, cut < all.size() ? cut : all.size());
    const std::string_view rest  = all.substr(first.size());

    const auto parts = lantern::split_url(first);
    if (parts)
    {
        if (parts->scheme.empty() || parts->host.empty() || parts->target.empty()
            || parts->target.front() != '/')
            __builtin_trap();
        for (const char c : parts->target)
            if (static_cast<unsigned char>(c) <= 0x20 || static_cast<unsigned char>(c) == 0x7F)
                __builtin_trap();
        (void)lantern::is_loopback_host(parts->host);
        (void)lantern::check_scheme(*parts);
        (void)lantern::same_origin(*parts, *parts);
        const auto resolved = lantern::resolve_url(*parts, rest);
        if (resolved && !lantern::split_url(std::string_view(resolved->data(), resolved->size())))
            __builtin_trap();
    }
    return 0;
}
