#include <lantern/caseless.hpp>

#include <algorithm>
#include <cstdint>
#include <iterator>

#include "caseless_tables.hpp"

namespace lantern
{

namespace
{

using detail::UnicodeMapping;

constexpr char32_t hangul_base = 0xAC00;
constexpr char32_t l_base      = 0x1100;
constexpr char32_t v_base      = 0x1161;
constexpr char32_t t_base      = 0x11A7;
constexpr char32_t l_count     = 19;
constexpr char32_t v_count     = 21;
constexpr char32_t t_count     = 28;
constexpr char32_t n_count     = v_count * t_count;
constexpr char32_t s_count     = l_count * n_count;
constexpr char32_t replacement = 0xFFFD;

using Points = std::pmr::u32string;

void decode(std::string_view text, Points& out)
{
    out.reserve(text.size());
    std::size_t i = 0;
    while (i < text.size())
    {
        const auto lead = static_cast<std::uint8_t>(text[i]);
        if (lead < 0x80)
        {
            out.push_back(lead);
            ++i;
            continue;
        }
        std::size_t length = 0;
        char32_t cp        = 0;
        char32_t least     = 0;
        if (lead >= 0xC2 && lead <= 0xDF)
        {
            length = 2;
            cp     = lead & 0x1FU;
            least  = 0x80;
        }
        else if (lead >= 0xE0 && lead <= 0xEF)
        {
            length = 3;
            cp     = lead & 0x0FU;
            least  = 0x800;
        }
        else if (lead >= 0xF0 && lead <= 0xF4)
        {
            length = 4;
            cp     = lead & 0x07U;
            least  = 0x10000;
        }
        bool good = length != 0 && i + length <= text.size();
        for (std::size_t k = 1; good && k < length; ++k)
        {
            const auto next = static_cast<std::uint8_t>(text[i + k]);
            good            = (next & 0xC0U) == 0x80U;
            cp              = (cp << 6U) | (next & 0x3FU);
        }
        if (!good || cp < least || cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF))
        {
            out.push_back(replacement);
            ++i;
            continue;
        }
        out.push_back(cp);
        i += length;
    }
}

void encode(const Points& points, String& out)
{
    out.reserve(points.size());
    for (const char32_t cp : points)
    {
        if (cp < 0x80)
            out.push_back(static_cast<char>(cp));
        else if (cp < 0x800)
        {
            out.push_back(static_cast<char>(0xC0U | (cp >> 6U)));
            out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
        }
        else if (cp < 0x10000)
        {
            out.push_back(static_cast<char>(0xE0U | (cp >> 12U)));
            out.push_back(static_cast<char>(0x80U | ((cp >> 6U) & 0x3FU)));
            out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
        }
        else
        {
            out.push_back(static_cast<char>(0xF0U | (cp >> 18U)));
            out.push_back(static_cast<char>(0x80U | ((cp >> 12U) & 0x3FU)));
            out.push_back(static_cast<char>(0x80U | ((cp >> 6U) & 0x3FU)));
            out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
        }
    }
}

const UnicodeMapping* find(const UnicodeMapping* table, std::size_t count, char32_t cp) noexcept
{
    const UnicodeMapping* end = table + count;
    const UnicodeMapping* it
        = std::lower_bound(table, end, cp, [](const UnicodeMapping& m, char32_t c) { return m.cp < c; });
    return it != end && it->cp == cp ? it : nullptr;
}

std::uint8_t combining_class(char32_t cp) noexcept
{
    if (cp < 0x300)
        return 0;
    const auto* table = &detail::combining_classes[0];
    const auto* end   = table + detail::combining_class_count;
    const auto* it    = std::lower_bound(
        table, end, cp, [](const detail::CombiningRange& r, char32_t c) { return r.last < c; });
    return it != end && it->first <= cp ? it->cls : std::uint8_t { 0 };
}

// The full canonical decomposition of `in`, its marks in canonical order.
void decompose(const Points& in, Points& out)
{
    out.reserve(in.size() + 4);
    for (const char32_t cp : in)
    {
        if (cp >= hangul_base && cp < hangul_base + s_count)
        {
            const char32_t n = cp - hangul_base;
            out.push_back(l_base + n / n_count);
            out.push_back(v_base + (n % n_count) / t_count);
            if (const char32_t t = n % t_count; t != 0)
                out.push_back(t_base + t);
        }
        else if (const UnicodeMapping* found
            = cp < 0xC0 ? nullptr : find(&detail::decompositions[0], detail::decomposition_count, cp))
            out.append(&detail::decomposition_pool[0] + found->first, found->count);
        else
            out.push_back(cp);
    }
    // The canonical ordering: a run of marks is sorted by class, and stays in order within a class
    std::size_t i = 0;
    while (i < out.size())
    {
        if (combining_class(out[i]) == 0)
        {
            ++i;
            continue;
        }
        std::size_t end = i;
        while (end < out.size() && combining_class(out[end]) != 0)
            ++end;
        std::stable_sort(out.begin() + static_cast<std::ptrdiff_t>(i),
            out.begin() + static_cast<std::ptrdiff_t>(end),
            [](char32_t a, char32_t b) { return combining_class(a) < combining_class(b); });
        i = end;
    }
}

void fold_case(const Points& in, Points& out)
{
    out.reserve(in.size());
    for (const char32_t cp : in)
    {
        if (const UnicodeMapping* found = find(&detail::case_foldings[0], detail::case_folding_count, cp))
            out.append(&detail::case_folding_pool[0] + found->first, found->count);
        else
            out.push_back(cp);
    }
}

} // namespace

String caseless(std::string_view text, const Allocator& allocator)
{
    String out(allocator);
    if (std::ranges::all_of(text, [](char c) { return static_cast<unsigned char>(c) < 0x80; }))
    {
        out.reserve(text.size());
        for (const char c : text)
            out.push_back(c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c);
        return out;
    }
    Points read(allocator);
    Points first(allocator);
    Points folded(allocator);
    Points second(allocator);
    decode(text, read);
    decompose(read, first);
    fold_case(first, folded);
    decompose(folded, second);
    encode(second, out);
    return out;
}

bool name_before(std::string_view a, std::string_view id_a, std::string_view b, std::string_view id_b)
{
    const String key_a = caseless(a);
    const String key_b = caseless(b);
    if (key_a != key_b)
        return key_a < key_b;
    return id_a < id_b;
}

} // namespace lantern
