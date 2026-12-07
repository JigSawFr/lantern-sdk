// What a request says: its platform, its sort, its JSON document (SPEC.md § 2.3, § 4.3, § 6.2).
#include <lantern/server.hpp>

#include <algorithm>
#include <array>
#include <charconv>
#include <system_error>
#include <vector>

#include <lantern/client.hpp>
#include <lantern/profiles.hpp>

#include "server_internal.hpp"

namespace lantern
{

using detail::ProblemError;
using detail::ServerState;

namespace
{

// A request document's largest body here, well within SPEC.md § 13's 32 MiB.
constexpr std::size_t body_limit = std::size_t { 1 } << 20U;

// The digits of a whole number, if they are one that fits.
std::optional<std::uint64_t> whole_number(std::string_view digits) noexcept
{
    std::uint64_t out = 0;
    const auto result = std::from_chars(digits.data(), digits.data() + digits.size(), out);
    if (result.ec != std::errc {} || result.ptr != digits.data() + digits.size())
        return std::nullopt;
    return out;
}

// I-JSON (RFC 7493, § 2.3): no name twice in an object, no integer beyond
// 2^53 - 1. The parser has refused unpaired surrogates and a byte order mark.
bool is_i_json(const json::Value& value)
{
    switch (value.kind())
    {
        case json::Kind::number:
        {
            const std::string_view text = value.text();
            if (text.find_first_of(".eE") == std::string_view::npos)
            {
                const std::string_view digits = text.starts_with('-') ? text.substr(1) : text;
                const auto magnitude          = whole_number(digits);
                return magnitude && *magnitude <= detail::max_safe_integer;
            }
            // A fraction or an exponent: refused when its whole part cannot be exact
            const std::size_t point    = text.find_first_of(".eE");
            const std::size_t whole    = text.substr(0, point).size() - (text.starts_with('-') ? 1 : 0);
            const std::size_t exponent = text.find_first_of("eE");
            if (whole > 16)
                return false;
            if (exponent != std::string_view::npos)
            {
                std::string_view digits = text.substr(exponent + 1);
                if (digits.starts_with('+'))
                    digits.remove_prefix(1);
                std::int64_t power = 0;
                const auto result  = std::from_chars(digits.data(), digits.data() + digits.size(), power);
                const bool zero = text.substr(0, exponent).find_first_not_of("-0.") == std::string_view::npos;
                return result.ec == std::errc {} && (zero || power < 16);
            }
            return true;
        }
        case json::Kind::array:
            return std::ranges::all_of(
                value.items(), [](const json::Value& item) { return is_i_json(item); });
        case json::Kind::object:
        {
            const auto members = value.members();
            // A name twice is found by sorting the names: the time stays n log n for a body of 100 000
            if (members.size() > 1)
            {
                std::vector<std::string_view> names;
                names.reserve(members.size());
                for (const auto& member : members)
                    names.push_back(member.key);
                std::ranges::sort(names);
                if (std::ranges::adjacent_find(names) != names.end())
                    return false;
            }
            return std::ranges::all_of(members, [](const auto& member) { return is_i_json(member.value); });
        }
        default:
            return true;
    }
}

bool is_json_media_type(std::string_view header) noexcept
{
    const std::string_view type = detail::trim(header.substr(0, header.find(';')));
    return detail::equal_fold(type, "application/json");
}

} // namespace

namespace detail
{

// The platforms a caller names (§ 4.3): ?platform=, else the
// Lantern-Platform header; nothing for every platform.
std::expected<std::optional<std::string_view>, ProblemError> platform_param(
    const ServerState& state, const ServerRequest& request)
{
    std::string_view name = request.param("platform").value_or(std::string_view {});
    if (name.empty())
        name = detail::trim(request.header("Lantern-Platform").value_or(std::string_view {}));
    if (name.empty())
        return std::optional<std::string_view> {};
    if (!is_platform_name(name))
        return std::unexpected(detail::bad_request(state, "That is not a platform's name."));
    return std::optional<std::string_view>(name);
}

std::expected<std::string_view, ProblemError> sort_param(
    const ServerState& state, const ServerRequest& request)
{
    const std::string_view sort = request.param("sort").value_or("name");
    if (sort != "name" && sort != "added" && sort != "release")
        return std::unexpected(detail::bad_request(state, "sort is name, added, release."));
    return sort;
}

String number_text(std::uint64_t value, const Allocator& allocator)
{
    std::array<char, 24> text {};
    const auto result = std::to_chars(text.data(), text.data() + text.size(), value);
    return { text.data(), static_cast<std::size_t>(result.ptr - text.data()), allocator };
}

std::expected<RequestDocument, ProblemError> request_document(
    const ServerState& state, const ServerRequest& request, std::size_t limit)
{
    if (limit == 0)
        limit = body_limit;
    if (request.body.size() > limit)
    {
        String why("At most ", state.allocator);
        why.append(number_text(limit, state.allocator));
        why.append(" bytes here.");
        return std::unexpected(make_problem(state, 413, Code::too_large, why));
    }
    if (!is_json_media_type(request.header("Content-Type").value_or(std::string_view {})))
        return std::unexpected(bad_request(state, "The body is application/json."));
    RequestDocument out;
    out.text = std::string_view(reinterpret_cast<const char*>(request.body.data()), request.body.size());
    out.options.limits.max_document = limit;
    if (limit > body_limit)
        out.options.limits.max_string = limit;
    out.options.memory  = state.allocator.resource();
    const auto document = json::parse(out.text, out.options.limits, state.allocator.resource());
    if (!document || !is_i_json(document->root()))
        return std::unexpected(bad_request(state, "The body is not a document this server can read."));
    const json::Value* schema = document->root().is_object() ? document->root().find("schema") : nullptr;
    const auto number         = schema != nullptr && schema->is_number() ? schema->to_u64() : std::nullopt;
    if (!number || *number < 1)
        return std::unexpected(bad_request(state, "The body is an object with an integer schema."));
    if (*number > known_schema)
    {
        String why("This server reads schema 1 here, not ", state.allocator);
        why.append(number_text(*number, state.allocator));
        why.push_back('.');
        return std::unexpected(make_problem(state, 422, Code::unsupported_schema, why, "Unsupported schema"));
    }
    return out;
}

} // namespace detail

} // namespace lantern
