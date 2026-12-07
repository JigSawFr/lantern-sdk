// A request to the server core, whatever the method, the target, the headers and the body: the target is
// split or refused (the adapter's 400), and a request that got through is answered, never a crash, with a
// status of HTTP's. Input: a byte of flags (who asks), then `METHOD\nTARGET\n`, header lines `Name: value`,
// an empty line, and the body. The server answers for a library, accounts, saves, requests and sync data.
#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include <lantern/lantern.hpp>

namespace
{

using namespace lantern;

constexpr std::string_view uid  = "3d5c7e1a-0b2f-4c6d-9e8a-1f2b3c4d5e6f";
constexpr std::string_view root = "et_root-0123456789abcdef0123456789abcdef";
constexpr std::string_view lea  = "et_lea-0123456789abcdef0123456789abcdef";
constexpr std::int64_t start    = 1'793'000'000;

class CountingRandom final : public RandomSource
{
  public:
    Result<void> fill(std::span<std::uint8_t> out) override
    {
        for (auto& byte : out)
            byte = static_cast<std::uint8_t>(0x30U + (counter_++ % 61U));
        return {};
    }

  private:
    std::uint64_t counter_ = 0;
};

class FixedClock final : public Clock
{
  public:
    std::int64_t unix_seconds() override { return start; }
};

std::vector<std::byte> bytes_of(std::string_view text)
{
    const auto view = std::as_bytes(std::span(text.data(), text.size()));
    return { view.begin(), view.end() };
}

struct Fixture
{
    MemoryLibrary library { "/api/lantern" };
    CountingRandom random;
    FixedClock clock;
    MemoryAccountStore accounts;
    MemorySaveStore saves;
    MemoryRequestStore requests;
    MemorySyncStore sync { random, 100, 30 * 86400 };
    ServerOptions options;
    std::optional<Server> server;

    Fixture()
    {
        constexpr std::array<std::string_view, 6> all { "library", "saves", "requests", "admin", "sync.read",
            "sync.write" };
        constexpr std::array<std::string_view, 3> member { "library", "sync.read", "sync.write" };
        (void)accounts.add_token(root, "root", "Root's console", all, std::nullopt, start);
        (void)accounts.add_token(lea, "lea", "Lea's console", member, std::nullopt, start);
        const auto add = [&](std::string_view id, std::string_view name, std::string_view content)
        {
            AppDraft draft;
            draft.platform     = "switch";
            draft.title_id     = id;
            draft.app_id       = id;
            draft.type         = "base";
            draft.version_code = 1;
            draft.name         = name;
            draft.format       = "nsp";
            (void)library.add_app(draft, bytes_of(content));
        };
        add("0100AA0000010000", "Zeta Run", "zeta-base-0123456789");
        add("0100BB0000020000", "Alpha Cafe", "alpha");
        options.uid              = uid;
        options.name             = "Fuzz shelf";
        options.scheme           = "http";
        options.software_name    = "fuzz";
        options.software_version = "1";
        options.accounts         = &accounts;
        options.saves            = &saves;
        options.requests         = &requests;
        options.sync             = &sync;
        options.grant_seed       = Sha256::of(std::string_view("a grant key for the fuzz target"));
        auto made                = Server::create(library, options, random, clock);
        if (!made)
            __builtin_trap();
        server.emplace(std::move(*made));
    }
};

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size)
{
    // The server keeps what it is given (requests, sync items, saves): start over from time to time
    static std::unique_ptr<Fixture> fixture;
    static unsigned served = 0;
    if (!fixture || ++served % 512U == 0)
        fixture = std::make_unique<Fixture>();
    if (size == 0)
        return 0;

    const std::uint8_t flags = data[0];
    const std::string_view text(reinterpret_cast<const char*>(data) + 1, size - 1);
    std::size_t at  = 0;
    const auto line = [&]() -> std::string_view
    {
        const std::size_t end = text.find('\n', at);
        const auto out = text.substr(at, end == std::string_view::npos ? std::string_view::npos : end - at);
        at             = end == std::string_view::npos ? text.size() : end + 1;
        return out;
    };
    const std::string method = std::string(line());
    std::string target       = std::string(line());
    if ((flags & 4U) != 0 && !target.empty() && target[0] != '/')
        target.insert(0, "/");
    if ((flags & 8U) != 0)
        target.insert(0, "/api/lantern/v1");

    std::vector<std::pair<std::string, std::string>> fields;
    for (;;)
    {
        const auto header = line();
        if (header.empty())
            break;
        const std::size_t colon = header.find(':');
        if (colon == std::string_view::npos)
            continue;
        auto value = header.substr(colon + 1);
        while (!value.empty() && value.front() == ' ')
            value.remove_prefix(1);
        fields.emplace_back(std::string(header.substr(0, colon)), std::string(value));
    }
    switch (flags & 3U)
    {
        case 1:
            fields.emplace_back("Authorization", "Bearer " + std::string(root));
            break;
        case 2:
            fields.emplace_back("Authorization", "Bearer " + std::string(lea));
            break;
        default:
            break;
    }
    const std::string body(text.substr(std::min(at, text.size())));

    const auto parsed = parse_target(target);
    if (!parsed)
        return 0;
    std::vector<QueryParam> query;
    for (const auto& [name, value] : parsed->query)
        query.push_back({ name, value });
    std::vector<Header> headers;
    for (const auto& [name, value] : fields)
        headers.push_back({ name, value });
    ServerRequest request;
    request.method                = method;
    request.path                  = parsed->path;
    request.query                 = query;
    request.headers               = headers;
    request.body                  = std::as_bytes(std::span(body.data(), body.size()));
    request.scheme                = "http";
    request.target                = target;
    request.remote                = "192.0.2.10";
    const ServerResponse response = fixture->server->handle(request);
    if (response.status < 100 || response.status > 599)
        __builtin_trap();
    return 0;
}
