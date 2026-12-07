#include <lantern/announce.hpp>

#include <algorithm>
#include <array>
#include <charconv>
#include <cstddef>
#include <optional>
#include <span>

#include <lantern/json.hpp>

namespace lantern
{

namespace
{

using Steady = std::chrono::steady_clock;
using Bytes  = std::span<const std::uint8_t>;

constexpr std::string_view meta_service = "_services._dns-sd._udp.local";

constexpr std::uint16_t type_a    = 1;
constexpr std::uint16_t type_aaaa = 28;
constexpr std::uint16_t type_ptr  = 12;
constexpr std::uint16_t type_txt  = 16;
constexpr std::uint16_t type_srv  = 33;
constexpr std::uint16_t type_any  = 255;

constexpr std::size_t max_name_json   = 512; // the reply's `name` (SPEC.md § 13)
constexpr std::size_t max_sources     = 1024;
constexpr std::size_t max_query       = 9000;
constexpr std::size_t max_questions   = 16;
constexpr std::size_t max_jumps       = 64;
constexpr std::size_t max_txt         = 800;
constexpr std::size_t max_addresses   = 8;
constexpr std::size_t max_label       = 63;
constexpr std::uint32_t legacy_ttl    = 10;
constexpr std::uint16_t flush_bit     = 0x8000U;
constexpr std::uint16_t class_in      = 1;
constexpr std::chrono::seconds window = std::chrono::seconds(1);

char lower(char c) noexcept
{
    return c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c;
}

bool alnum(char c) noexcept
{
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

std::string_view as_text(std::span<const std::byte> bytes) noexcept
{
    return { reinterpret_cast<const char*>(bytes.data()), bytes.size() };
}

Bytes as_bytes(std::span<const std::byte> bytes) noexcept
{
    return { reinterpret_cast<const std::uint8_t*>(bytes.data()), bytes.size() };
}

std::span<const std::byte> as_span(const String& text) noexcept
{
    return std::as_bytes(std::span(text.data(), text.size()));
}

// IPv4

std::optional<std::array<std::uint8_t, 4>> parse_ipv4(std::string_view text) noexcept
{
    std::array<std::uint8_t, 4> out {};
    for (std::size_t i = 0; i < 4; ++i)
    {
        const std::size_t dot = text.find('.');
        if ((i < 3) != (dot != std::string_view::npos))
            return std::nullopt;
        const auto part = text.substr(0, dot);
        if (part.empty() || part.size() > 3 || (part.size() > 1 && part.front() == '0'))
            return std::nullopt;
        unsigned value    = 0;
        const auto parsed = std::from_chars(part.data(), part.data() + part.size(), value);
        if (parsed.ec != std::errc {} || parsed.ptr != part.data() + part.size() || value > 255)
            return std::nullopt;
        out[i] = static_cast<std::uint8_t>(value);
        if (i < 3)
            text.remove_prefix(dot + 1);
    }
    return out;
}

// IPv6 (RFC 4291 § 2.2): groups of hex digits, one `::`, a dotted IPv4 tail; a
// zone (`%eth0`) is dropped, it names an interface of the host that reads.
std::optional<std::array<std::uint8_t, 16>> parse_ipv6(std::string_view text) noexcept
{
    if (const std::size_t zone = text.find('%'); zone != std::string_view::npos)
        text = text.substr(0, zone);
    if (text.size() < 2 || text.size() > 45 || !text.contains(':'))
        return std::nullopt;
    const std::size_t gap = text.find("::");
    if (gap != std::string_view::npos && text.find("::", gap + 1) != std::string_view::npos)
        return std::nullopt;
    // The groups before and after `::` (or all of them, without it)
    const auto groups = [](std::string_view part, bool last) -> std::optional<std::vector<std::uint16_t>>
    {
        std::vector<std::uint16_t> out;
        while (!part.empty())
        {
            const std::size_t colon = part.find(':');
            const auto group        = part.substr(0, colon);
            if (colon == std::string_view::npos && last && group.contains('.'))
            {
                const auto v4 = parse_ipv4(group);
                if (!v4)
                    return std::nullopt;
                out.push_back(static_cast<std::uint16_t>(((*v4)[0] << 8) | (*v4)[1]));
                out.push_back(static_cast<std::uint16_t>(((*v4)[2] << 8) | (*v4)[3]));
                return out;
            }
            if (group.empty() || group.size() > 4)
                return std::nullopt;
            unsigned value    = 0;
            const auto parsed = std::from_chars(group.data(), group.data() + group.size(), value, 16);
            if (parsed.ec != std::errc {} || parsed.ptr != group.data() + group.size())
                return std::nullopt;
            out.push_back(static_cast<std::uint16_t>(value));
            if (colon == std::string_view::npos)
                break;
            part = part.substr(colon + 1);
            if (part.empty())
                return std::nullopt; // a trailing colon
        }
        return out;
    };
    std::vector<std::uint16_t> all;
    if (gap == std::string_view::npos)
    {
        const auto whole = groups(text, true);
        if (!whole || whole->size() != 8)
            return std::nullopt;
        all = *whole;
    }
    else
    {
        const auto head = groups(text.substr(0, gap), false);
        const auto tail = groups(text.substr(gap + 2), true);
        if (!head || !tail || head->size() + tail->size() > 7)
            return std::nullopt;
        all = *head;
        all.resize(8 - tail->size(), 0);
        all.insert(all.end(), tail->begin(), tail->end());
    }
    std::array<std::uint8_t, 16> out {};
    for (std::size_t i = 0; i < 8; ++i)
    {
        out[2 * i]     = static_cast<std::uint8_t>(all[i] >> 8);
        out[2 * i + 1] = static_cast<std::uint8_t>(all[i] & 0xffU);
    }
    return out;
}

bool local_ipv4(const std::array<std::uint8_t, 4>& a) noexcept
{
    return a[0] == 10 || a[0] == 127 || (a[0] == 172 && a[1] >= 16 && a[1] <= 31)
        || (a[0] == 192 && a[1] == 168) || (a[0] == 169 && a[1] == 254)
        || (a[0] == 100 && a[1] >= 64 && a[1] <= 127);
}

// Wire format

void put16(String& out, std::uint16_t value)
{
    out.push_back(static_cast<char>(value >> 8));
    out.push_back(static_cast<char>(value & 0xffU));
}

void put32(String& out, std::uint32_t value)
{
    put16(out, static_cast<std::uint16_t>(value >> 16));
    put16(out, static_cast<std::uint16_t>(value & 0xffffU));
}

void put_label(String& out, std::string_view label)
{
    const std::size_t length = std::min(label.size(), max_label);
    out.push_back(static_cast<char>(length));
    out.append(label.substr(0, length));
}

// `labels` joined by dots, then the root.
void put_labels(String& out, std::string_view labels)
{
    while (!labels.empty())
    {
        const std::size_t dot = labels.find('.');
        put_label(out, labels.substr(0, dot));
        labels = dot == std::string_view::npos ? std::string_view {} : labels.substr(dot + 1);
    }
    out.push_back('\0');
}

std::uint16_t u16(Bytes message, std::size_t at) noexcept
{
    return static_cast<std::uint16_t>((message[at] << 8) | message[at + 1]);
}

// A name at `at`, lower case with its labels joined by dots, compressed or
// not (RFC 1035 § 4.1.4); where it ends and whether it was written without a
// pointer.
struct Name
{
    bool ok          = false;
    bool plain       = true;
    std::size_t next = 0;
    String key;

    explicit Name(const Allocator& allocator)
        : key(allocator)
    {
    }
};

Name read_name(Bytes message, std::size_t at, const Allocator& allocator)
{
    Name out(allocator);
    std::size_t pos   = at;
    std::size_t jumps = 0;
    bool jumped       = false;
    for (;;)
    {
        if (pos >= message.size())
            return out;
        const std::size_t length = message[pos];
        if ((length & 0xc0U) == 0xc0U)
        {
            if (pos + 1 >= message.size())
                return out;
            const std::size_t target = ((length & 0x3fU) << 8) | message[pos + 1];
            if (!jumped)
                out.next = pos + 2;
            jumped    = true;
            out.plain = false;
            // A pointer goes back, and not for ever
            if (target >= pos || ++jumps > max_jumps)
                return out;
            pos = target;
        }
        else if ((length & 0xc0U) != 0)
            return out;
        else if (length == 0)
        {
            if (!jumped)
                out.next = pos + 1;
            out.ok = true;
            return out;
        }
        else
        {
            if (pos + 1 + length > message.size() || out.key.size() + length + 1 > 255)
                return out;
            if (!out.key.empty())
                out.key.push_back('.');
            for (std::size_t i = 0; i < length; ++i)
                out.key.push_back(lower(static_cast<char>(message[pos + 1 + i])));
            pos += 1 + length;
        }
    }
}

String lower_key(std::string_view dotted, const Allocator& allocator)
{
    String out(allocator);
    for (const char c : dotted)
        out.push_back(lower(c));
    return out;
}

// An instance's label: the ASCII that is not a letter, a digit, a space or a
// hyphen written `-`, held to `limit` bytes without cutting a UTF-8 sequence.
String instance_label(std::string_view name, std::size_t limit, const Allocator& allocator)
{
    String out(allocator);
    for (const char c : name)
    {
        const bool ascii = static_cast<unsigned char>(c) < 0x80;
        out.push_back(!ascii || alnum(c) || c == ' ' || c == '-' ? c : '-');
    }
    if (out.size() > limit)
    {
        std::size_t cut = limit;
        while (cut > 0 && (static_cast<unsigned char>(out[cut]) & 0xc0U) == 0x80U)
            --cut;
        out.resize(cut);
    }
    const std::size_t first = out.find_first_not_of(' ');
    const std::size_t last  = out.find_last_not_of(' ');
    if (first == String::npos)
        return String(allocator);
    return { out.substr(first, last - first + 1), allocator };
}

String host_label(std::string_view name, const Allocator& allocator)
{
    String out(allocator);
    for (const char c : name.substr(0, max_label))
        out.push_back(alnum(c) || c == '-' ? c : '-');
    const std::size_t first = out.find_first_not_of('-');
    const std::size_t last  = out.find_last_not_of('-');
    if (first == String::npos)
        return { "lantern", allocator };
    return { out.substr(first, last - first + 1), allocator };
}

void json_string(String& out, std::string_view text)
{
    constexpr std::string_view hex = "0123456789abcdef";
    out.push_back('"');
    for (const char c : text)
    {
        if (c == '"' || c == '\\')
        {
            out.push_back('\\');
            out.push_back(c);
        }
        else if (static_cast<unsigned char>(c) < 0x20)
        {
            out.append("\\u00");
            out.push_back(hex[static_cast<unsigned char>(c) >> 4]);
            out.push_back(hex[static_cast<unsigned char>(c) & 0x0fU]);
        }
        else
            out.push_back(c);
    }
    out.push_back('"');
}

// The name cut to `limit` bytes, not inside a UTF-8 sequence.
std::string_view clip(std::string_view text, std::size_t limit) noexcept
{
    if (text.size() <= limit)
        return text;
    std::size_t cut = limit;
    while (cut > 0 && (static_cast<unsigned char>(text[cut]) & 0xc0U) == 0x80U)
        --cut;
    return text.substr(0, cut);
}

// A request of § 4.1 this server can read: `{"schema":1,"lantern":"discover"}`, any more keys ignored.
bool is_request(std::string_view text)
{
    std::array<char, max_discovery_datagram> scratch {};
    json::Limits limits;
    limits.max_document = max_discovery_datagram;
    limits.max_string   = scratch.size();
    json::Reader reader(text, limits, scratch);
    if (reader.next() != json::Event::object_begin)
        return false;
    bool schema_ok = false;
    bool discover  = false;
    for (;;)
    {
        const json::Event event = reader.next();
        if (event == json::Event::object_end)
            break;
        if (event != json::Event::key)
            return false;
        const std::string key(reader.text());
        const json::Event value = reader.next();
        if (value == json::Event::error || value == json::Event::end)
            return false;
        if (key == "schema" && value == json::Event::number)
            schema_ok = reader.text() == "1";
        else if (key == "lantern" && value == json::Event::string)
            discover = reader.text() == "discover";
        else if ((value == json::Event::object_begin || value == json::Event::array_begin) && !reader.skip())
            return false;
    }
    return schema_ok && discover && reader.next() == json::Event::end;
}

} // namespace

bool is_local_address(std::string_view address) noexcept
{
    if (const auto v4 = parse_ipv4(address))
        return local_ipv4(*v4);
    if (!address.contains(':'))
        return false;
    // A zone (`fe80::1%eth0`) names an interface of this host: not part of the address
    address = address.substr(0, address.find('%'));
    String lowered;
    for (const char c : address)
    {
        if (!alnum(c) && c != ':' && c != '.')
            return false;
        lowered.push_back(lower(c));
    }
    constexpr std::string_view mapped = "::ffff:";
    if (lowered.starts_with(mapped))
    {
        const auto v4 = parse_ipv4(std::string_view(lowered).substr(mapped.size()));
        return v4 && local_ipv4(*v4);
    }
    if (lowered == "::1")
        return true;
    // fc00::/7 (unique local) and fe80::/10 (link-local), by the first group
    const std::string_view first = std::string_view(lowered).substr(0, lowered.find(':'));
    if (first.size() != 4 || first[0] != 'f')
        return false;
    return first[1] == 'c' || first[1] == 'd'
        || (first[1] == 'e' && (first[2] == '8' || first[2] == '9' || first[2] == 'a' || first[2] == 'b'));
}

// DiscoveryResponder

DiscoveryResponder::DiscoveryResponder(const Announced& announced, const Allocator& allocator)
    : allocator_(allocator)
    , reply_(allocator)
    , sources_(allocator)
{
    String json(allocator);
    json.append(R"({"schema":1,"lantern":"server","uid":)");
    json_string(json, announced.uid);
    json.append(R"(,"name":)");
    json_string(json, clip(announced.name, max_name_json));
    json.append(R"(,"port":)");
    json.append(std::to_string(announced.https_port));
    json.append(R"(,"base":)");
    json_string(json, announced.base);
    json.append(R"(,"versions":[1]})");
    // A reply that does not fit the datagram is never sent
    if (json.size() <= max_discovery_datagram)
        reply_ = std::move(json);
}

bool DiscoveryResponder::allowed(std::string_view from, Steady::time_point now)
{
    const auto fresh = [&](Source& source)
    {
        std::size_t kept = 0;
        for (std::size_t i = 0; i < source.count; ++i)
        {
            if (source.hits[i] > now - window)
                source.hits[kept++] = source.hits[i];
        }
        source.count = kept;
    };
    Source* found = nullptr;
    for (Source& source : sources_)
    {
        if (source.address == from)
            found = &source;
    }
    if (found == nullptr)
    {
        if (sources_.size() >= max_sources)
        {
            for (Source& source : sources_)
                fresh(source);
            std::erase_if(sources_, [](const Source& source) { return source.count == 0; });
            if (sources_.size() >= max_sources)
                return false;
        }
        sources_.push_back(Source { String(from, allocator_), {}, 0 });
        found = &sources_.back();
    }
    fresh(*found);
    if (found->count >= found->hits.size())
        return false;
    found->hits[found->count++] = now;
    return true;
}

std::optional<String> DiscoveryResponder::reply(
    std::span<const std::byte> datagram, std::string_view from, Steady::time_point now)
{
    if (reply_.empty() || datagram.size() > max_discovery_datagram || !is_local_address(from))
        return std::nullopt;
    if (!is_request(as_text(datagram)) || !allowed(from, now))
        return std::nullopt;
    return reply_;
}

Result<bool> DiscoveryResponder::serve_once(UdpSocket& socket, std::chrono::milliseconds timeout)
{
    std::array<std::byte, max_discovery_datagram + 1> buffer {};
    const auto got = socket.receive(buffer, timeout);
    if (!got)
        return std::unexpected(got.error());
    if (!*got || (*got)->size > max_discovery_datagram)
        return false;
    const Datagram& datagram = **got;
    const auto answer
        = reply(std::span<const std::byte>(buffer.data(), datagram.size), datagram.address_view());
    if (!answer)
        return false;
    if (auto sent = socket.send_to(datagram.address_view(), datagram.port, as_span(*answer)); !sent)
        return std::unexpected(sent.error());
    return true;
}

// DnssdResponder

struct DnssdResponder::Wires
{
    String service;
    String instance; // the instance's name: its label, then the service
    String host;
    String meta;
    String service_key;
    String instance_key;
    String host_key;
};

DnssdResponder::DnssdResponder(
    const Allocator& allocator, std::string_view group, std::string_view group6, std::uint16_t mdns_port)
    : allocator_(allocator)
    , name_(allocator)
    , instance_(allocator)
    , service_(allocator)
    , host_(allocator)
    , txt_(allocator)
    , addresses_(allocator)
    , addresses6_(allocator)
    , group_(group, allocator)
    , group6_(group6, allocator)
    , mdns_port_(mdns_port)
{
}

Result<DnssdResponder> DnssdResponder::create(
    const DnssdAdvertisement& advertisement, const Allocator& allocator)
{
    if (advertisement.service != dnssd_server_service && advertisement.service != dnssd_peer_service)
        return fail(Category::usage, "a DNS-SD service that is neither _lantern._tcp nor _lantern-peer._tcp");
    if (advertisement.port == 0)
        return fail(Category::usage, "a DNS-SD advertisement with no port");
    if (advertisement.addresses.empty() || advertisement.addresses.size() > max_addresses)
        return fail(Category::usage, "a DNS-SD advertisement needs from 1 to 8 addresses");
    if (advertisement.group.empty() || advertisement.group6.empty())
        return fail(Category::usage, "a DNS-SD advertisement needs a group");
    DnssdResponder out(allocator, advertisement.group, advertisement.group6, advertisement.mdns_port);
    out.name_.assign(advertisement.instance);
    out.instance_ = instance_label(advertisement.instance, max_label, allocator);
    if (out.instance_.empty())
        out.instance_ = "Lantern";
    out.service_.assign(advertisement.service);
    out.host_ = host_label(advertisement.host, allocator);
    out.port_ = advertisement.port;
    out.ttl_  = advertisement.ttl;
    for (const std::string_view pair : advertisement.txt)
    {
        if (pair.empty() || pair.size() > 255)
            return fail(Category::usage, "a TXT pair of 1 to 255 bytes");
        out.txt_.push_back(static_cast<char>(pair.size()));
        out.txt_.append(pair);
    }
    if (out.txt_.empty())
        out.txt_.push_back('\0'); // RFC 6763 § 6.1: an empty TXT is one zero byte
    if (out.txt_.size() > max_txt)
        return fail(Category::limit, "a TXT record above 800 bytes");
    for (const std::string_view address : advertisement.addresses)
    {
        if (const auto v4 = parse_ipv4(address))
            out.addresses_.push_back(*v4);
        else if (const auto v6 = parse_ipv6(address))
            out.addresses6_.push_back(*v6);
        else
            return fail(Category::usage, "a DNS-SD address that is neither an IPv4 nor an IPv6 address");
    }
    return out;
}

Result<DnssdResponder> DnssdResponder::for_server(const Announced& announced,
    std::span<const std::string_view> addresses, std::string_view host, const Allocator& allocator)
{
    String uid("uid=", allocator);
    uid.append(announced.uid);
    String path("path=", allocator);
    path.append(announced.base);
    const std::array<std::string_view, 3> txt { uid, path, "v=1" };
    DnssdAdvertisement advertisement;
    advertisement.service   = dnssd_server_service;
    advertisement.instance  = announced.name;
    advertisement.host      = host;
    advertisement.port      = announced.https_port;
    advertisement.txt       = txt;
    advertisement.addresses = addresses;
    return create(advertisement, allocator);
}

Result<DnssdResponder> DnssdResponder::for_peer(std::string_view name,
    std::span<const std::string_view> server_uids, std::string_view base, bool tls, std::uint16_t port,
    std::span<const std::string_view> addresses, std::string_view host, const Allocator& allocator)
{
    String servers("servers=", allocator);
    for (const std::string_view uid : server_uids)
    {
        if (servers.size() > 8)
            servers.push_back(',');
        servers.append(uid);
    }
    String path("path=", allocator);
    path.append(base);
    const std::array<std::string_view, 4> txt { servers, path, "v=1", tls ? "tls=1" : "tls=0" };
    DnssdAdvertisement advertisement;
    advertisement.service   = dnssd_peer_service;
    advertisement.instance  = name;
    advertisement.host      = host;
    advertisement.port      = port;
    advertisement.txt       = txt;
    advertisement.addresses = addresses;
    return create(advertisement, allocator);
}

DnssdResponder::Wires DnssdResponder::wires() const
{
    Wires out { String(allocator_), String(allocator_), String(allocator_), String(allocator_),
        String(allocator_), String(allocator_), String(allocator_) };
    put_labels(out.service, service_);
    put_label(out.instance, instance_);
    put_labels(out.instance, service_);
    put_label(out.host, host_);
    put_labels(out.host, "local");
    put_labels(out.meta, meta_service);
    out.service_key = lower_key(service_, allocator_);
    out.instance_key.assign(lower_key(instance_, allocator_));
    out.instance_key.push_back('.');
    out.instance_key.append(out.service_key);
    out.host_key = lower_key(host_, allocator_);
    out.host_key.append(".local");
    return out;
}

namespace
{

// One resource record.
String rr(const String& owner, std::uint16_t type, bool flush, std::uint32_t ttl, const String& rdata,
    const Allocator& allocator)
{
    String out(allocator);
    out.append(owner);
    put16(out, type);
    put16(out, static_cast<std::uint16_t>(class_in | (flush ? flush_bit : 0U)));
    put32(out, ttl);
    put16(out, static_cast<std::uint16_t>(rdata.size()));
    out.append(rdata);
    return out;
}

String header(std::uint16_t id, std::uint16_t flags, std::size_t questions, std::size_t answers,
    std::size_t authority, std::size_t additional, const Allocator& allocator)
{
    String out(allocator);
    put16(out, id);
    put16(out, flags);
    put16(out, static_cast<std::uint16_t>(questions));
    put16(out, static_cast<std::uint16_t>(answers));
    put16(out, static_cast<std::uint16_t>(authority));
    put16(out, static_cast<std::uint16_t>(additional));
    return out;
}

} // namespace

namespace
{

// The records of the instance, the host's addresses , in the order of an announcement.
struct Records
{
    String ptr;
    String srv;
    String txt;
    Vector<String> a;
    Vector<String> aaaa;
};

Records make_records(const String& service, const String& instance, const String& host, const String& txt,
    const Vector<std::array<std::uint8_t, 4>>& addresses,
    const Vector<std::array<std::uint8_t, 16>>& addresses6, std::uint16_t port, std::uint32_t ttl, bool flush,
    const Allocator& allocator)
{
    const String ptr_data(instance, allocator);
    String srv_data(allocator);
    put16(srv_data, 0);
    put16(srv_data, 0);
    put16(srv_data, port);
    srv_data.append(host);
    Records out { rr(service, type_ptr, false, ttl, ptr_data, allocator),
        rr(instance, type_srv, flush, ttl, srv_data, allocator),
        rr(instance, type_txt, flush, ttl, txt, allocator), Vector<String>(allocator),
        Vector<String>(allocator) };
    for (const auto& address : addresses)
    {
        String data(allocator);
        for (const std::uint8_t byte : address)
            data.push_back(static_cast<char>(byte));
        out.a.push_back(rr(host, type_a, flush, ttl, data, allocator));
    }
    for (const auto& address : addresses6)
    {
        String data(allocator);
        for (const std::uint8_t byte : address)
            data.push_back(static_cast<char>(byte));
        out.aaaa.push_back(rr(host, type_aaaa, flush, ttl, data, allocator));
    }
    return out;
}

} // namespace

String DnssdResponder::announcement(std::uint32_t ttl) const
{
    const Wires w   = wires();
    const Records r = make_records(
        w.service, w.instance, w.host, txt_, addresses_, addresses6_, port_, ttl, true, allocator_);
    String out = header(0, 0x8400, 0, 3 + r.a.size() + r.aaaa.size(), 0, 0, allocator_);
    out.append(r.ptr);
    out.append(r.srv);
    out.append(r.txt);
    for (const String& a : r.a)
        out.append(a);
    for (const String& a : r.aaaa)
        out.append(a);
    return out;
}

String DnssdResponder::probe() const
{
    const Wires w = wires();
    // The question wants a unicast answer (§ 8.1), and the records proposed come in the authority section
    const Records r = make_records(
        w.service, w.instance, w.host, txt_, addresses_, addresses6_, port_, ttl_, false, allocator_);
    String out = header(0, 0, 1, 0, 2, 0, allocator_);
    out.append(w.instance);
    put16(out, type_any);
    put16(out, static_cast<std::uint16_t>(class_in | flush_bit));
    out.append(r.srv);
    out.append(r.txt);
    return out;
}

bool DnssdResponder::conflicts(std::span<const std::byte> message) const
{
    const Bytes bytes = as_bytes(message);
    if (bytes.size() < 12 || bytes.size() > max_query || (u16(bytes, 2) & 0x8000U) == 0)
        return false;
    const Wires w   = wires();
    const Records r = make_records(
        w.service, w.instance, w.host, txt_, addresses_, addresses6_, port_, 0, false, allocator_);
    const std::size_t questions = u16(bytes, 4);
    const std::size_t records   = std::size_t { u16(bytes, 6) } + u16(bytes, 8) + u16(bytes, 10);
    if (questions > max_questions || records > 256)
        return false;
    std::size_t at = 12;
    for (std::size_t i = 0; i < questions; ++i)
    {
        const Name name = read_name(bytes, at, allocator_);
        if (!name.ok || name.next + 4 > bytes.size())
            return false;
        at = name.next + 4;
    }
    for (std::size_t i = 0; i < records; ++i)
    {
        const Name owner = read_name(bytes, at, allocator_);
        if (!owner.ok || owner.next + 10 > bytes.size())
            return false;
        const std::uint16_t type = u16(bytes, owner.next);
        const std::size_t length = u16(bytes, owner.next + 8);
        const std::size_t start  = owner.next + 10;
        if (start + length > bytes.size())
            return false;
        at = start + length;
        if (owner.key != w.instance_key)
            continue;
        const std::string_view data(reinterpret_cast<const char*>(bytes.data() + start), length);
        if (type == type_txt && data != txt_)
            return true;
        if (type == type_srv)
        {
            if (length < 7)
                return true;
            const Name target = read_name(bytes, start + 6, allocator_);
            if (!target.ok || u16(bytes, start + 4) != port_ || target.key != w.host_key)
                return true;
        }
    }
    return false;
}

std::optional<DnssdResponder::Answer> DnssdResponder::answer(
    std::span<const std::byte> query, std::uint16_t from_port) const
{
    const Bytes bytes = as_bytes(query);
    // A question: the standard query's opcode, no response bit
    if (bytes.size() < 12 || bytes.size() > max_query || (u16(bytes, 2) & 0xf800U) != 0)
        return std::nullopt;
    const std::size_t count = u16(bytes, 4);
    if (count == 0 || count > max_questions)
        return std::nullopt;
    const bool legacy       = from_port != mdns_port_;
    const std::uint32_t ttl = legacy ? std::min(ttl_, legacy_ttl) : ttl_;
    const Wires w           = wires();
    const Records r         = make_records(
        w.service, w.instance, w.host, txt_, addresses_, addresses6_, port_, ttl, !legacy, allocator_);
    Vector<String> answers(allocator_);
    Vector<String> additional(allocator_);
    const auto add = [](Vector<String>& to, const String& record)
    {
        if (std::ranges::find(to, record) == to.end())
            to.push_back(record);
    };
    const auto add_extra = [&](bool srv, bool txt)
    {
        if (srv)
            add(additional, r.srv);
        if (txt)
            add(additional, r.txt);
        for (const String& a : r.a)
            add(additional, a);
        for (const String& a : r.aaaa)
            add(additional, a);
    };
    bool unicast          = legacy;
    std::size_t at        = 12;
    std::size_t first     = 0;
    std::size_t first_end = 0;
    for (std::size_t i = 0; i < count; ++i)
    {
        const Name name = read_name(bytes, at, allocator_);
        if (!name.ok || name.next + 4 > bytes.size())
            return std::nullopt;
        if (i == 0 && name.plain)
        {
            first     = at;
            first_end = name.next + 4;
        }
        const std::uint16_t type = u16(bytes, name.next);
        const std::uint16_t qcl  = u16(bytes, name.next + 2);
        const auto klass         = static_cast<std::uint16_t>(qcl & 0x7fffU);
        at                       = name.next + 4;
        if (klass != class_in && klass != type_any)
            continue;
        const std::size_t before = answers.size();
        if (name.key == w.service_key && (type == type_ptr || type == type_any))
        {
            add(answers, r.ptr);
            add_extra(true, true);
        }
        else if (name.key == lower_key(meta_service, allocator_) && (type == type_ptr || type == type_any))
        {
            const String data(w.service, allocator_);
            add(answers, rr(w.meta, type_ptr, false, ttl, data, allocator_));
        }
        else if (name.key == w.instance_key && (type == type_srv || type == type_txt || type == type_any))
        {
            if (type != type_txt)
                add(answers, r.srv);
            if (type != type_srv)
                add(answers, r.txt);
            add_extra(false, false);
        }
        else if (name.key == w.host_key && (type == type_a || type == type_aaaa || type == type_any))
        {
            if (type != type_aaaa)
            {
                for (const String& a : r.a)
                    add(answers, a);
            }
            if (type != type_a)
            {
                for (const String& a : r.aaaa)
                    add(answers, a);
            }
        }
        if (answers.size() > before && (qcl & flush_bit) != 0)
            unicast = true;
    }
    if (answers.empty())
        return std::nullopt;
    std::erase_if(additional,
        [&](const String& record) { return std::ranges::find(answers, record) != answers.end(); });
    // A legacy unicast answer repeats the ID and the question (RFC 6762 § 6.7)
    const bool echo = legacy && first_end != 0;
    String out = header(legacy ? u16(bytes, 0) : std::uint16_t { 0 }, 0x8400, echo ? 1 : 0, answers.size(), 0,
        additional.size(), allocator_);
    if (echo)
        out.append(reinterpret_cast<const char*>(bytes.data() + first), first_end - first);
    for (const String& record : answers)
        out.append(record);
    for (const String& record : additional)
        out.append(record);
    return Answer { std::move(out), unicast };
}

void DnssdResponder::rename(unsigned n)
{
    String suffix(" (", allocator_);
    suffix.append(std::to_string(n));
    suffix.push_back(')');
    String label = instance_label(name_, max_label - suffix.size(), allocator_);
    if (label.empty())
        label = "Lantern";
    label.append(suffix);
    instance_ = std::move(label);
}

Result<bool> DnssdResponder::serve_once(UdpSocket& socket, std::chrono::milliseconds timeout)
{
    std::array<std::byte, max_query + 1> buffer {};
    const auto got = socket.receive(buffer, timeout);
    if (!got)
        return std::unexpected(got.error());
    if (!*got || (*got)->size > max_query)
        return false;
    const Datagram& datagram = **got;
    // Only a host of the local network is heard (RFC 6762 § 2): a datagram from elsewhere is spoofed or
    // misrouted
    if (!is_local_address(datagram.address_view()))
        return false;
    const auto answered = answer(std::span<const std::byte>(buffer.data(), datagram.size), datagram.port);
    if (!answered)
        return false;
    // At most `max_answers_per_second` a second, on a window that starts with the first answer
    constexpr std::uint32_t max_answers_per_second = 50;
    const auto now                                 = std::chrono::steady_clock::now();
    if (window_answers_ == 0 || now - window_start_ >= std::chrono::seconds(1))
    {
        window_start_   = now;
        window_answers_ = 0;
    }
    if (window_answers_ >= max_answers_per_second)
        return false;
    ++window_answers_;
    const Result<void> sent = answered->unicast
        ? socket.send_to(datagram.address_view(), datagram.port, as_span(answered->message))
        : socket.send_to(socket.is_ipv6() ? group6_ : group_, mdns_port_, as_span(answered->message));
    if (!sent)
        return std::unexpected(sent.error());
    return true;
}

Result<void> DnssdResponder::claim(UdpSocket& socket, const ProbeOptions& options)
{
    using namespace std::chrono;
    std::array<std::byte, max_query + 1> buffer {};
    // Listens for `span`, true when a datagram holds a conflict
    const auto listen = [&](milliseconds span) -> Result<bool>
    {
        const auto end = steady_clock::now() + span;
        bool conflict  = false;
        for (;;)
        {
            const auto now = steady_clock::now();
            if (now >= end)
                return conflict;
            const auto got
                = socket.receive(buffer, std::max(milliseconds(1), duration_cast<milliseconds>(end - now)));
            if (!got)
                return std::unexpected(got.error());
            // A probe from a source outside the local network cannot claim the name: one host would force
            // every rename
            if (*got && (*got)->size <= max_query && is_local_address((*got)->address_view()))
                conflict = conflict || conflicts(std::span<const std::byte>(buffer.data(), (*got)->size));
        }
    };
    for (unsigned n = 1;; ++n)
    {
        bool conflict = false;
        // A first wait of a part of an interval keeps hosts that start together apart (§ 8.1)
        const auto jitter = milliseconds(static_cast<milliseconds::rep>(
            static_cast<std::uint64_t>(steady_clock::now().time_since_epoch().count())
            % static_cast<std::uint64_t>(options.interval.count() + 1)));
        auto waited       = listen(jitter);
        if (!waited)
            return std::unexpected(waited.error());
        conflict = *waited;
        for (int i = 0; i < 3 && !conflict; ++i)
        {
            const String message = probe();
            if (auto sent = socket.send_to(socket.is_ipv6() ? group6_ : group_, mdns_port_, as_span(message));
                !sent)
                return sent;
            auto heard = listen(options.interval);
            if (!heard)
                return std::unexpected(heard.error());
            conflict = *heard;
        }
        if (!conflict)
            return {};
        if (n > options.renames)
            return fail(Category::usage, "the instance's name is taken, and so are the names that follow");
        rename(n + 1);
    }
}

Result<void> DnssdResponder::announce(UdpSocket& socket)
{
    const String message = announcement(ttl_);
    if (auto sent = socket.send_to(socket.is_ipv6() ? group6_ : group_, mdns_port_, as_span(message)); !sent)
        return sent;
    // Twice, a second apart (§ 8.3), for a network that loses a datagram; questions are answered meanwhile
    const auto end = std::chrono::steady_clock::now() + std::chrono::seconds(1);
    for (;;)
    {
        const auto now = std::chrono::steady_clock::now();
        if (now >= end)
            break;
        const auto served
            = serve_once(socket, std::chrono::duration_cast<std::chrono::milliseconds>(end - now));
        if (!served)
            return std::unexpected(served.error());
    }
    return socket.send_to(socket.is_ipv6() ? group6_ : group_, mdns_port_, as_span(message));
}

Result<void> DnssdResponder::stop(UdpSocket& socket)
{
    const String message = goodbye();
    return socket.send_to(socket.is_ipv6() ? group6_ : group_, mdns_port_, as_span(message));
}

} // namespace lantern
