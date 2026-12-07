// The server's side of discovery (SPEC.md § 4.1, § 19.5): the datagram reply and the DNS-SD responder,
// read back by this library's own client.
#include <doctest.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <tuple>
#include <utility>
#include <vector>

#include <lantern/announce.hpp>
#include <lantern/lantern.hpp>

using namespace lantern;

namespace
{

using Raw    = std::vector<std::uint8_t>;
using Steady = std::chrono::steady_clock;

constexpr std::string_view uid = "6f1c2a8e-0000-4000-8000-000000000001";

std::span<const std::byte> bytes_of(std::string_view text)
{
    return std::as_bytes(std::span(text.data(), text.size()));
}

std::span<const std::byte> bytes_of(const Raw& data)
{
    return std::as_bytes(std::span(data.data(), data.size()));
}

Raw raw(const String& text)
{
    return Raw(text.begin(), text.end());
}

const std::array<std::string_view, 1> addresses { "192.168.1.20" };

Announced shelf()
{
    Announced announced;
    announced.uid        = uid;
    announced.name       = "Living room shelf";
    announced.base       = "/api/lantern";
    announced.https_port = 8443;
    return announced;
}

// A question of a name and a type, the class asked with the unicast bit when `unicast`.
Raw question(std::string_view dotted, std::uint16_t type, bool unicast = false, std::uint16_t id = 0x1234)
{
    Raw out { static_cast<std::uint8_t>(id >> 8), static_cast<std::uint8_t>(id & 0xffU), 0, 0, 0, 1, 0, 0, 0,
        0, 0, 0 };
    while (!dotted.empty())
    {
        const std::size_t dot    = dotted.find('.');
        const std::string_view l = dotted.substr(0, dot);
        out.push_back(static_cast<std::uint8_t>(l.size()));
        out.insert(out.end(), l.begin(), l.end());
        dotted = dot == std::string_view::npos ? std::string_view {} : dotted.substr(dot + 1);
    }
    out.push_back(0);
    out.push_back(static_cast<std::uint8_t>(type >> 8));
    out.push_back(static_cast<std::uint8_t>(type & 0xffU));
    out.push_back(unicast ? 0x80 : 0);
    out.push_back(1);
    return out;
}

std::uint16_t at16(const Raw& data, std::size_t at)
{
    return static_cast<std::uint16_t>((data[at] << 8) | data[at + 1]);
}

// A network of one: what is sent goes to `on_send`, what it queues in `inbox` is received.
struct Wire final : UdpSocket
{
    struct Sent
    {
        std::string address;
        std::uint16_t port;
        Raw bytes;
    };
    std::vector<Sent> sent;
    std::deque<std::pair<Raw, std::uint16_t>> inbox;
    std::string from = "192.168.1.20";
    std::function<void(Wire&, const Sent&)> on_send;
    bool v6          = false;
    bool refuse_send = false;

    [[nodiscard]] bool is_ipv6() const noexcept override { return v6; }

    Result<void> send_to(
        std::string_view address, std::uint16_t port, std::span<const std::byte> bytes) override
    {
        if (refuse_send)
            return fail(Category::transport, "no IPv6 on this host");
        Raw copy(bytes.size());
        std::ranges::transform(
            bytes, copy.begin(), [](std::byte b) { return std::to_integer<std::uint8_t>(b); });
        sent.push_back({ std::string(address), port, copy });
        if (on_send)
            on_send(*this, sent.back());
        return {};
    }

    Result<std::optional<Datagram>> receive(
        std::span<std::byte> buffer, std::chrono::milliseconds timeout) override
    {
        if (inbox.empty())
        {
            std::this_thread::sleep_for(std::min(timeout, std::chrono::milliseconds(2)));
            return std::optional<Datagram> {};
        }
        auto [bytes, port] = inbox.front();
        inbox.pop_front();
        Datagram datagram;
        datagram.size = std::min(bytes.size(), buffer.size());
        for (std::size_t i = 0; i < datagram.size; ++i)
            buffer[i] = static_cast<std::byte>(bytes[i]);
        std::ranges::copy(from, datagram.address.begin());
        datagram.address_size = from.size();
        datagram.port         = port;
        return std::optional<Datagram>(datagram);
    }
};

struct Found final : DiscoveryHandler
{
    struct Server
    {
        std::string address, origin, uid, name, base;
        std::uint64_t port;
    };
    struct Peer
    {
        std::string name, base;
        bool tls;
        std::vector<std::string> servers;
        std::uint16_t port;
    };
    std::vector<Server> servers;
    std::vector<Peer> peers;

    bool on_server(const DiscoveredServer& server) override
    {
        servers.push_back(
            { std::string(server.address), std::string(server.origin), std::string(server.reply->uid),
                std::string(server.reply->name), std::string(server.reply->base), server.reply->port });
        return true;
    }
    bool on_peer(const DiscoveredPeer& peer) override
    {
        peers.push_back({ std::string(peer.reply->name), std::string(peer.reply->base), peer.reply->tls,
            std::vector<std::string>(peer.reply->servers.begin(), peer.reply->servers.end()),
            peer.endpoint.port });
        return true;
    }
};

// The client's browse, with the responder as the network: a question comes to it from a port that is not
// 5353.
Found browse(const DnssdResponder& responder, bool peers)
{
    Wire wire;
    wire.on_send = [&](Wire& self, const Wire::Sent& sent)
    {
        const auto answered = responder.answer(bytes_of(sent.bytes), 40000);
        if (answered)
            self.inbox.emplace_back(raw(answered->message), 5353);
    };
    DnssdOptions options;
    options.peers = peers;
    options.wait  = std::chrono::milliseconds(150);
    Found found;
    REQUIRE(browse_dnssd(wire, options, found));
    return found;
}

} // namespace

TEST_CASE("announce: local addresses, of both families")
{
    for (const std::string_view local :
        { "10.0.0.1", "127.0.0.1", "172.16.0.1", "172.31.255.255", "192.168.1.20", "169.254.3.4",
            "100.64.0.1", "::1", "fd12:3456::1", "fe80::1", "febf::1", "::ffff:192.168.1.5" })
        CHECK_MESSAGE(is_local_address(local), local);
    for (const std::string_view global : { "8.8.8.8", "172.32.0.1", "172.15.0.1", "100.128.0.1",
             "192.169.1.1", "2001:db8::1", "::ffff:8.8.8.8", "fec0::1", "", "not an address", "192.168.1",
             "192.168.1.256", "192.168.01.1", "fd" })
        CHECK_MESSAGE(!is_local_address(global), global);
}

TEST_CASE("discovery responder: the reply is the one the client reads")
{
    DiscoveryResponder responder(shelf());
    const auto reply = responder.reply(bytes_of(discovery_request()), "192.168.1.30");
    REQUIRE(reply);
    const auto read = read_discovery_datagram(bytes_of(std::string_view(*reply)));
    REQUIRE(read);
    REQUIRE(*read);
    CHECK((*read)->uid == uid);
    CHECK((*read)->name == "Living room shelf");
    CHECK((*read)->port == 8443);
    CHECK((*read)->base == "/api/lantern");
    REQUIRE((*read)->versions.size() == 1);
    CHECK((*read)->versions[0] == 1);
    // The request that asks the peers too is answered by a server all the same
    CHECK(DiscoveryResponder(shelf()).reply(bytes_of(discovery_request(true)), "10.0.0.2"));
}

TEST_CASE(
    "discovery responder: a name with quotes and control characters stays valid JSON, a long one is cut")
{
    Announced announced = shelf();
    const std::string tricky("A \"quoted\" \\ shelf\n\x01 end");
    announced.name = tricky;
    DiscoveryResponder responder(announced);
    const auto reply = responder.reply(bytes_of(discovery_request()), "192.168.1.30");
    REQUIRE(reply);
    const auto read = read_discovery_datagram(bytes_of(std::string_view(*reply)));
    REQUIRE(read);
    REQUIRE(*read);
    CHECK(std::string_view((*read)->name) == tricky);

    // 512 bytes at most, and never inside a sequence: 300 two-byte characters are cut at 512 bytes
    std::string long_name;
    for (int i = 0; i < 300; ++i)
        long_name += "\xc3\xa9";
    announced.name = long_name;
    const auto cut = DiscoveryResponder(announced).reply(bytes_of(discovery_request()), "192.168.1.30");
    REQUIRE(cut);
    const auto cut_read = read_discovery_datagram(bytes_of(std::string_view(*cut)));
    REQUIRE(cut_read);
    REQUIRE(*cut_read);
    CHECK((*cut_read)->name.size() == 512);

    // A name whose escapes do not fit the datagram gets no reply, rather than a cut one
    const std::string controls(512, '\x01');
    announced.name = controls;
    CHECK_FALSE(DiscoveryResponder(announced).reply(bytes_of(discovery_request()), "192.168.1.30"));
}

TEST_CASE("discovery responder: stays silent to what it cannot or must not answer (L-4.1-2)")
{
    DiscoveryResponder responder(shelf());
    const auto ask = [&](std::string_view datagram, std::string_view from)
    { return responder.reply(bytes_of(datagram), from).has_value(); };
    CHECK(ask(R"({"schema":1,"lantern":"discover"})", "192.168.1.30"));
    CHECK(ask(R"({"lantern":"discover","extra":{"a":[1,2]},"schema":1})", "192.168.1.31"));
    CHECK_FALSE(ask(R"({"schema":1,"lantern":"discover"})", "8.8.8.8")); // a global address
    CHECK_FALSE(ask(R"({"schema":1,"lantern":"discover"})", "not an address"));
    CHECK_FALSE(ask(R"({"schema":2,"lantern":"discover"})", "192.168.1.32")); // a newer schema
    CHECK_FALSE(ask(R"({"schema":1,"lantern":"server"})", "192.168.1.32"));
    CHECK_FALSE(ask(R"({"lantern":"discover"})", "192.168.1.32"));
    CHECK_FALSE(ask(R"({"schema":"1","lantern":"discover"})", "192.168.1.32"));
    CHECK_FALSE(ask("[]", "192.168.1.32"));
    CHECK_FALSE(ask("", "192.168.1.32"));
    CHECK_FALSE(ask("not json", "192.168.1.32"));
    CHECK_FALSE(ask(R"({"schema":1,"lantern":"discover"} trailing)", "192.168.1.32"));
    const std::string padded = R"({"schema":1,"lantern":"discover","pad":")" + std::string(1200, 'x') + "\"}";
    CHECK_FALSE(ask(padded, "192.168.1.32")); // above 1200 bytes
    // What was refused did not count against the address
    CHECK(ask(R"({"schema":1,"lantern":"discover"})", "192.168.1.32"));
}

TEST_CASE("discovery responder: five answers a second for an address (L-4.1-3)")
{
    DiscoveryResponder responder(shelf());
    const auto start = Steady::now();
    const auto ask   = [&](std::string_view from, Steady::duration after)
    { return responder.reply(bytes_of(discovery_request()), from, start + after).has_value(); };
    for (int i = 0; i < 5; ++i)
        CHECK(ask("192.168.1.30", std::chrono::milliseconds(i * 100)));
    CHECK_FALSE(ask("192.168.1.30", std::chrono::milliseconds(500)));
    CHECK_FALSE(ask("192.168.1.30", std::chrono::milliseconds(999)));
    // Another address has its own five
    CHECK(ask("192.168.1.31", std::chrono::milliseconds(500)));
    // The first has one back when its first hit is a second old, and the others as theirs expire
    CHECK(ask("192.168.1.30", std::chrono::milliseconds(1001)));
    CHECK_FALSE(ask("192.168.1.30", std::chrono::milliseconds(1002)));
    CHECK(ask("192.168.1.30", std::chrono::milliseconds(1101)));
}

TEST_CASE("discovery responder: it does not remember more addresses than it can keep")
{
    DiscoveryResponder responder(shelf());
    const auto start     = Steady::now();
    std::size_t answered = 0;
    for (int i = 0; i < 2000; ++i)
    {
        const std::string from = "10." + std::to_string(i / 256) + "." + std::to_string(i % 256) + ".1";
        if (responder.reply(bytes_of(discovery_request()), from, start))
            ++answered;
    }
    CHECK(answered == 1024); // the others are refused while the 1024 are still counting
    // A second later what was kept has expired, and new addresses are served again
    CHECK(responder.reply(bytes_of(discovery_request()), "10.9.9.9", start + std::chrono::seconds(2)));
}

TEST_CASE("discovery responder: serve_once answers the source of the datagram")
{
    DiscoveryResponder responder(shelf());
    Wire wire;
    wire.from = "192.168.1.30";
    const std::string request(discovery_request());
    wire.inbox.emplace_back(Raw(request.begin(), request.end()), 51000);
    const auto served = responder.serve_once(wire, std::chrono::milliseconds(10));
    REQUIRE(served);
    CHECK(*served);
    REQUIRE(wire.sent.size() == 1);
    CHECK(wire.sent[0].address == "192.168.1.30");
    CHECK(wire.sent[0].port == 51000);
    const auto none = responder.serve_once(wire, std::chrono::milliseconds(2));
    REQUIRE(none);
    CHECK_FALSE(*none);
    // The client's own discover() finds it
    Wire network;
    network.on_send = [&](Wire& self, const Wire::Sent& sent)
    {
        const auto reply = responder.reply(bytes_of(sent.bytes), "192.168.1.20", Steady::now());
        if (reply)
            self.inbox.emplace_back(raw(*reply), 47115);
    };
    Found found;
    DiscoveryOptions options;
    options.address = "192.168.1.255";
    options.wait    = std::chrono::milliseconds(60);
    REQUIRE(discover(network, options, found));
    REQUIRE(found.servers.size() == 1);
    CHECK(found.servers[0].origin == "https://192.168.1.20:8443");
}

TEST_CASE("dnssd responder: a server is found by the client's browse, with its address, port and path")
{
    auto responder = DnssdResponder::for_server(shelf(), addresses, "shelf");
    REQUIRE(responder);
    const Found found = browse(*responder, false);
    REQUIRE(found.servers.size() == 1);
    CHECK(found.servers[0].uid == uid);
    CHECK(found.servers[0].name == "Living room shelf");
    CHECK(found.servers[0].base == "/api/lantern");
    CHECK(found.servers[0].port == 8443);
    CHECK(found.servers[0].address == "192.168.1.20");
    CHECK(found.servers[0].origin == "https://192.168.1.20:8443");
    CHECK(found.peers.empty());
    // Its service is not the peers'
    CHECK(browse(*responder, true).peers.empty());
}

TEST_CASE("dnssd responder: a peer is found by the client's browse of _lantern-peer._tcp")
{
    const std::array<std::string_view, 2> servers { uid, "6f1c2a8e-0000-4000-8000-000000000002" };
    auto responder
        = DnssdResponder::for_peer("Hall console", servers, "/mirror", true, 9443, addresses, "hall");
    REQUIRE(responder);
    const Found found = browse(*responder, true);
    REQUIRE(found.peers.size() == 1);
    CHECK(found.peers[0].name == "Hall console");
    CHECK(found.peers[0].base == "/mirror");
    CHECK(found.peers[0].tls);
    CHECK(found.peers[0].port == 9443);
    CHECK(found.peers[0].servers == std::vector<std::string>(servers.begin(), servers.end()));
    CHECK(browse(*responder, false).servers.empty());
}

TEST_CASE("dnssd responder: the announcement and the goodbye are what a listening client reads")
{
    auto responder = DnssdResponder::for_server(shelf(), addresses, "shelf");
    REQUIRE(responder);
    const auto listen = [&](const String& message)
    {
        Wire wire;
        wire.inbox.emplace_back(raw(message), 5353);
        DnssdOptions options;
        options.wait = std::chrono::milliseconds(60);
        Found found;
        REQUIRE(browse_dnssd(wire, options, found));
        return found;
    };
    const Found announced = listen(responder->announcement(120));
    REQUIRE(announced.servers.size() == 1);
    CHECK(announced.servers[0].origin == "https://192.168.1.20:8443");
    // The announcement is a response with the authoritative bit, no question, ID 0
    const Raw message = raw(responder->announcement(120));
    CHECK(at16(message, 0) == 0);
    CHECK(at16(message, 2) == 0x8400);
    CHECK(at16(message, 4) == 0);
    CHECK(at16(message, 6) == 4); // PTR, SRV, TXT, A
    // Goodbye: the same records with a TTL of 0 (§ 10.1), which the client takes as the instance gone
    CHECK(listen(responder->goodbye()).servers.empty());
    CHECK(responder->goodbye().size() == message.size());
}

TEST_CASE("dnssd responder: what a question gets (RFC 6762 § 5.4, § 6.7)")
{
    auto made = DnssdResponder::for_server(shelf(), addresses, "shelf");
    REQUIRE(made);
    const DnssdResponder& responder = *made;
    const auto ask
        = [&](const Raw& query, std::uint16_t from) { return responder.answer(bytes_of(query), from); };

    // A question on the group, from port 5353: answered on the group, ID 0, no question
    const auto multicast = ask(question("_lantern._tcp.local", 12), 5353);
    REQUIRE(multicast);
    CHECK_FALSE(multicast->unicast);
    const Raw m = raw(multicast->message);
    CHECK(at16(m, 0) == 0);
    CHECK(at16(m, 2) == 0x8400);
    CHECK(at16(m, 4) == 0);
    CHECK(at16(m, 6) == 1); // the PTR
    CHECK(at16(m, 10) == 3); // SRV, TXT and the address, as additional records

    // The same with the unicast bit: answered to the sender
    const auto asked_unicast = ask(question("_lantern._tcp.local", 12, true), 5353);
    REQUIRE(asked_unicast);
    CHECK(asked_unicast->unicast);

    // From a port that is not 5353 (a one-shot query): unicast, the ID and the question repeated, a TTL of 10
    // at most
    const Raw legacy_query = question("_lantern._tcp.local", 12, false, 0xabcd);
    const auto legacy      = ask(legacy_query, 40000);
    REQUIRE(legacy);
    CHECK(legacy->unicast);
    const Raw l = raw(legacy->message);
    CHECK(at16(l, 0) == 0xabcd);
    CHECK(at16(l, 4) == 1);
    CHECK(std::equal(legacy_query.begin() + 12, legacy_query.end(), l.begin() + 12));
    // The PTR's TTL, after the question, the owner (a pointer is not used: the name again), type, class
    const std::size_t after_question = 12 + (legacy_query.size() - 12);
    const std::size_t owner_size     = legacy_query.size() - 12 - 4;
    const std::size_t ttl_at         = after_question + owner_size + 4;
    CHECK(at16(l, ttl_at) == 0);
    CHECK(at16(l, ttl_at + 2) == 10);
    // No cache-flush bit in a legacy answer: the class of the first record is 1
    CHECK(at16(l, after_question + owner_size + 2) == 1);

    // The instance's own records, and the host's address
    const std::string instance = "Living room shelf._lantern._tcp.local";
    for (const std::uint16_t type : { std::uint16_t { 33 }, std::uint16_t { 16 }, std::uint16_t { 255 } })
    {
        const auto got = ask(question(instance, type), 5353);
        REQUIRE(got);
        CHECK(at16(raw(got->message), 6) == (type == 255 ? 2 : 1));
    }
    const auto address = ask(question("shelf.local", 1), 5353);
    REQUIRE(address);
    CHECK(at16(raw(address->message), 6) == 1);
    const auto any_host = ask(question("SHELF.local", 255), 5353); // case is not significant
    REQUIRE(any_host);

    // The service enumeration (RFC 6763 § 9)
    const auto meta = ask(question("_services._dns-sd._udp.local", 12), 5353);
    REQUIRE(meta);
    CHECK(at16(raw(meta->message), 6) == 1);

    // What it holds nothing for gets no answer: other names and types, other classes, responses, a cut
    // message
    CHECK_FALSE(ask(question("_other._tcp.local", 12), 5353));
    CHECK_FALSE(ask(question("_lantern._tcp.local", 16), 5353)); // a TXT of the service itself
    CHECK_FALSE(ask(question("shelf.local", 28), 5353)); // no AAAA: IPv4 only
    CHECK_FALSE(ask(question("other.local", 1), 5353));
    Raw other_class    = question("_lantern._tcp.local", 12);
    other_class.back() = 3;
    CHECK_FALSE(ask(other_class, 5353));
    Raw response = question("_lantern._tcp.local", 12);
    response[2]  = 0x84;
    CHECK_FALSE(ask(response, 5353));
    Raw cut = question("_lantern._tcp.local", 12);
    cut.resize(cut.size() - 6);
    CHECK_FALSE(ask(cut, 5353));
    CHECK_FALSE(ask(Raw {}, 5353));
    Raw loop { 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 12, 0, 12, 0, 1 }; // a pointer to itself
    CHECK_FALSE(ask(loop, 5353));
    Raw no_questions = question("_lantern._tcp.local", 12);
    no_questions[5]  = 0;
    CHECK_FALSE(ask(no_questions, 5353));
}

TEST_CASE("dnssd responder: a question with several parts is answered once for each record")
{
    auto made = DnssdResponder::for_server(shelf(), addresses, "shelf");
    REQUIRE(made);
    Raw query = question("_lantern._tcp.local", 12);
    // A second question, the host's address, with its name as a pointer to nothing earlier (a plain name
    // here)
    const Raw second = question("shelf.local", 1);
    query[5]         = 2;
    query.insert(query.end(), second.begin() + 12, second.end());
    const auto got = made->answer(bytes_of(query), 5353);
    REQUIRE(got);
    const Raw message = raw(got->message);
    CHECK(at16(message, 6) == 2); // the PTR and the A
    CHECK(at16(message, 10) == 2); // SRV and TXT: the A is an answer already, not repeated
}

TEST_CASE("dnssd responder: what it refuses to advertise")
{
    const auto make = [](auto&& change)
    {
        DnssdAdvertisement advertisement;
        advertisement.instance  = "Shelf";
        advertisement.addresses = addresses;
        change(advertisement);
        return DnssdResponder::create(advertisement).has_value();
    };
    CHECK(make([](DnssdAdvertisement&) {}));
    CHECK_FALSE(make([](DnssdAdvertisement& a) { a.service = "_http._tcp.local"; }));
    CHECK_FALSE(make([](DnssdAdvertisement& a) { a.port = 0; }));
    CHECK_FALSE(make([](DnssdAdvertisement& a) { a.addresses = {}; }));
    const std::array<std::string_view, 1> bad { "192.168.1" };
    CHECK_FALSE(make([&](DnssdAdvertisement& a) { a.addresses = bad; }));
    // An IPv6 address is an AAAA record, a zone dropped; what is not one is refused
    const std::array<std::string_view, 1> v6 { "fe80::1%eth0" };
    CHECK(make([&](DnssdAdvertisement& a) { a.addresses = v6; }));
    for (const std::string_view not_an_address : { "fe80::1::2", "12345::1", ":::", "1:2:3:4:5:6:7:8:9",
             "1:2:3:4:5:6:7", "fe80:", "::1.2.3", "g::1", "" })
    {
        const std::array<std::string_view, 1> one { not_an_address };
        CHECK_FALSE(make([&](DnssdAdvertisement& a) { a.addresses = one; }));
    }
    for (const std::string_view an_address : { "::", "::1", "fd00::5", "1:2:3:4:5:6:7:8",
             "1:2:3:4:5:6:1.2.3.4", "::ffff:192.168.1.1", "2001:db8::" })
    {
        const std::array<std::string_view, 1> one { an_address };
        CHECK_MESSAGE(make([&](DnssdAdvertisement& a) { a.addresses = one; }), an_address);
    }
    const std::array<std::string_view, 9> many { "10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.5",
        "10.0.0.6", "10.0.0.7", "10.0.0.8", "10.0.0.9" };
    CHECK_FALSE(make([&](DnssdAdvertisement& a) { a.addresses = many; }));
    const std::string long_pair(256, 'x');
    const std::array<std::string_view, 1> too_long { long_pair };
    CHECK_FALSE(make([&](DnssdAdvertisement& a) { a.txt = too_long; }));
    const std::array<std::string_view, 1> empty_pair { "" };
    CHECK_FALSE(make([&](DnssdAdvertisement& a) { a.txt = empty_pair; }));
    const std::string pair(250, 'y');
    const std::array<std::string_view, 4> big { pair, pair, pair, pair };
    CHECK_FALSE(make([&](DnssdAdvertisement& a) { a.txt = big; }));
}

TEST_CASE("dnssd responder: the instance and host labels are made safe")
{
    Announced announced = shelf();
    announced.name      = "Sh\xc3\xa9lf: the \"best\" one.";
    auto made           = DnssdResponder::for_server(announced, addresses, "my.device_name");
    REQUIRE(made);
    CHECK(made->instance() == "Sh\xc3\xa9lf- the -best- one-");
    // The host label has no dot: the name asked is the label with `.local`
    CHECK(made->answer(bytes_of(question("my-device-name.local", 1)), 5353));
    // A name with nothing usable, and one too long to be a label
    announced.name = "   ";
    CHECK(DnssdResponder::for_server(announced, addresses)->instance() == "Lantern");
    const std::string hundred(100, 'a');
    announced.name = hundred;
    CHECK(DnssdResponder::for_server(announced, addresses)->instance().size() == 63);
    // Cut before a UTF-8 sequence is, not inside it
    std::string accents;
    for (int i = 0; i < 40; ++i)
        accents += "\xc3\xa9";
    announced.name      = accents;
    const auto accented = DnssdResponder::for_server(announced, addresses);
    REQUIRE(accented);
    const std::string_view label = accented->instance();
    CHECK(label.size() == 62); // 31 whole characters
    CHECK((static_cast<unsigned char>(label.back()) & 0xc0U) == 0x80U);
}

TEST_CASE("dnssd responder: a name another holds is not taken (RFC 6762 § 8.1, § 9)")
{
    auto ours = DnssdResponder::for_server(shelf(), addresses, "shelf");
    REQUIRE(ours);
    const std::array<std::string_view, 1> other_address { "192.168.1.99" };
    Announced rival  = shelf();
    rival.https_port = 9443; // the same name, another server
    auto theirs      = DnssdResponder::for_server(rival, other_address, "rival");
    REQUIRE(theirs);
    CHECK(ours->conflicts(bytes_of(theirs->announcement(120))));
    // The same records are the same holder: no conflict
    auto twin = DnssdResponder::for_server(shelf(), addresses, "shelf");
    REQUIRE(twin);
    CHECK_FALSE(ours->conflicts(bytes_of(twin->announcement(120))));
    // A question is no answer, and a cut one no conflict
    CHECK_FALSE(ours->conflicts(bytes_of(ours->probe())));
    const Raw announcement = raw(theirs->announcement(120));
    CHECK_FALSE(ours->conflicts(bytes_of(Raw(announcement.begin(), announcement.begin() + 30))));
    // Another instance name is not ours to defend
    rival.name = "Kitchen shelf";
    CHECK_FALSE(ours->conflicts(
        bytes_of(DnssdResponder::for_server(rival, other_address, "rival")->announcement(120))));

    // The probe is a question for the instance's name with the records proposed (§ 8.1)
    const Raw probe = raw(ours->probe());
    CHECK(at16(probe, 2) == 0);
    CHECK(at16(probe, 4) == 1);
    CHECK(at16(probe, 8) == 2);
    // A prober's question is answered by the holder of the name, who defends it
    const auto defended = ours->answer(bytes_of(theirs->probe()), 5353);
    REQUIRE(defended);
    CHECK(defended->unicast); // the probe asks for a unicast answer (QU)
}

TEST_CASE("dnssd responder: claim keeps a free name, and renames a taken one")
{
    ProbeOptions quick;
    quick.interval = std::chrono::milliseconds(5);

    auto free_name = DnssdResponder::for_server(shelf(), addresses, "shelf");
    REQUIRE(free_name);
    Wire quiet;
    REQUIRE(free_name->claim(quiet, quick));
    CHECK(free_name->instance() == "Living room shelf");
    REQUIRE(quiet.sent.size() == 3); // three probes, to the group
    for (const Wire::Sent& sent : quiet.sent)
    {
        CHECK(sent.address == "224.0.0.251");
        CHECK(sent.port == 5353);
    }

    // Another server holds the name, and the one after it too
    const std::array<std::string_view, 1> other_address { "192.168.1.99" };
    // What a rival that holds `label` (the name, or `Name (n)`) announces
    const auto holder = [&](std::string_view label)
    {
        Announced rival  = shelf();
        rival.https_port = 9443;
        auto made_rival  = DnssdResponder::for_server(rival, other_address, "rival");
        REQUIRE(made_rival);
        const std::size_t paren = label.find(" (");
        if (paren != std::string_view::npos)
            made_rival->rename(static_cast<unsigned>(std::stoi(std::string(label.substr(paren + 2)))));
        return raw(made_rival->announcement(120));
    };
    auto taking = DnssdResponder::for_server(shelf(), addresses, "shelf");
    REQUIRE(taking);
    Wire busy;
    busy.on_send = [&](Wire& self, const Wire::Sent& sent)
    {
        // The holders of the first two names answer a probe for them
        if (sent.bytes == raw(taking->probe()) && taking->instance() != "Living room shelf (3)")
            self.inbox.emplace_back(holder(taking->instance()), 5353);
    };
    REQUIRE(taking->claim(busy, quick));
    CHECK(taking->instance() == "Living room shelf (3)");
    // It was found under that name
    const Found found = browse(*taking, false);
    REQUIRE(found.servers.size() == 1);
    CHECK(found.servers[0].name == "Living room shelf (3)");

    // A host outside the local network cannot take the name by answering every probe
    auto spoofed = DnssdResponder::for_server(shelf(), addresses, "shelf");
    REQUIRE(spoofed);
    Wire stranger;
    stranger.from    = "8.8.8.8";
    stranger.on_send = [&](Wire& self, const Wire::Sent&)
    {
        Announced rival  = shelf();
        rival.https_port = 9443;
        auto made_rival  = DnssdResponder::for_server(rival, other_address, "rival");
        self.inbox.emplace_back(raw(made_rival->announcement(120)), 5353);
    };
    REQUIRE(spoofed->claim(stranger, quick));
    CHECK(spoofed->instance() == "Living room shelf");

    // A name that is always taken ends in an error, not a loop
    auto doomed = DnssdResponder::for_server(shelf(), addresses, "shelf");
    REQUIRE(doomed);
    Wire hostile;
    hostile.on_send = [&](Wire& self, const Wire::Sent&)
    {
        Announced rival            = shelf();
        rival.https_port           = 9443;
        auto made_rival            = DnssdResponder::for_server(rival, other_address, "rival");
        const std::string_view now = doomed->instance();
        const std::size_t paren    = now.find(" (");
        if (paren != std::string_view::npos)
            made_rival->rename(static_cast<unsigned>(std::stoi(std::string(now.substr(paren + 2)))));
        self.inbox.emplace_back(raw(made_rival->announcement(120)), 5353);
    };
    ProbeOptions few = quick;
    few.renames      = 2;
    CHECK_FALSE(doomed->claim(hostile, few));
    CHECK(doomed->instance() == "Living room shelf (3)");
}

TEST_CASE("dnssd responder: a rename keeps the number inside the label")
{
    Announced announced = shelf();
    const std::string name(70, 'n');
    announced.name = name;
    auto made      = DnssdResponder::for_server(announced, addresses);
    REQUIRE(made);
    made->rename(12);
    CHECK(made->instance().size() == 63);
    CHECK(made->instance().ends_with(" (12)"));
}

TEST_CASE("dnssd responder: announce says it twice, serve_once answers between, stop says goodbye")
{
    auto made = DnssdResponder::for_server(shelf(), addresses, "shelf");
    REQUIRE(made);
    Wire wire;
    // A one-shot question arrives while it announces
    wire.inbox.emplace_back(question("_lantern._tcp.local", 12), 40000);
    const auto before = Steady::now();
    REQUIRE(made->announce(wire));
    CHECK(Steady::now() - before >= std::chrono::milliseconds(900));
    REQUIRE(wire.sent.size() == 3);
    CHECK(wire.sent[0].address == "224.0.0.251");
    CHECK(wire.sent[0].bytes == raw(made->announcement(120)));
    CHECK(wire.sent[1].address == "192.168.1.20"); // the legacy answer, to its sender
    CHECK(wire.sent[1].port == 40000);
    CHECK(wire.sent[2].bytes == raw(made->announcement(120)));
    REQUIRE(made->stop(wire));
    CHECK(wire.sent.back().bytes == raw(made->goodbye()));
    CHECK(wire.sent.back().address == "224.0.0.251");

    // A legacy question from a global address is not answered
    Wire far;
    far.from = "8.8.8.8";
    far.inbox.emplace_back(question("_lantern._tcp.local", 12), 40000);
    const auto served = made->serve_once(far, std::chrono::milliseconds(10));
    REQUIRE(served);
    CHECK_FALSE(*served);
    CHECK(far.sent.empty());
    // A question on the group from a global address is not answered either, nor a probe from there heard
    Wire far_group;
    far_group.from = "8.8.8.8";
    far_group.inbox.emplace_back(question("_lantern._tcp.local", 12), 5353);
    const auto ignored = made->serve_once(far_group, std::chrono::milliseconds(10));
    REQUIRE(ignored);
    CHECK_FALSE(*ignored);
    CHECK(far_group.sent.empty());
    // A question on the group is answered on the group
    Wire group;
    group.inbox.emplace_back(question("_lantern._tcp.local", 12), 5353);
    const auto answered = made->serve_once(group, std::chrono::milliseconds(10));
    REQUIRE(answered);
    CHECK(*answered);
    REQUIRE(group.sent.size() == 1);
    CHECK(group.sent[0].address == "224.0.0.251");
    CHECK(group.sent[0].port == 5353);
}

TEST_CASE("dnssd responder: hostile questions and answers are dropped, never crash")
{
    auto made = DnssdResponder::for_server(shelf(), addresses, "shelf");
    REQUIRE(made);
    const std::vector<Raw> seeds {
        question("_lantern._tcp.local", 12),
        question("Living room shelf._lantern._tcp.local", 255, true),
        raw(made->announcement(120)),
        raw(made->probe()),
    };
    std::uint32_t state = 12345;
    const auto next     = [&]
    {
        state = state * 1664525U + 1013904223U;
        return state >> 8U;
    };
    for (int round = 0; round < 3000; ++round)
    {
        Raw mutated = seeds[next() % seeds.size()];
        for (unsigned flips = next() % 4; flips > 0 && !mutated.empty(); --flips)
            mutated[next() % mutated.size()] = static_cast<std::uint8_t>(next());
        if (next() % 3 == 0 && !mutated.empty())
            mutated.resize(next() % mutated.size());
        (void)made->answer(bytes_of(mutated), (next() % 2) != 0 ? 5353 : 40000);
        (void)made->conflicts(bytes_of(mutated));
    }
    // And the datagram reply, with bytes of any kind
    DiscoveryResponder responder(shelf());
    for (int round = 0; round < 2000; ++round)
    {
        Raw junk(next() % 64);
        for (std::uint8_t& byte : junk)
            byte = static_cast<std::uint8_t>(next());
        CHECK_FALSE(responder.reply(bytes_of(junk), "192.168.1.30"));
    }
}

// IPv6 (X1): AAAA records beside the A ones, and the group of the socket's family

namespace
{

const std::array<std::string_view, 3> dual { "192.168.1.20", "fe80::1%eth0", "fd00::5" };
const std::array<std::string_view, 1> v6_only { "fd00::5" };

// What the host says for `type`: how many records of that type, and the 16 bytes of the first AAAA
std::size_t answers_of(const DnssdResponder& responder, std::uint16_t type)
{
    const auto answered = responder.answer(bytes_of(question("shelf.local", type)), 5353);
    return answered ? at16(raw(answered->message), 6) : 0;
}

} // namespace

TEST_CASE("dnssd responder: AAAA records go beside the A ones, in the announcement and in the answers")
{
    auto made = DnssdResponder::for_server(shelf(), dual, "shelf");
    REQUIRE(made);
    const Raw announcement = raw(made->announcement(120));
    CHECK(at16(announcement, 6) == 3 + 3); // PTR, SRV, TXT, one A and two AAAA
    CHECK(answers_of(*made, 1) == 1);
    CHECK(answers_of(*made, 28) == 2);
    CHECK(answers_of(*made, 255) == 3);
    // The AAAA's 16 bytes, the zone not written
    const auto aaaa = made->answer(bytes_of(question("shelf.local", 28)), 5353);
    REQUIRE(aaaa);
    const Raw m = raw(aaaa->message);
    // Each record is the name (13 bytes), 10 of header and the 16
    const Raw first(m.end() - 39 - 16, m.end() - 39);
    CHECK(first == Raw { 0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 });
    const Raw second(m.end() - 16, m.end());
    CHECK(second == Raw { 0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5 });
    // The PTR's additional records have them too
    const auto ptr = made->answer(bytes_of(question("_lantern._tcp.local", 12)), 5353);
    REQUIRE(ptr);
    CHECK(at16(raw(ptr->message), 10) == 2 + 3);
    // A host with one family says nothing of the other (no NSEC)
    auto v4_host = DnssdResponder::for_server(shelf(), addresses, "shelf");
    CHECK(answers_of(*v4_host, 28) == 0);
    auto v6_host = DnssdResponder::for_server(shelf(), v6_only, "shelf");
    CHECK(answers_of(*v6_host, 1) == 0);
    CHECK(answers_of(*v6_host, 28) == 1);
}

TEST_CASE("dnssd responder: an IPv6 socket is written to ff02::fb, an IPv4 one to 224.0.0.251")
{
    auto made = DnssdResponder::for_server(shelf(), dual, "shelf");
    REQUIRE(made);
    Wire v4;
    Wire v6;
    v6.v6 = true;
    REQUIRE(made->stop(v4));
    REQUIRE(made->stop(v6));
    CHECK(v4.sent[0].address == "224.0.0.251");
    CHECK(v6.sent[0].address == "ff02::fb");
    CHECK(v6.sent[0].port == 5353);
    // The announcement is the same on both
    CHECK(v4.sent[0].bytes == v6.sent[0].bytes);
    // A question on the IPv6 group is answered there, and a legacy one is answered to its sender, a zone kept
    v6.from = "fe80::2%eth0";
    v6.inbox.emplace_back(question("shelf.local", 28, false), 40000);
    REQUIRE(made->serve_once(v6, std::chrono::milliseconds(10)).value());
    CHECK(v6.sent.back().address == "fe80::2%eth0");
    CHECK(v6.sent.back().port == 40000);
    v6.from = "2001:db8::2";
    v6.inbox.emplace_back(question("shelf.local", 28, false), 40000);
    CHECK_FALSE(made->serve_once(v6, std::chrono::milliseconds(10)).value());
    v6.from = "fe80::2%eth0";
    v6.inbox.emplace_back(question("shelf.local", 28, false), 5353);
    REQUIRE(made->serve_once(v6, std::chrono::milliseconds(10)).value());
    CHECK(v6.sent.back().address == "ff02::fb");
    // claim() and announce() use it as well
    Wire probing;
    probing.v6 = true;
    REQUIRE(made->claim(probing, ProbeOptions { std::chrono::milliseconds(1), 2 }));
    for (const auto& sent : probing.sent)
        CHECK(sent.address == "ff02::fb");
}

TEST_CASE("local addresses: a zone is not part of the address")
{
    CHECK(is_local_address("fe80::1%eth0"));
    CHECK(is_local_address("fd00::5%2"));
    CHECK_FALSE(is_local_address("2001:db8::1%eth0"));
    CHECK_FALSE(is_local_address("%eth0"));
}

namespace
{

// A responder as the network of one family: an IPv6 wire carries the answers of the group `ff02::fb`
Found browse_on(const DnssdResponder& responder, const DnssdOptions& base, const std::string& from, bool v6)
{
    Wire wire;
    wire.v6      = v6;
    wire.from    = from;
    wire.on_send = [&](Wire& self, const Wire::Sent& sent)
    {
        const auto answered = responder.answer(bytes_of(sent.bytes), 40000);
        if (answered)
            self.inbox.emplace_back(raw(answered->message), 5353);
    };
    DnssdOptions options = base;
    options.wait         = std::chrono::milliseconds(150);
    Found found;
    REQUIRE(browse_dnssd(wire, options, found));
    CHECK(wire.sent.front().address == (v6 ? "ff02::fb" : "224.0.0.251"));
    return found;
}

} // namespace

TEST_CASE("dnssd browse: an IPv6 socket asks ff02::fb and a server's AAAA is its address")
{
    auto made = DnssdResponder::for_server(shelf(), v6_only, "shelf");
    REQUIRE(made);
    DnssdOptions options;
    options.ip_version = DnssdIpVersion::v6;
    const Found found  = browse_on(*made, options, "fd00::5", true);
    REQUIRE(found.servers.size() == 1);
    CHECK(found.servers[0].address == "fd00::5");
    CHECK(found.servers[0].origin == "https://[fd00::5]:8443");
    // With `all`, a host with no IPv4 is found at its IPv6 address too
    CHECK(browse_on(*made, DnssdOptions {}, "fd00::5", true).servers.size() == 1);
    // IPv4 only, it is not found
    options.ip_version = DnssdIpVersion::v4;
    CHECK(browse_on(*made, options, "fd00::5", true).servers.empty());
}

TEST_CASE("dnssd browse: a link-local address keeps the zone its answer came by, and has none without one")
{
    const std::array<std::string_view, 1> link_local { "fe80::1" };
    auto made = DnssdResponder::for_server(shelf(), link_local, "shelf");
    REQUIRE(made);
    DnssdOptions options;
    options.ip_version = DnssdIpVersion::v6;
    const Found zoned  = browse_on(*made, options, "fe80::1%eth0", true);
    REQUIRE(zoned.servers.size() == 1);
    CHECK(zoned.servers[0].address == "fe80::1%eth0");
    CHECK(zoned.servers[0].origin == "https://[fe80::1%25eth0]:8443");
    // No zone, nowhere to send to: nothing is offered
    CHECK(browse_on(*made, options, "fe80::1", true).servers.empty());
}

TEST_CASE("dnssd browse: two sockets, one for each family")
{
    auto made = DnssdResponder::for_server(shelf(), dual, "shelf");
    REQUIRE(made);
    const auto network = [&](Wire& wire)
    {
        wire.on_send = [&](Wire& self, const Wire::Sent& sent)
        {
            if (const auto answered = made->answer(bytes_of(sent.bytes), 40000))
                self.inbox.emplace_back(raw(answered->message), 5353);
        };
    };
    const auto run = [&](DnssdIpVersion version, bool v6_works)
    {
        Wire v4;
        Wire v6;
        v6.v6          = true;
        v6.from        = "fe80::1%eth0";
        v6.refuse_send = !v6_works;
        network(v4);
        network(v6);
        DnssdOptions options;
        options.ip_version = version;
        options.wait       = std::chrono::milliseconds(150);
        Found found;
        const auto done = browse_dnssd(v4, v6, options, found);
        return std::tuple { done.has_value(), found, v4.sent.size(), v6.sent.size() };
    };
    {
        // `all`: both asked, IPv4 preferred, one result
        const auto [ok, found, asked4, asked6] = run(DnssdIpVersion::all, true);
        CHECK(ok);
        REQUIRE(found.servers.size() == 1);
        CHECK(found.servers[0].address == "192.168.1.20");
        CHECK(asked4 >= 1);
        CHECK(asked6 >= 1);
    }
    {
        const auto [ok, found, asked4, asked6] = run(DnssdIpVersion::v6, true);
        CHECK(ok);
        REQUIRE(found.servers.size() == 1);
        CHECK(found.servers[0].address == "fd00::5");
        CHECK(asked4 == 0);
    }
    {
        const auto [ok, found, asked4, asked6] = run(DnssdIpVersion::v4, true);
        CHECK(ok);
        REQUIRE(found.servers.size() == 1);
        CHECK(found.servers[0].address == "192.168.1.20");
        CHECK(asked6 == 0);
    }
    {
        // A host without IPv6 leaves `all` to IPv4, and is an error for `v6`
        const auto [ok, found, asked4, asked6] = run(DnssdIpVersion::all, false);
        CHECK(ok);
        CHECK(found.servers.size() == 1);
    }
    CHECK_FALSE(std::get<0>(run(DnssdIpVersion::v6, false)));
}

TEST_CASE("dnssd responder: serve_once answers a bounded number of questions a second")
{
    auto made = DnssdResponder::for_server(shelf(), addresses, "shelf");
    REQUIRE(made);
    DnssdResponder& responder = *made;
    Wire wire;
    const Raw ask = question("_lantern._tcp.local", 12);
    for (int i = 0; i < 1000; ++i)
        wire.inbox.emplace_back(ask, 5353);
    std::size_t answered = 0;
    for (int i = 0; i < 1000; ++i)
    {
        const auto served = responder.serve_once(wire, std::chrono::milliseconds(1));
        REQUIRE(served);
        if (*served)
            ++answered;
    }
    CHECK(answered >= 1);
    CHECK(answered <= 100);
}
