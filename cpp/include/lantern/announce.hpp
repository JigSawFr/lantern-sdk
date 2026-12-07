// A server's announcement on the LAN: the answer to a discovery datagram
// (SPEC.md § 4.1, UDP 47115) and DNS-SD (RFC 6763 over RFC 6762) for
// `_lantern._tcp` (§ 4.1, L-4.1-4) or `_lantern-peer._tcp` (§ 19.5): the
// server's side of discovery.hpp and dnssd.hpp.
//
// The library has no sockets: the app gives a UdpSocket for each (adapters/
// posix has `UdpServerSocket`: bound to the port, and joined to the mDNS group
// when the app says so) and calls `serve_once()` in a loop of its own, from a
// thread or the main loop. Nothing here keeps a thread or a timer, and none of
// it is safe to call from two threads at once.
//
// The UDP answer comes only to a datagram it can read, only from a local
// network (L-4.1-2: private, link-local, loopback or shared addresses, never a
// global one), five times a second at most for an address (L-4.1-3), with the
// server's uid, base and versions and the HTTPS port (L-4.1-1).
//
// The DNS-SD responder probes for the instance's name (RFC 6762 § 8.1: three
// questions 250 ms apart; a name another answers for with other records is not
// taken, and the instance becomes `Name (2)`, `Name (3)`… § 9), announces
// itself twice a second apart (§ 8.3) and says goodbye (§ 10.1). It answers a
// question on the group, one that wants a unicast answer (§ 5.4) and one from
// a port that is not 5353 (§ 6.7: copies the ID and the question, a TTL of 10
// seconds at most, no cache-flush bit). It speaks IPv4 and IPv6 (RFC 6762 § 3,
// § 5): a host's AAAA records go beside its A records, and an IPv6 socket
// (`UdpSocket::is_ipv6()`) is written to at `ff02::fb`, one socket for each
// family, the app serving both. What it does not do: settle two probers
// that start together on one name by their records (§ 8.2), watch for a
// conflict once announced (§ 9), keep the answers a querier knows already
// (§ 7.1), or tell that a host has no AAAA (or no A) record (NSEC).
#pragma once

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>

#include <lantern/discovery.hpp>
#include <lantern/error.hpp>
#include <lantern/memory.hpp>

namespace lantern
{

// Whether `address` (text, IPv4 or IPv6) is of a local network (L-4.1-2).
[[nodiscard]] bool is_local_address(std::string_view address) noexcept;

// What the datagram reply and the advertisement say of a server: ServerOptions'
// `uid`, `name` and `base`, and the port its HTTPS listener has.
struct Announced
{
    std::string_view uid;
    std::string_view name;
    std::string_view base    = "/api/lantern";
    std::uint16_t https_port = 443;
};

// The reply to discovery datagrams (L-4.1-1 to L-4.1-3).
class DiscoveryResponder
{
  public:
    explicit DiscoveryResponder(const Announced& announced, const Allocator& allocator = {});

    // The reply to one datagram from `from`, or nothing to stay silent: the
    // datagram is too long, not a request of schema 1, from a global address, or
    // the address has had its five answers of the last second.
    [[nodiscard]] std::optional<String> reply(std::span<const std::byte> datagram, std::string_view from,
        std::chrono::steady_clock::time_point now = std::chrono::steady_clock::now());

    // Waits up to `timeout` for a datagram and answers it: true when it sent a reply.
    [[nodiscard]] Result<bool> serve_once(UdpSocket& socket, std::chrono::milliseconds timeout);

  private:
    struct Source
    {
        String address;
        std::array<std::chrono::steady_clock::time_point, 5> hits {};
        std::size_t count = 0;
    };

    [[nodiscard]] bool allowed(std::string_view from, std::chrono::steady_clock::time_point now);

    Allocator allocator_;
    String reply_;
    Vector<Source> sources_;
};

inline constexpr std::string_view dnssd_server_service = "_lantern._tcp.local";
inline constexpr std::string_view dnssd_peer_service   = "_lantern-peer._tcp.local";

struct DnssdAdvertisement
{
    // `_lantern._tcp.local` or `_lantern-peer._tcp.local`.
    std::string_view service = dnssd_server_service;
    // The instance's name, as people read it: an ASCII character that is not a
    // letter, a digit, a space or a hyphen is written `-` (what is not ASCII is
    // kept), and it is held to 63 bytes; `Lantern` when nothing is left.
    std::string_view instance;
    // The host's label (the device's name): what is not a letter, a digit or a
    // hyphen is written `-`; `lantern` when it is empty. The host is `<label>.local`.
    std::string_view host = "lantern";
    std::uint16_t port    = 443;
    // The TXT pairs, "key=value" (RFC 6763 § 6), 255 bytes at most each.
    std::span<const std::string_view> txt;
    // The addresses to advertise (the device's, on local networks), IPv4 as A
    // records and IPv6 as AAAA records (a zone, `fe80::1%eth0`, is not written:
    // it belongs to the host that reads): one at least, 8 at most.
    std::span<const std::string_view> addresses;
    // How long an answer is good for, in seconds.
    std::uint32_t ttl = 120;
    // Where questions come from and answers go: RFC 6762's group and port; a
    // test moves them.
    std::string_view group = "224.0.0.251";
    // The same, for an IPv6 socket.
    std::string_view group6 = "ff02::fb";
    std::uint16_t mdns_port = 5353;
};

struct ProbeOptions
{
    // Between the three probes, and the first one's random part.
    std::chrono::milliseconds interval { 250 };
    // How many other names to try (`Name (2)`…) before giving up.
    unsigned renames = 8;
};

class DnssdResponder
{
  public:
    // Checks what it will write (the labels, the TXT pairs, the addresses).
    [[nodiscard]] static Result<DnssdResponder> create(
        const DnssdAdvertisement& advertisement, const Allocator& allocator = {});

    // The advertisement of a server as `_lantern._tcp` (L-4.1-4): the TXT keys
    // `uid`, `path` and `v`, the instance named for the server.
    [[nodiscard]] static Result<DnssdResponder> for_server(const Announced& announced,
        std::span<const std::string_view> addresses, std::string_view host = "lantern",
        const Allocator& allocator = {});

    // The advertisement of a peer as `_lantern-peer._tcp` (§ 19.5): `servers` (the
    // uids it shares the files of), `path`, `v` and `tls`.
    [[nodiscard]] static Result<DnssdResponder> for_peer(std::string_view name,
        std::span<const std::string_view> server_uids, std::string_view base, bool tls, std::uint16_t port,
        std::span<const std::string_view> addresses, std::string_view host = "lantern",
        const Allocator& allocator = {});

    // The instance's label now: the name it ended with, which probing may have changed.
    [[nodiscard]] std::string_view instance() const noexcept { return instance_; }

    // The messages: a question for the instance's name (RFC 6762 § 8.1), the
    // unsolicited answer of § 8.3 (and its goodbye, `ttl` 0, § 10.1).
    [[nodiscard]] String probe() const;
    [[nodiscard]] String announcement(std::uint32_t ttl) const;
    [[nodiscard]] String goodbye() const { return announcement(0); }

    // Whether `message` is an answer that holds the instance's name or the host's
    // with records other than these.
    [[nodiscard]] bool conflicts(std::span<const std::byte> message) const;

    struct Answer
    {
        String message;
        // To the sender (a legacy question, or one that wants it) or to the group.
        bool unicast = false;
    };

    // The answer to a question that came from `from_port`, or nothing when it
    // asks for nothing this instance holds.
    [[nodiscard]] std::optional<Answer> answer(
        std::span<const std::byte> query, std::uint16_t from_port) const;

    // The instance becomes `Name (n)`, n 2 or more (§ 9).
    void rename(unsigned n);

    // Waits up to `timeout` for a question and answers it: true when it sent an answer. It sends at most
    // 50 answers a second; a question beyond that is not answered (a flood is not made louder by us).
    [[nodiscard]] Result<bool> serve_once(UdpSocket& socket, std::chrono::milliseconds timeout);

    // Probes for the instance's name, renaming it while another holds it: an
    // error when the `renames` names are taken too. It answers nothing while it
    // probes. Blocks for a second at most.
    [[nodiscard]] Result<void> claim(UdpSocket& socket, const ProbeOptions& options = {});

    // Announces twice, a second apart, answering questions between the two.
    [[nodiscard]] Result<void> announce(UdpSocket& socket);

    // Says goodbye: call it when the server stops, and only after announce().
    [[nodiscard]] Result<void> stop(UdpSocket& socket);

  private:
    DnssdResponder(
        const Allocator& allocator, std::string_view group, std::string_view group6, std::uint16_t mdns_port);

    struct Wires;
    [[nodiscard]] Wires wires() const;

    Allocator allocator_;
    String name_; // the name as given, for renaming
    String instance_; // the label
    String service_;
    String host_; // the label
    String txt_; // the TXT's rdata
    Vector<std::array<std::uint8_t, 4>> addresses_;
    Vector<std::array<std::uint8_t, 16>> addresses6_;
    std::uint16_t port_ = 0;
    std::uint32_t ttl_  = 120;
    String group_;
    String group6_;
    std::uint16_t mdns_port_ = 5353;
    // The answers sent in the current second, for the bound of serve_once
    std::chrono::steady_clock::time_point window_start_ {};
    std::uint32_t window_answers_ = 0;
};

} // namespace lantern
