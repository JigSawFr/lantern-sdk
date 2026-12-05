// What a POSIX system gives the library besides HTTP: cryptographic random
// bytes (/dev/urandom) and a UDP socket for discovery (SPEC.md § 4.1).
// Linux, the BSDs and macOS; a console's SDK has its own (README.md).
#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include <lantern/device_key.hpp>
#include <lantern/discovery.hpp>

namespace lantern::posix
{

// /dev/urandom, the kernel's generator.
class SystemRandom final : public RandomSource
{
  public:
    [[nodiscard]] Result<void> fill(std::span<std::uint8_t> out) override;
};

// An IPv4 UDP socket that may send to a broadcast address.
class UdpBroadcastSocket final : public UdpSocket
{
  public:
    UdpBroadcastSocket()                                     = default;
    UdpBroadcastSocket(const UdpBroadcastSocket&)            = delete;
    UdpBroadcastSocket& operator=(const UdpBroadcastSocket&) = delete;
    UdpBroadcastSocket(UdpBroadcastSocket&& other) noexcept;
    UdpBroadcastSocket& operator=(UdpBroadcastSocket&& other) noexcept;
    ~UdpBroadcastSocket() override;

    [[nodiscard]] static Result<UdpBroadcastSocket> open();

    [[nodiscard]] Result<void> send_to(
        std::string_view address, std::uint16_t port, std::span<const std::byte> bytes) override;
    [[nodiscard]] Result<std::optional<Datagram>> receive(
        std::span<std::byte> buffer, std::chrono::milliseconds timeout) override;

  private:
    explicit UdpBroadcastSocket(int fd) noexcept
        : fd_(fd)
    {
    }
    int fd_ = -1;
};

struct UdpServerOptions
{
    // The address to bind: every interface by default. An IPv6 address (`::`)
    // makes an IPv6 socket, IPv6 only (`IPV6_V6ONLY`); the socket then has the
    // `group`, `interfaces` and addresses of IPv6 below.
    std::string_view address = "0.0.0.0";
    // 0: a free port, which port() says.
    std::uint16_t port = 0;
    // Several sockets of one program, or of another (mDNS's 5353 is shared by
    // every responder of the host): SO_REUSEADDR, and SO_REUSEPORT where there is one.
    bool reuse = false;
    // A group to join (RFC 6762's 224.0.0.251, or `ff02::fb` for IPv6), on each
    // interface given; the sends to a group go out of each of them, with a TTL
    // of 255 and the loopback on. An interface is an IPv4 address of the
    // device's own (from local_ipv4_addresses()); for IPv6, an interface's name
    // or index, or an address with its zone (`fe80::1%eth0`, from
    // local_ipv6_addresses()). An IPv6 socket with interfaces and no group (a
    // browse's) sends to a group out of each of them without joining it.
    std::string_view group;
    std::vector<std::string> interfaces;
};

// A UDP socket that listens on a port, IPv4 or IPv6: the server's side of
// discovery (announce.hpp), and the socket of a DNS-SD browse. A datagram's
// source from a link-local IPv6 address comes with its zone (`fe80::1%eth0`),
// and the zone of a destination is read the same way. Not exercised against a
// real multicast network by the tests, which stay on loopback.
class UdpServerSocket final : public UdpSocket
{
  public:
    UdpServerSocket()                                  = default;
    UdpServerSocket(const UdpServerSocket&)            = delete;
    UdpServerSocket& operator=(const UdpServerSocket&) = delete;
    UdpServerSocket(UdpServerSocket&& other) noexcept;
    UdpServerSocket& operator=(UdpServerSocket&& other) noexcept;
    ~UdpServerSocket() override;

    [[nodiscard]] static Result<UdpServerSocket> open(const UdpServerOptions& options);

    [[nodiscard]] std::uint16_t port() const noexcept { return port_; }
    [[nodiscard]] bool is_ipv6() const noexcept override { return ipv6_; }

    [[nodiscard]] Result<void> send_to(
        std::string_view address, std::uint16_t port, std::span<const std::byte> bytes) override;
    [[nodiscard]] Result<std::optional<Datagram>> receive(
        std::span<std::byte> buffer, std::chrono::milliseconds timeout) override;

  private:
    explicit UdpServerSocket(int fd) noexcept
        : fd_(fd)
    {
    }
    int fd_             = -1;
    std::uint16_t port_ = 0;
    std::vector<std::uint32_t> interfaces_; // network order
    bool ipv6_ = false;
    std::vector<unsigned> interfaces6_; // indexes
    [[nodiscard]] static Result<UdpServerSocket> open6(const UdpServerOptions& options);
};

// The device's IPv4 addresses that are up, not loopback and on a local
// network (is_local_address): what to advertise, and where to join the group.
[[nodiscard]] std::vector<std::string> local_ipv4_addresses();

// The same for IPv6: the unique-local and link-local addresses of the
// interfaces that are up, not loopback; a link-local one with its zone
// (`fe80::1%eth0`). A global address is left out (is_local_address).
[[nodiscard]] std::vector<std::string> local_ipv6_addresses();

} // namespace lantern::posix
