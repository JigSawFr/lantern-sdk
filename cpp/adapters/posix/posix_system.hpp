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
    // The address to bind: every interface by default.
    std::string_view address = "0.0.0.0";
    // 0: a free port, which port() says.
    std::uint16_t port = 0;
    // Several sockets of one program, or of another (mDNS's 5353 is shared by
    // every responder of the host): SO_REUSEADDR, and SO_REUSEPORT where there is one.
    bool reuse = false;
    // An IPv4 group to join (RFC 6762's 224.0.0.251), on each interface address
    // given (the device's own, from local_ipv4_addresses()); the sends to a
    // group go out of each of them, with a TTL of 255 and the loopback on.
    std::string_view group;
    std::vector<std::string> interfaces;
};

// An IPv4 UDP socket that listens on a port: the server's side of discovery
// (announce.hpp). Not exercised against a real multicast network by the tests,
// which stay on loopback.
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
};

// The device's IPv4 addresses that are up, not loopback and on a local
// network (is_local_address): what to advertise, and where to join the group.
[[nodiscard]] std::vector<std::string> local_ipv4_addresses();

} // namespace lantern::posix
