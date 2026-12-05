#include "posix_system.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>
#include <string>
#include <utility>

#include <lantern/announce.hpp>

#include <arpa/inet.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

namespace lantern::posix
{

Result<void> SystemRandom::fill(std::span<std::uint8_t> out)
{
    const int fd = ::open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return fail(Category::storage, "no /dev/urandom");
    while (!out.empty())
    {
        const ssize_t got = ::read(fd, out.data(), out.size());
        if (got < 0 && errno == EINTR)
            continue;
        if (got <= 0)
        {
            ::close(fd);
            return fail(Category::storage, "/dev/urandom gave nothing");
        }
        out = out.subspan(static_cast<std::size_t>(got));
    }
    ::close(fd);
    return {};
}

UdpBroadcastSocket::UdpBroadcastSocket(UdpBroadcastSocket&& other) noexcept
    : fd_(std::exchange(other.fd_, -1))
{
}

UdpBroadcastSocket& UdpBroadcastSocket::operator=(UdpBroadcastSocket&& other) noexcept
{
    std::swap(fd_, other.fd_);
    return *this;
}

UdpBroadcastSocket::~UdpBroadcastSocket()
{
    if (fd_ >= 0)
        ::close(fd_);
}

Result<UdpBroadcastSocket> UdpBroadcastSocket::open()
{
    const int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0)
        return fail(Category::transport, "no UDP socket");
    UdpBroadcastSocket socket(fd);
    int one = 1;
    if (::setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &one, sizeof one) != 0)
        return fail(Category::transport, "a UDP socket that may not broadcast");
    sockaddr_in any {};
    any.sin_family      = AF_INET;
    any.sin_addr.s_addr = htonl(INADDR_ANY);
    any.sin_port        = 0;
    if (::bind(fd, reinterpret_cast<const sockaddr*>(&any), sizeof any) != 0)
        return fail(Category::transport, "a UDP socket that cannot bind");
    return socket;
}

Result<void> UdpBroadcastSocket::send_to(
    std::string_view address, std::uint16_t port, std::span<const std::byte> bytes)
{
    sockaddr_in to {};
    to.sin_family = AF_INET;
    to.sin_port   = htons(port);
    const std::string text(address);
    if (::inet_pton(AF_INET, text.c_str(), &to.sin_addr) != 1)
        return fail(Category::usage, "discovery takes an IPv4 address (a broadcast address)");
    const ssize_t sent
        = ::sendto(fd_, bytes.data(), bytes.size(), 0, reinterpret_cast<const sockaddr*>(&to), sizeof to);
    if (sent < 0 || static_cast<std::size_t>(sent) != bytes.size())
        return fail(Category::transport, "the discovery datagram was not sent");
    return {};
}

Result<std::optional<Datagram>> UdpBroadcastSocket::receive(
    std::span<std::byte> buffer, std::chrono::milliseconds timeout)
{
    pollfd wanted {};
    wanted.fd       = fd_;
    wanted.events   = POLLIN;
    const int ready = ::poll(&wanted, 1, static_cast<int>(timeout.count()));
    if (ready < 0 && errno != EINTR)
        return fail(Category::transport, "the UDP socket broke");
    if (ready <= 0)
        return std::optional<Datagram> {};
    sockaddr_in from {};
    socklen_t from_size = sizeof from;
    const ssize_t got
        = ::recvfrom(fd_, buffer.data(), buffer.size(), 0, reinterpret_cast<sockaddr*>(&from), &from_size);
    if (got < 0)
        return std::optional<Datagram> {};
    Datagram datagram;
    datagram.size = static_cast<std::size_t>(got);
    datagram.port = ntohs(from.sin_port);
    if (::inet_ntop(
            AF_INET, &from.sin_addr, datagram.address.data(), static_cast<socklen_t>(datagram.address.size()))
        == nullptr)
        return std::optional<Datagram> {};
    datagram.address_size = std::strlen(datagram.address.data());
    return std::optional<Datagram>(datagram);
}

namespace
{

Result<std::optional<Datagram>> receive_datagram(
    int fd, std::span<std::byte> buffer, std::chrono::milliseconds timeout)
{
    pollfd wanted {};
    wanted.fd       = fd;
    wanted.events   = POLLIN;
    const int ready = ::poll(&wanted, 1, static_cast<int>(timeout.count()));
    if (ready < 0 && errno != EINTR)
        return fail(Category::transport, "the UDP socket broke");
    if (ready <= 0)
        return std::optional<Datagram> {};
    sockaddr_in from {};
    socklen_t from_size = sizeof from;
    const ssize_t got
        = ::recvfrom(fd, buffer.data(), buffer.size(), 0, reinterpret_cast<sockaddr*>(&from), &from_size);
    if (got < 0)
        return std::optional<Datagram> {};
    Datagram datagram;
    datagram.size = static_cast<std::size_t>(got);
    datagram.port = ntohs(from.sin_port);
    if (::inet_ntop(
            AF_INET, &from.sin_addr, datagram.address.data(), static_cast<socklen_t>(datagram.address.size()))
        == nullptr)
        return std::optional<Datagram> {};
    datagram.address_size = std::strlen(datagram.address.data());
    return std::optional<Datagram>(datagram);
}

} // namespace

UdpServerSocket::UdpServerSocket(UdpServerSocket&& other) noexcept
    : fd_(std::exchange(other.fd_, -1))
    , port_(other.port_)
    , interfaces_(std::move(other.interfaces_))
{
}

UdpServerSocket& UdpServerSocket::operator=(UdpServerSocket&& other) noexcept
{
    std::swap(fd_, other.fd_);
    std::swap(port_, other.port_);
    std::swap(interfaces_, other.interfaces_);
    return *this;
}

UdpServerSocket::~UdpServerSocket()
{
    if (fd_ >= 0)
        ::close(fd_);
}

Result<UdpServerSocket> UdpServerSocket::open(const UdpServerOptions& options)
{
    const int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0)
        return fail(Category::transport, "no UDP socket");
    UdpServerSocket socket(fd);
    // Not every system takes SOCK_CLOEXEC in socket() (macOS does not)
    (void)::fcntl(fd, F_SETFD, FD_CLOEXEC);
    if (options.reuse)
    {
        int one = 1;
        if (::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one) != 0)
            return fail(Category::transport, "a UDP socket that cannot share its port");
#ifdef SO_REUSEPORT
        // Not every kernel has it, and a program that shares by SO_REUSEADDR alone is served without it
        (void)::setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof one);
#endif
    }
    sockaddr_in at {};
    at.sin_family = AF_INET;
    at.sin_port   = htons(options.port);
    const std::string address(options.address);
    if (::inet_pton(AF_INET, address.c_str(), &at.sin_addr) != 1)
        return fail(Category::usage, "a UDP socket binds an IPv4 address");
    if (::bind(fd, reinterpret_cast<const sockaddr*>(&at), sizeof at) != 0)
        return fail(Category::transport, "a UDP socket that cannot bind");
    sockaddr_in bound {};
    socklen_t bound_size = sizeof bound;
    if (::getsockname(fd, reinterpret_cast<sockaddr*>(&bound), &bound_size) != 0)
        return fail(Category::transport, "a UDP socket with no port");
    socket.port_ = ntohs(bound.sin_port);
    if (!options.group.empty())
    {
        in_addr group {};
        const std::string group_text(options.group);
        if (::inet_pton(AF_INET, group_text.c_str(), &group) != 1)
            return fail(Category::usage, "a multicast group is an IPv4 address");
        std::vector<std::string> interfaces = options.interfaces;
        if (interfaces.empty())
            interfaces.emplace_back("0.0.0.0");
        for (const std::string& each : interfaces)
        {
            ip_mreq request {};
            request.imr_multiaddr = group;
            if (::inet_pton(AF_INET, each.c_str(), &request.imr_interface) != 1)
                return fail(Category::usage, "an interface is an IPv4 address");
            // An interface that takes no group is not the others lost
            if (::setsockopt(fd, IPPROTO_IP, IP_ADD_MEMBERSHIP, &request, sizeof request) == 0
                && request.imr_interface.s_addr != htonl(INADDR_ANY))
                socket.interfaces_.push_back(request.imr_interface.s_addr);
        }
        if (!options.interfaces.empty() && socket.interfaces_.empty())
            return fail(Category::transport, "no interface took the multicast group");
        unsigned char ttl  = 255;
        unsigned char loop = 1;
        if (::setsockopt(fd, IPPROTO_IP, IP_MULTICAST_TTL, &ttl, sizeof ttl) != 0
            || ::setsockopt(fd, IPPROTO_IP, IP_MULTICAST_LOOP, &loop, sizeof loop) != 0)
            return fail(Category::transport, "a UDP socket that cannot set its multicast options");
    }
    return Result<UdpServerSocket>(std::move(socket));
}

Result<void> UdpServerSocket::send_to(
    std::string_view address, std::uint16_t port, std::span<const std::byte> bytes)
{
    sockaddr_in to {};
    to.sin_family = AF_INET;
    to.sin_port   = htons(port);
    const std::string text(address);
    if (::inet_pton(AF_INET, text.c_str(), &to.sin_addr) != 1)
        return fail(Category::usage, "discovery takes an IPv4 address");
    const bool multicast = (ntohl(to.sin_addr.s_addr) >> 28U) == 0xeU;
    const auto send_once = [&]
    {
        const ssize_t sent
            = ::sendto(fd_, bytes.data(), bytes.size(), 0, reinterpret_cast<const sockaddr*>(&to), sizeof to);
        return sent >= 0 && static_cast<std::size_t>(sent) == bytes.size();
    };
    if (!multicast || interfaces_.empty())
        return send_once() ? Result<void> {} : fail(Category::transport, "the datagram was not sent");
    // A group is told on each interface; one that fails is not the others lost
    bool any = false;
    for (const std::uint32_t interface_address : interfaces_)
    {
        in_addr chosen {};
        chosen.s_addr = interface_address;
        if (::setsockopt(fd_, IPPROTO_IP, IP_MULTICAST_IF, &chosen, sizeof chosen) == 0)
            any = send_once() || any;
    }
    return any ? Result<void> {} : fail(Category::transport, "the datagram was not sent");
}

Result<std::optional<Datagram>> UdpServerSocket::receive(
    std::span<std::byte> buffer, std::chrono::milliseconds timeout)
{
    return receive_datagram(fd_, buffer, timeout);
}

std::vector<std::string> local_ipv4_addresses()
{
    std::vector<std::string> out;
    ifaddrs* list = nullptr;
    if (::getifaddrs(&list) != 0)
        return out;
    for (const ifaddrs* each = list; each != nullptr; each = each->ifa_next)
    {
        if (each->ifa_addr == nullptr || each->ifa_addr->sa_family != AF_INET
            || (each->ifa_flags & IFF_UP) == 0 || (each->ifa_flags & IFF_LOOPBACK) != 0)
            continue;
        std::array<char, INET_ADDRSTRLEN> text {};
        const auto* address = reinterpret_cast<const sockaddr_in*>(each->ifa_addr);
        if (::inet_ntop(AF_INET, &address->sin_addr, text.data(), static_cast<socklen_t>(text.size()))
            == nullptr)
            continue;
        if (is_local_address(text.data()) && std::ranges::find(out, std::string(text.data())) == out.end())
            out.emplace_back(text.data());
    }
    ::freeifaddrs(list);
    return out;
}

} // namespace lantern::posix
