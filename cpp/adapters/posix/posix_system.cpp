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
#if defined(__linux__) || defined(__FreeBSD__)
#include <sys/random.h>
#endif
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

namespace lantern::posix
{

Result<void> SystemRandom::fill(std::span<std::uint8_t> out)
{
#if defined(__linux__) || defined(__FreeBSD__)
    // getrandom(2): no descriptor to open for each call, and no failure when the process has none left
    while (!out.empty())
    {
        const ssize_t got = ::getrandom(out.data(), out.size(), 0);
        if (got < 0 && errno == EINTR)
            continue;
        if (got < 0 && errno == ENOSYS)
            break; // an old kernel: /dev/urandom below
        if (got <= 0)
            return fail(Category::storage, "getrandom gave nothing");
        out = out.subspan(static_cast<std::size_t>(got));
    }
    if (out.empty())
        return {};
#endif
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

// An interface's index from its name or its number; 0 when it has none
unsigned interface_index(std::string_view text)
{
    if (text.empty())
        return 0;
    const std::string name(text);
    if (name.find_first_not_of("0123456789") == std::string::npos)
        return static_cast<unsigned>(std::strtoul(name.c_str(), nullptr, 10));
    return ::if_nametoindex(name.c_str());
}

Result<std::optional<Datagram>> receive_datagram6(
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
    sockaddr_in6 from {};
    socklen_t from_size = sizeof from;
    const ssize_t got
        = ::recvfrom(fd, buffer.data(), buffer.size(), 0, reinterpret_cast<sockaddr*>(&from), &from_size);
    if (got < 0)
        return std::optional<Datagram> {};
    Datagram datagram;
    datagram.size = static_cast<std::size_t>(got);
    datagram.port = ntohs(from.sin6_port);
    if (::inet_ntop(AF_INET6, &from.sin6_addr, datagram.address.data(),
            static_cast<socklen_t>(datagram.address.size()))
        == nullptr)
        return std::optional<Datagram> {};
    datagram.address_size = std::strlen(datagram.address.data());
    // A link-local source is only an address with its interface: `fe80::1%eth0`
    if (IN6_IS_ADDR_LINKLOCAL(&from.sin6_addr) && from.sin6_scope_id != 0)
    {
        std::array<char, IF_NAMESIZE> name {};
        const std::string zone = ::if_indextoname(from.sin6_scope_id, name.data()) != nullptr
            ? std::string(name.data())
            : std::to_string(from.sin6_scope_id);
        if (datagram.address_size + 1 + zone.size() < datagram.address.size())
        {
            datagram.address[datagram.address_size++] = '%';
            for (const char c : zone)
                datagram.address[datagram.address_size++] = c;
        }
    }
    return std::optional<Datagram>(datagram);
}

} // namespace

UdpServerSocket::UdpServerSocket(UdpServerSocket&& other) noexcept
    : fd_(std::exchange(other.fd_, -1))
    , port_(other.port_)
    , interfaces_(std::move(other.interfaces_))
    , ipv6_(other.ipv6_)
    , interfaces6_(std::move(other.interfaces6_))
{
}

UdpServerSocket& UdpServerSocket::operator=(UdpServerSocket&& other) noexcept
{
    std::swap(fd_, other.fd_);
    std::swap(port_, other.port_);
    std::swap(interfaces_, other.interfaces_);
    std::swap(ipv6_, other.ipv6_);
    std::swap(interfaces6_, other.interfaces6_);
    return *this;
}

UdpServerSocket::~UdpServerSocket()
{
    if (fd_ >= 0)
        ::close(fd_);
}

Result<UdpServerSocket> UdpServerSocket::open6(const UdpServerOptions& options)
{
    const int fd = ::socket(AF_INET6, SOCK_DGRAM, 0);
    if (fd < 0)
        return fail(Category::transport, "no IPv6 UDP socket");
    UdpServerSocket socket(fd);
    socket.ipv6_ = true;
    (void)::fcntl(fd, F_SETFD, FD_CLOEXEC);
    int one = 1;
    // IPv6 only: the IPv4 side is a socket of its own, as the mDNS group of each family is
    if (::setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof one) != 0)
        return fail(Category::transport, "an IPv6 UDP socket that cannot be IPv6 only");
    if (options.reuse)
    {
        if (::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one) != 0)
            return fail(Category::transport, "a UDP socket that cannot share its port");
#ifdef SO_REUSEPORT
        (void)::setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof one);
#endif
    }
    sockaddr_in6 at {};
    at.sin6_family = AF_INET6;
    at.sin6_port   = htons(options.port);
    const std::string address(options.address);
    if (::inet_pton(AF_INET6, address.c_str(), &at.sin6_addr) != 1)
        return fail(Category::usage, "an IPv6 UDP socket binds an IPv6 address");
    if (::bind(fd, reinterpret_cast<const sockaddr*>(&at), sizeof at) != 0)
        return fail(Category::transport, "a UDP socket that cannot bind");
    sockaddr_in6 bound {};
    socklen_t bound_size = sizeof bound;
    if (::getsockname(fd, reinterpret_cast<sockaddr*>(&bound), &bound_size) != 0)
        return fail(Category::transport, "a UDP socket with no port");
    socket.port_ = ntohs(bound.sin6_port);
    ipv6_mreq request {};
    const bool joins = !options.group.empty();
    if (joins)
    {
        const std::string group_text(options.group);
        if (::inet_pton(AF_INET6, group_text.c_str(), &request.ipv6mr_multiaddr) != 1)
            return fail(Category::usage, "an IPv6 multicast group is an IPv6 address");
    }
    if (!joins && options.interfaces.empty())
        return { std::move(socket) };
    std::vector<std::string> interfaces = options.interfaces;
    if (interfaces.empty())
        interfaces.emplace_back("0"); // the system's choice
    for (const std::string& each : interfaces)
    {
        // `fe80::1%eth0` names its interface after the percent sign
        const std::size_t percent = each.find('%');
        const unsigned index      = interface_index(
            percent == std::string::npos ? each : std::string_view(each).substr(percent + 1));
        if (index == 0 && !options.interfaces.empty())
            return fail(Category::usage, "an IPv6 interface that is not an interface");
        request.ipv6mr_interface = index;
        // An interface that takes no group is not the others lost
        const bool joined
            = !joins || ::setsockopt(fd, IPPROTO_IPV6, IPV6_JOIN_GROUP, &request, sizeof request) == 0;
        if (joined && index != 0
            && std::ranges::find(socket.interfaces6_, index) == socket.interfaces6_.end())
            socket.interfaces6_.push_back(index);
    }
    if (!options.interfaces.empty() && socket.interfaces6_.empty())
        return fail(Category::transport, "no interface took the multicast group");
    int hops = 255;
    int loop = 1;
    if (::setsockopt(fd, IPPROTO_IPV6, IPV6_MULTICAST_HOPS, &hops, sizeof hops) != 0
        || ::setsockopt(fd, IPPROTO_IPV6, IPV6_MULTICAST_LOOP, &loop, sizeof loop) != 0)
        return fail(Category::transport, "a UDP socket that cannot set its multicast options");
    return { std::move(socket) };
}

Result<UdpServerSocket> UdpServerSocket::open(const UdpServerOptions& options)
{
    if (options.address.contains(':'))
        return open6(options);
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
    return { std::move(socket) };
}

Result<void> UdpServerSocket::send_to(
    std::string_view address, std::uint16_t port, std::span<const std::byte> bytes)
{
    if (ipv6_)
    {
        sockaddr_in6 to6 {};
        to6.sin6_family = AF_INET6;
        to6.sin6_port   = htons(port);
        // A zone after the percent sign says the interface of a link-local address
        const std::size_t percent = address.find('%');
        const std::string bare(address.substr(0, percent));
        if (::inet_pton(AF_INET6, bare.c_str(), &to6.sin6_addr) != 1)
            return fail(Category::usage, "an IPv6 socket takes an IPv6 address");
        if (percent != std::string_view::npos)
        {
            to6.sin6_scope_id = interface_index(address.substr(percent + 1));
            if (to6.sin6_scope_id == 0)
                return fail(Category::usage, "an IPv6 zone that is not an interface");
        }
        const auto send6 = [&]
        {
            const ssize_t sent = ::sendto(
                fd_, bytes.data(), bytes.size(), 0, reinterpret_cast<const sockaddr*>(&to6), sizeof to6);
            return sent >= 0 && static_cast<std::size_t>(sent) == bytes.size();
        };
        if (!IN6_IS_ADDR_MULTICAST(&to6.sin6_addr) || interfaces6_.empty())
            return send6() ? Result<void> {} : fail(Category::transport, "the datagram was not sent");
        // A group is told on each interface; one that fails is not the others lost
        bool any = false;
        for (const unsigned index : interfaces6_)
        {
            if (::setsockopt(fd_, IPPROTO_IPV6, IPV6_MULTICAST_IF, &index, sizeof index) == 0)
            {
                to6.sin6_scope_id = index;
                any               = send6() || any;
            }
        }
        return any ? Result<void> {} : fail(Category::transport, "the datagram was not sent");
    }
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
    return ipv6_ ? receive_datagram6(fd_, buffer, timeout) : receive_datagram(fd_, buffer, timeout);
}

std::vector<std::string> local_ipv6_addresses()
{
    std::vector<std::string> out;
    ifaddrs* list = nullptr;
    if (::getifaddrs(&list) != 0)
        return out;
    for (const ifaddrs* each = list; each != nullptr; each = each->ifa_next)
    {
        if (each->ifa_addr == nullptr || each->ifa_addr->sa_family != AF_INET6
            || (each->ifa_flags & IFF_UP) == 0 || (each->ifa_flags & IFF_LOOPBACK) != 0)
            continue;
        const auto* address = reinterpret_cast<const sockaddr_in6*>(each->ifa_addr);
        std::array<char, INET6_ADDRSTRLEN> text {};
        if (::inet_ntop(AF_INET6, &address->sin6_addr, text.data(), static_cast<socklen_t>(text.size()))
            == nullptr)
            continue;
        std::string line(text.data());
        if (!is_local_address(line))
            continue;
        if (IN6_IS_ADDR_LINKLOCAL(&address->sin6_addr))
        {
            line.push_back('%');
            line.append(each->ifa_name);
        }
        if (std::ranges::find(out, line) == out.end())
            out.push_back(std::move(line));
    }
    ::freeifaddrs(list);
    return out;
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
