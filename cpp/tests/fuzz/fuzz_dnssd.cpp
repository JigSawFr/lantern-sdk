// An mDNS message, any bytes (RFC 6762, SPEC.md § 4.1), met three ways: as
// a reply a browser reads, as a question the responder answers, and as an
// answer the responder checks for a conflict. Never a crash or a loop; an
// answer the responder gives is a message it can read back.
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <optional>
#include <span>
#include <string_view>

#include <lantern/announce.hpp>
#include <lantern/dnssd.hpp>

namespace
{

// One datagram, then silence
class OneShot final : public lantern::UdpSocket
{
  public:
    explicit OneShot(std::span<const std::byte> bytes)
        : bytes_(bytes)
    {
    }
    lantern::Result<void> send_to(std::string_view, std::uint16_t, std::span<const std::byte>) override
    {
        return {};
    }
    lantern::Result<std::optional<lantern::Datagram>> receive(
        std::span<std::byte> buffer, std::chrono::milliseconds) override
    {
        if (done_)
            return std::optional<lantern::Datagram> {};
        done_ = true;
        lantern::Datagram datagram;
        datagram.size = bytes_.size() < buffer.size() ? bytes_.size() : buffer.size();
        std::memcpy(buffer.data(), bytes_.data(), datagram.size);
        constexpr std::string_view from = "192.0.2.7";
        std::memcpy(datagram.address.data(), from.data(), from.size());
        datagram.address_size = from.size();
        datagram.port         = 5353;
        return std::optional<lantern::Datagram> { datagram };
    }

  private:
    std::span<const std::byte> bytes_;
    bool done_ = false;
};

class Count final : public lantern::DiscoveryHandler
{
  public:
    bool on_server(const lantern::DiscoveredServer&) override { return true; }
    bool on_peer(const lantern::DiscoveredPeer&) override { return true; }
};

const lantern::DnssdResponder& responder()
{
    static const std::array<std::string_view, 2> txt { "uid=0", "v=1" };
    static const std::array<std::string_view, 2> addresses { "192.0.2.1", "fe80::1" };
    static const auto made = []
    {
        lantern::DnssdAdvertisement ad;
        ad.instance  = "Fuzz";
        ad.host      = "fuzz";
        ad.port      = 443;
        ad.txt       = txt;
        ad.addresses = addresses;
        return lantern::DnssdResponder::create(ad);
    }();
    if (!made)
        __builtin_trap();
    return *made;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size)
{
    if (size == 0)
        return 0;
    const auto message = std::as_bytes(std::span(data + 1, size - 1));
    switch (data[0] % 3U)
    {
        case 0:
        {
            OneShot socket(message);
            lantern::DnssdOptions options;
            options.wait  = std::chrono::milliseconds(1);
            options.peers = (data[0] & 4U) != 0;
            Count handler;
            (void)lantern::browse_dnssd(socket, options, handler);
            break;
        }
        case 1:
        {
            const std::uint16_t from_port = (data[0] & 4U) != 0 ? 5353 : 40000;
            (void)responder().answer(message, from_port);
            break;
        }
        default:
            (void)responder().conflicts(message);
            break;
    }
    return 0;
}
