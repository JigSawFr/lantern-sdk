// Lantern: the client library of the Lantern protocol (draft 0.11).
// Everything at once; each header can also be included alone.
#pragma once

#include <lantern/accounts.hpp>
#include <lantern/announce.hpp>
#include <lantern/canonical.hpp>
#include <lantern/caseless.hpp>
#include <lantern/chunks.hpp>
#include <lantern/client.hpp>
#include <lantern/credentials.hpp>
#include <lantern/deflate.hpp>
#include <lantern/device_key.hpp>
#include <lantern/digest.hpp>
#include <lantern/discovery.hpp>
#include <lantern/dnssd.hpp>
#include <lantern/document.hpp>
#include <lantern/download.hpp>
#include <lantern/durable_stores.hpp>
#include <lantern/ed25519.hpp>
#include <lantern/encoding.hpp>
#include <lantern/encrypted_save.hpp>
#include <lantern/error.hpp>
#include <lantern/events.hpp>
#include <lantern/hkdf.hpp>
#include <lantern/homebrew.hpp>
#include <lantern/http_signature.hpp>
#include <lantern/inflate.hpp>
#include <lantern/json.hpp>
#include <lantern/memory.hpp>
#include <lantern/paths.hpp>
#include <lantern/peers.hpp>
#include <lantern/persist.hpp>
#include <lantern/pinning.hpp>
#include <lantern/profiles.hpp>
#include <lantern/requests.hpp>
#include <lantern/requires.hpp>
#include <lantern/saves.hpp>
#include <lantern/server.hpp>
#include <lantern/sha256.hpp>
#include <lantern/static_export.hpp>
#include <lantern/static_library.hpp>
#include <lantern/sync.hpp>
#include <lantern/sync_store.hpp>
#include <lantern/tls.hpp>
#include <lantern/transport.hpp>
#include <lantern/types.hpp>
#include <lantern/url.hpp>
#include <lantern/variants.hpp>

namespace lantern
{

// The specification's draft this version follows.
inline constexpr std::string_view spec_draft = "0.11";

} // namespace lantern
