# libFuzzer targets (clang): the JSON tokenizer and DOM, manifests and
# paths, the problem reader, the homebrew entry reader and what a client
# does with an entry, ed25519, discovery datagrams, signed requests,
# certificates, event streams, encrypted backups, grants with peers'
# replies and static paths, URLs a server gives, gzip bodies, Range headers,
# sync records, mDNS messages (browser and responder), the durable blobs (event
# journal, accounts, requests, sync data, secret), a differential download
# (index, plan, assembler), request targets, and requests to the server core.
# The fuzz preset builds them with ASan and UBSan; corpus/<target> holds their
# seeds.
if (NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang")
    message(FATAL_ERROR "LANTERN_BUILD_FUZZERS needs clang (libFuzzer)")
endif ()

foreach (target json paths problem homebrew signature discovery http_signature certificate sse save grant url gunzip range sync dnssd persist delta target server)
    add_executable(lantern_fuzz_${target} fuzz_${target}.cpp)
    target_link_libraries(lantern_fuzz_${target} PRIVATE Lantern::lantern)
    target_link_options(lantern_fuzz_${target} PRIVATE -fsanitize=fuzzer)
    lantern_warnings(lantern_fuzz_${target})
endforeach ()
