/* Discovery (SPEC.md § 4.1), the library's transports, and the files an
 * app keeps to resume (their `schema` rule). */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "harness.h"
#include "support.h"
#include "tests.h"

static void datagrams(void)
{
    CHECK(STR_EQ(lantern_discovery_request(), "{\"schema\":1,\"lantern\":\"discover\"}"));
    size_t size = 0;
    char* text  = spec_file("examples/v1/discovery.json", &size);
    REQUIRE(text != NULL);
    lantern_discovery_reply* reply = NULL;
    lantern_error error            = LANTERN_INIT(lantern_error);
    REQUIRE_CALL(lantern_read_discovery_datagram((const uint8_t*)text, size, NULL, &reply, &error),
        LANTERN_OK, &error);
    CHECK(STR_EQ(lantern_discovery_reply_get_name(reply), "Living room shelf"));
    uint64_t port = 0;
    CHECK(lantern_discovery_reply_get_port(reply, &port) && port == 443);
    lantern_discovery_reply_free(reply);

    const char* newer = "{\"schema\":2,\"lantern\":\"server\",\"what\":\"of later\"}";
    CHECK_STATUS(lantern_read_discovery_datagram((const uint8_t*)newer, strlen(newer), NULL, &reply, &error),
        LANTERN_ABSENT);
    CHECK(reply == NULL);
    const char* other = "{\"schema\":1,\"lantern\":\"discover\"}";
    CHECK(lantern_read_discovery_datagram((const uint8_t*)other, strlen(other), NULL, &reply, &error) < 0);
    free(text);

    lantern_string* origin = NULL;
    REQUIRE_CALL(lantern_discovered_origin("192.168.1.20", 8443, NULL, &origin, &error), LANTERN_OK, &error);
    CHECK(STR_EQ(lantern_string_view(origin), "https://192.168.1.20:8443"));
    lantern_string_free(origin);
}

/* A LAN of one server, as a UDP socket sees it. */
typedef struct lan
{
    int sent;
    int received;
    char reply[256];
} lan;

static lantern_status lan_send(
    void* user, const char* address, uint16_t port, const uint8_t* bytes, size_t size)
{
    lan* net = user;
    CHECK(strcmp(address, "192.168.1.255") == 0);
    CHECK(port == 47115);
    CHECK(size == strlen("{\"schema\":1,\"lantern\":\"discover\"}"));
    CHECK(memcmp(bytes, "{\"schema\":1", 11) == 0);
    ++net->sent;
    return LANTERN_OK;
}

static lantern_status lan_receive(
    void* user, uint8_t* buffer, size_t capacity, uint32_t timeout_ms, lantern_datagram* out, bool* received)
{
    (void)timeout_ms;
    lan* net = user;
    /* The server answers each request: the client keeps one */
    if (net->received >= net->sent)
    {
        *received = false;
        return LANTERN_OK;
    }
    ++net->received;
    const size_t size = strlen(net->reply);
    if (size > capacity)
        return LANTERN_ERROR_TRANSPORT;
    memcpy(buffer, net->reply, size);
    out->size = size;
    snprintf(out->address, sizeof(out->address), "192.168.1.20");
    out->port = 47115;
    *received = true;
    return LANTERN_OK;
}

static int servers;
static bool on_server(void* user, const lantern_discovered_server* server)
{
    (void)user;
    ++servers;
    CHECK(STR_EQ(server->address, "192.168.1.20"));
    CHECK(STR_EQ(server->origin, "https://192.168.1.20:8443"));
    CHECK(STR_EQ(lantern_discovery_reply_get_name(server->reply), "Ines's shelf"));
    return true;
}

static void discovery_over_the_apps_socket(void)
{
    lan net = { 0, 0, "" };
    snprintf(net.reply, sizeof(net.reply),
        "{\"schema\":1,\"lantern\":\"server\",\"uid\":\"6f1c2a8e-4b7d-4e2a-9c31-8d5e2f0a7b14\","
        "\"name\":\"Ines's shelf\",\"port\":8443,\"base\":\"/api/lantern\",\"versions\":[1]}");
    lantern_udp_callbacks callbacks = LANTERN_INIT(lantern_udp_callbacks);
    callbacks.user                  = &net;
    callbacks.send_to               = lan_send;
    callbacks.receive               = lan_receive;
    lantern_udp_socket* socket      = NULL;
    REQUIRE_STATUS(lantern_udp_socket_create(&callbacks, NULL, &socket, NULL), LANTERN_OK);
    lantern_discovery_options options = LANTERN_INIT(lantern_discovery_options);
    options.address                   = "192.168.1.255";
    options.wait_ms                   = 300;
    options.attempts                  = 3;
    servers                           = 0;
    lantern_error error               = LANTERN_INIT(lantern_error);
    REQUIRE_CALL(lantern_discover(socket, &options, on_server, NULL, &error), LANTERN_OK, &error);
    CHECK(net.sent >= 1);
    CHECK(servers == 1); /* each server once */
    lantern_udp_socket_free(socket);
}

/* DNS-SD: a one-shot question to the group, answered by a responder. */
static size_t put_name(uint8_t* out, const char* const* labels)
{
    size_t at = 0;
    for (; *labels != NULL; ++labels)
    {
        const size_t length = strlen(*labels);
        out[at++]           = (uint8_t)length;
        memcpy(out + at, *labels, length);
        at += length;
    }
    out[at++] = 0;
    return at;
}

static size_t put_record(
    uint8_t* out, const char* const* owner, uint16_t type, const uint8_t* rdata, size_t size)
{
    size_t at = put_name(out, owner);
    out[at++] = (uint8_t)(type >> 8);
    out[at++] = (uint8_t)(type & 0xffU);
    out[at++] = 0;
    out[at++] = 1; /* class IN */
    out[at++] = 0;
    out[at++] = 0;
    out[at++] = 0;
    out[at++] = 120; /* ttl */
    out[at++] = (uint8_t)(size >> 8);
    out[at++] = (uint8_t)(size & 0xffU);
    memcpy(out + at, rdata, size);
    return at + size;
}

typedef struct mdns
{
    int asked;
    int heard;
    uint8_t answer[512];
    size_t answer_size;
    const char* group; /* where the question must go */
    const char* from; /* the answer's source */
    bool ipv6;
    bool refuse; /* a host without IPv6: the socket cannot send */
} mdns;

static bool mdns_is_ipv6(void* user)
{
    return ((mdns*)user)->ipv6;
}

static lantern_status mdns_send(
    void* user, const char* address, uint16_t port, const uint8_t* bytes, size_t size)
{
    mdns* net = user;
    if (net->refuse)
        return LANTERN_ERROR_TRANSPORT;
    CHECK(strcmp(address, net->group) == 0);
    CHECK(port == 5353);
    CHECK(size > 12 && bytes[4] == 0 && bytes[5] == 1); /* one question */
    ++net->asked;
    return LANTERN_OK;
}

static lantern_status mdns_receive(
    void* user, uint8_t* buffer, size_t capacity, uint32_t timeout_ms, lantern_datagram* out, bool* received)
{
    (void)timeout_ms;
    mdns* net = user;
    if (net->heard >= net->asked || net->answer_size > capacity)
    {
        *received = false;
        return LANTERN_OK;
    }
    ++net->heard;
    memcpy(buffer, net->answer, net->answer_size);
    out->size = net->answer_size;
    snprintf(out->address, sizeof(out->address), "%s", net->from);
    out->port = 5353;
    *received = true;
    return LANTERN_OK;
}

static int found_servers;
static char found_address[64];
static char found_origin[96];
static bool on_found_server(void* user, const lantern_discovered_server* server)
{
    (void)user;
    ++found_servers;
    snprintf(found_address, sizeof(found_address), "%.*s", (int)server->address.size, server->address.data);
    snprintf(found_origin, sizeof(found_origin), "%.*s", (int)server->origin.size, server->origin.data);
    CHECK(STR_EQ(lantern_discovery_reply_get_name(server->reply), "Ines's shelf"));
    CHECK(STR_EQ(lantern_discovery_reply_get_base(server->reply), "/api/lantern"));
    return true;
}

/* A responder's answer for the Ines's shelf instance: an A record, or an AAAA one */
static void mdns_answer(mdns* net, bool v6)
{
    const char* const service[]  = { "_lantern", "_tcp", "local", NULL };
    const char* const instance[] = { "Ines's shelf", "_lantern", "_tcp", "local", NULL };
    const char* const host[]     = { "shelf", "local", NULL };
    uint8_t rdata[128];
    uint8_t* at = net->answer;
    memset(at, 0, 12);
    at[2] = 0x84; /* a response */
    at[7] = 4; /* four answers */
    at += 12;
    at += put_record(at, service, 12, rdata, put_name(rdata, instance));
    uint8_t srv[64] = { 0, 0, 0, 0, 0x20, 0xfb }; /* port 8443 */
    at += put_record(at, instance, 33, srv, 6 + put_name(srv + 6, host));
    const char* const pairs[] = { "uid=6f1c2a8e-4b7d-4e2a-9c31-8d5e2f0a7b14", "path=/api/lantern", "v=1" };
    size_t size               = 0;
    for (size_t i = 0; i < 3; ++i)
    {
        rdata[size++] = (uint8_t)strlen(pairs[i]);
        memcpy(rdata + size, pairs[i], strlen(pairs[i]));
        size += strlen(pairs[i]);
    }
    at += put_record(at, instance, 16, rdata, size);
    const uint8_t v4_address[4]  = { 192, 168, 1, 20 };
    const uint8_t v6_address[16] = { 0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5 };
    at += v6 ? put_record(at, host, 28, v6_address, 16) : put_record(at, host, 1, v4_address, 4);
    net->answer_size = (size_t)(at - net->answer);
}

static lantern_udp_socket* mdns_socket(mdns* net, bool ipv6)
{
    net->group                      = ipv6 ? "ff02::fb" : "224.0.0.251";
    net->from                       = ipv6 ? "fe80::1%eth0" : "192.168.1.99";
    net->ipv6                       = ipv6;
    lantern_udp_callbacks callbacks = LANTERN_INIT(lantern_udp_callbacks);
    callbacks.user                  = net;
    callbacks.send_to               = mdns_send;
    callbacks.receive               = mdns_receive;
    callbacks.is_ipv6               = mdns_is_ipv6;
    lantern_udp_socket* socket      = NULL;
    CHECK(lantern_udp_socket_create(&callbacks, NULL, &socket, NULL) == LANTERN_OK);
    return socket;
}

static void dnssd_over_the_apps_socket(void)
{
    mdns net = { 0, 0, { 0 }, 0, NULL, NULL, false, false };
    mdns_answer(&net, false);
    lantern_udp_socket* socket    = mdns_socket(&net, false);
    lantern_dnssd_options options = LANTERN_INIT(lantern_dnssd_options);
    options.wait_ms               = 200;
    found_servers                 = 0;
    lantern_error error           = LANTERN_INIT(lantern_error);
    REQUIRE_CALL(lantern_browse_dnssd(socket, &options, on_found_server, NULL, &error), LANTERN_OK, &error);
    CHECK(net.asked >= 1);
    CHECK(found_servers == 1);
    CHECK(strcmp(found_address, "192.168.1.20") == 0);
    CHECK(strcmp(found_origin, "https://192.168.1.20:8443") == 0);
    CHECK(lantern_browse_dnssd(NULL, &options, on_found_server, NULL, &error) < 0);
    lantern_udp_socket_free(socket);
}

/* The IPv6 socket asks ff02::fb; with the two, each is asked and both are read (API 20) */
static void dnssd_on_the_ipv6_socket(void)
{
    mdns net6 = { 0, 0, { 0 }, 0, NULL, NULL, false, false };
    mdns_answer(&net6, true);
    lantern_udp_socket* socket6   = mdns_socket(&net6, true);
    lantern_dnssd_options options = LANTERN_INIT(lantern_dnssd_options);
    options.wait_ms               = 200;
    lantern_error error           = LANTERN_INIT(lantern_error);
    found_servers                 = 0;
    REQUIRE_CALL(lantern_browse_dnssd(socket6, &options, on_found_server, NULL, &error), LANTERN_OK, &error);
    CHECK(net6.asked >= 1);
    CHECK(found_servers == 1);
    /* fd00::5 is the host's AAAA record, the source's zone no part of it */
    CHECK(strcmp(found_address, "fd00::5") == 0);
    CHECK(strcmp(found_origin, "https://[fd00::5]:8443") == 0);

    mdns net4 = { 0, 0, { 0 }, 0, NULL, NULL, false, false };
    mdns_answer(&net4, false);
    lantern_udp_socket* socket4 = mdns_socket(&net4, false);
    found_servers               = 0;
    REQUIRE_CALL(lantern_browse_dnssd_dual(socket4, socket6, &options, on_found_server, NULL, &error),
        LANTERN_OK, &error);
    CHECK(net4.asked >= 1);
    CHECK(net6.asked >= 2);
    CHECK(found_servers == 1); /* once by uid, IPv4 preferred */
    CHECK(strcmp(found_address, "192.168.1.20") == 0);

    options.ip_version = LANTERN_DNSSD_IP_V6;
    found_servers      = 0;
    const int asked4   = net4.asked;
    REQUIRE_CALL(lantern_browse_dnssd_dual(socket4, socket6, &options, on_found_server, NULL, &error),
        LANTERN_OK, &error);
    CHECK(net4.asked == asked4);
    CHECK(found_servers == 1);
    CHECK(strcmp(found_address, "fd00::5") == 0);

    /* A host without IPv6: IPv4 carries `all`, and `v6` is an error */
    net6.refuse        = true;
    options.ip_version = LANTERN_DNSSD_IP_ALL;
    found_servers      = 0;
    REQUIRE_CALL(lantern_browse_dnssd_dual(socket4, socket6, &options, on_found_server, NULL, &error),
        LANTERN_OK, &error);
    CHECK(found_servers == 1);
    options.ip_version = LANTERN_DNSSD_IP_V6;
    CHECK(lantern_browse_dnssd_dual(socket4, socket6, &options, on_found_server, NULL, &error) < 0);
    CHECK(lantern_browse_dnssd_dual(NULL, socket6, &options, on_found_server, NULL, &error) < 0);
    CHECK(lantern_browse_dnssd_dual(socket4, NULL, &options, on_found_server, NULL, &error) < 0);
    lantern_udp_socket_free(socket4);
    lantern_udp_socket_free(socket6);
}

static void the_librarys_transports(void)
{
    lantern_transport* transport = NULL;
    lantern_error error          = LANTERN_INIT(lantern_error);
    if (lantern_has_transport(LANTERN_TRANSPORT_CURL))
    {
        REQUIRE_CALL(lantern_curl_global_init(&error), LANTERN_OK, &error);
        lantern_trust* trust = NULL;
        REQUIRE_STATUS(lantern_trust_create(NULL, &trust, NULL), LANTERN_OK);
        lantern_curl_options options = LANTERN_INIT(lantern_curl_options);
        options.trust                = trust;
        options.connect_timeout_ms   = 3000;
        REQUIRE_CALL(lantern_transport_create_curl(&options, NULL, &transport, &error), LANTERN_OK, &error);
        CHECK(transport != NULL);
        lantern_transport_free(transport);
        lantern_trust_free(trust);
    }
    else
    {
        CHECK_STATUS(
            lantern_transport_create_curl(NULL, NULL, &transport, &error), LANTERN_ERROR_UNSUPPORTED);
        CHECK(transport == NULL);
    }
    if (lantern_has_transport(LANTERN_TRANSPORT_MBEDTLS))
    {
        lantern_mbedtls_options options = LANTERN_INIT(lantern_mbedtls_options);
        CHECK_STATUS(
            lantern_transport_create_mbedtls(&options, NULL, &transport, &error), LANTERN_ERROR_USAGE);
        lantern_random* random = NULL;
        if (lantern_random_create_system(NULL, &random, NULL) == LANTERN_OK)
        {
            options.random = random;
            REQUIRE_CALL(
                lantern_transport_create_mbedtls(&options, NULL, &transport, &error), LANTERN_OK, &error);
            lantern_transport_free(transport);
            lantern_random_free(random);
        }
    }
    else
        CHECK_STATUS(
            lantern_transport_create_mbedtls(NULL, NULL, &transport, &error), LANTERN_ERROR_UNSUPPORTED);
    CHECK(!lantern_has_transport(0));
}

/* The state of a download, saved as JSON: the `schema` rule. */
static void download_state_files(void)
{
    lantern_download_state* state = NULL;
    REQUIRE_STATUS(lantern_download_state_create(NULL, &state, NULL), LANTERN_OK);
    lantern_error error   = LANTERN_INIT(lantern_error);
    lantern_string* saved = NULL;
    REQUIRE_CALL(lantern_download_state_save(state, &saved, &error), LANTERN_OK, &error);
    const lantern_str fresh = lantern_string_view(saved);
    const char* begins      = "{\"schema\":1,\"received\":0,\"hash\":{\"h\":[";
    CHECK(strncmp(fresh.data, begins, strlen(begins)) == 0);

    /* A member of a later version: read, and kept when written again */
    char later[2048];
    snprintf(later, sizeof(later), "{\"later\":{\"kept\":[1,2]},%s", fresh.data + 1);
    REQUIRE_CALL(lantern_download_state_load(state, later, strlen(later), &error), LANTERN_OK, &error);
    lantern_string* again = NULL;
    REQUIRE_CALL(lantern_download_state_save(state, &again, &error), LANTERN_OK, &error);
    CHECK(strstr(lantern_string_view(again).data, "\"later\":{\"kept\":[1,2]}") != NULL);
    CHECK(strstr(lantern_string_view(again).data, "\"received\":0") != NULL);
    lantern_string_free(again);

    /* Absent schema: an error, the state as it was */
    const char* absent = "{\"received\":0,\"hash\":{}}";
    CHECK_STATUS(
        lantern_download_state_load(state, absent, strlen(absent), &error), LANTERN_ERROR_INVALID_RESPONSE);
    /* Of another form */
    const char* other = "{\"schema\":1,\"received\":\"zero\"}";
    CHECK_STATUS(
        lantern_download_state_load(state, other, strlen(other), &error), LANTERN_ERROR_INVALID_RESPONSE);

    /* Newer: absent, and never written over */
    char newer[2048];
    snprintf(newer, sizeof(newer), "%s", fresh.data);
    newer[10] = '2';
    CHECK_STATUS(lantern_download_state_load(state, newer, strlen(newer), &error), LANTERN_ABSENT);
    CHECK(lantern_download_state_received(state) == 0);
    CHECK_STATUS(lantern_download_state_save(state, &again, &error), LANTERN_ABSENT);
    CHECK(again == NULL);
    lantern_string_free(saved);
    lantern_download_state_free(state);
}

static void upload_progress_files(void)
{
    lantern_upload_progress* progress = NULL;
    REQUIRE_STATUS(lantern_upload_progress_create(NULL, &progress, NULL), LANTERN_OK);
    CHECK(STR_EQ(lantern_upload_progress_url(progress), ""));
    lantern_error error = LANTERN_INIT(lantern_error);
    const char* kept
        = "{\"schema\":1,\"url\":\"https://shelf.example.org/api/lantern/v1/saves/0100ABCD00010000/"
          "uploads/u_1\",\"offset\":16384,\"chunk_size\":16384,\"from_later\":true}";
    REQUIRE_CALL(lantern_upload_progress_load(progress, kept, strlen(kept), &error), LANTERN_OK, &error);
    CHECK(STR_EQ(lantern_upload_progress_url(progress),
        "https://shelf.example.org/api/lantern/v1/saves/0100ABCD00010000/uploads/u_1"));
    CHECK(lantern_upload_progress_offset(progress) == 16384);
    lantern_string* saved = NULL;
    REQUIRE_CALL(lantern_upload_progress_save(progress, &saved, &error), LANTERN_OK, &error);
    CHECK(strstr(lantern_string_view(saved).data, "\"from_later\":true") != NULL);
    lantern_string_free(saved);
    lantern_upload_progress_reset(progress);
    CHECK(lantern_upload_progress_offset(progress) == 0);

    const char* absent = "{\"url\":\"\",\"offset\":0,\"chunk_size\":0}";
    CHECK_STATUS(lantern_upload_progress_load(progress, absent, strlen(absent), &error),
        LANTERN_ERROR_INVALID_RESPONSE);
    const char* newer = "{\"schema\":3,\"url\":\"elsewhere\"}";
    CHECK_STATUS(lantern_upload_progress_load(progress, newer, strlen(newer), &error), LANTERN_ABSENT);
    CHECK_STATUS(lantern_upload_progress_save(progress, &saved, &error), LANTERN_ABSENT);
    lantern_upload_progress_free(progress);
}

const test_case discovery_tests[] = {
    { "discovery: datagrams and origins", datagrams },
    { "discovery: over the app's socket, each server once", discovery_over_the_apps_socket },
    { "discovery: DNS-SD over the app's socket", dnssd_over_the_apps_socket },
    { "discovery: DNS-SD on an IPv6 socket, and on two", dnssd_on_the_ipv6_socket },
    { "transports: the library's own", the_librarys_transports },
    { "state: a download's, saved and loaded with its schema", download_state_files },
    { "state: an upload's, saved and loaded with its schema", upload_progress_files },
};
const size_t discovery_test_count = sizeof(discovery_tests) / sizeof(discovery_tests[0]);
