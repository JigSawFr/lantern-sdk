/* The C API's unit tests: no network, the specification's files only. */
#include "tests.h"

int main(int argc, char** argv)
{
    const test_case* const lists[] = { basics_tests, documents_tests, client_tests, crypto_tests,
        homebrew_tests, discovery_tests, v05_tests, v07_tests, v09_tests, server_tests, accounts_tests,
        catalog_tests, homebrew_server_tests, cheats_server_tests, requests_server_tests, saves_server_tests,
        deltas_server_tests, events_server_tests, sync_server_tests, static_export_tests };
    const size_t counts[] = { basics_test_count, documents_test_count, client_test_count, crypto_test_count,
        homebrew_test_count, discovery_test_count, v05_test_count, v07_test_count, v09_test_count,
        server_test_count, accounts_test_count, catalog_test_count, homebrew_server_test_count,
        cheats_server_test_count, requests_server_test_count, saves_server_test_count,
        deltas_server_test_count, events_server_test_count, sync_server_test_count,
        static_export_test_count };
    return test_main(argc, argv, lists, counts, sizeof(lists) / sizeof(lists[0]));
}
