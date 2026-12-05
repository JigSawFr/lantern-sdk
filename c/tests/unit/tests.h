/* The unit tests' lists, one per file. */
#ifndef LANTERN_UNIT_TESTS_H
#define LANTERN_UNIT_TESTS_H

#include <stddef.h>

#include "harness.h"

extern const test_case basics_tests[];
extern const size_t basics_test_count;
extern const test_case documents_tests[];
extern const size_t documents_test_count;
extern const test_case client_tests[];
extern const size_t client_test_count;
extern const test_case crypto_tests[];
extern const size_t crypto_test_count;
extern const test_case homebrew_tests[];
extern const size_t homebrew_test_count;
extern const test_case discovery_tests[];
extern const size_t discovery_test_count;
extern const test_case v05_tests[];
extern const size_t v05_test_count;
extern const test_case v07_tests[];
extern const size_t v07_test_count;
extern const test_case v09_tests[];
extern const size_t v09_test_count;
extern const test_case server_tests[];
extern const size_t server_test_count;
extern const test_case accounts_tests[];
extern const size_t accounts_test_count;

extern const test_case catalog_tests[];
extern const size_t catalog_test_count;
extern const test_case cheats_server_tests[];
extern const size_t cheats_server_test_count;
extern const test_case requests_server_tests[];
extern const size_t requests_server_test_count;
extern const test_case saves_server_tests[];
extern const size_t saves_server_test_count;
extern const test_case deltas_server_tests[];
extern const size_t deltas_server_test_count;
extern const test_case events_server_tests[];
extern const size_t events_server_test_count;
extern const test_case sync_server_tests[];
extern const size_t sync_server_test_count;
extern const test_case homebrew_server_tests[];
extern const size_t homebrew_server_test_count;

extern const test_case static_export_tests[];
extern const size_t static_export_test_count;

#endif
