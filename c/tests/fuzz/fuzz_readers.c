/* What the C API reads from bytes it did not write, any bytes: a digest field, an invitation link, a date, a
 * discovery or peer datagram, an event of each kind, a chunk index, a sync time, a wish and an installed
 * record are read or refused, never a crash, and what is read is freed. The first byte names the reader; for
 * the chunk index, the next 40 give the file's SHA-256 and size. Text readers get a NUL-terminated copy. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <lantern/lantern.h>

static void check(int ok)
{
    if (!ok)
        __builtin_trap();
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size == 0)
        return 0;
    const unsigned reader = data[0] % 16U;
    const uint8_t* bytes  = data + 1;
    size_t length         = size - 1;

    /* A NUL-terminated copy, for the readers that take a C string */
    char* text = (char*)malloc(length + 1);
    if (text == NULL)
        return 0;
    if (length > 0)
        memcpy(text, bytes, length);
    text[length] = '\0';

    lantern_error error;
    lantern_error_init(&error);
    uint8_t digest[32];
    int64_t number = 0;

    switch (reader)
    {
        case 0:
        {
            const lantern_digest_field field = lantern_parse_digest_field(text, digest);
            check(field == LANTERN_DIGEST_FIELD_SHA256 || field == LANTERN_DIGEST_FIELD_ABSENT
                || field == LANTERN_DIGEST_FIELD_MALFORMED);
            if (lantern_digest_from_hex(text, digest))
            {
                char hex[65];
                lantern_digest_to_hex(digest, hex);
                check(strlen(hex) == 64);
            }
            break;
        }
        case 1:
        {
            lantern_invitation_link link;
            memset(&link, 0, sizeof link);
            link.struct_size = sizeof link;
            (void)lantern_parse_invitation_link(text, &link, &error);
            (void)lantern_is_pairing_code(text);
            (void)lantern_is_invitation_code(text);
            break;
        }
        case 2:
            if (lantern_parse_http_date(text, &number))
                (void)number;
            break;
        case 3:
        {
            lantern_discovery_reply* reply = NULL;
            if (lantern_read_discovery_datagram(bytes, length, NULL, &reply, &error) == LANTERN_OK)
                lantern_discovery_reply_free(reply);
            break;
        }
        case 4:
        {
            lantern_peer_reply* reply = NULL;
            if (lantern_read_peer_datagram(bytes, length, NULL, &reply, &error) == LANTERN_OK)
            {
                (void)lantern_peer_serves(reply, "3d5c7e1a-0b2f-4c6d-9e8a-1f2b3c4d5e6f");
                lantern_peer_reply_free(reply);
            }
            break;
        }
        case 5:
        {
            lantern_library_event* event = NULL;
            if (lantern_read_library_event(text, length, NULL, &event, &error) == LANTERN_OK)
                lantern_library_event_free(event);
            break;
        }
        case 6:
        {
            lantern_request_event* event = NULL;
            if (lantern_read_request_event(text, length, NULL, &event, &error) == LANTERN_OK)
                lantern_request_event_free(event);
            break;
        }
        case 7:
        {
            lantern_pairing_event* event = NULL;
            if (lantern_read_pairing_event(text, length, NULL, &event, &error) == LANTERN_OK)
                lantern_pairing_event_free(event);
            break;
        }
        case 8:
        {
            lantern_save_event* event = NULL;
            if (lantern_read_save_event(text, length, NULL, &event, &error) == LANTERN_OK)
                lantern_save_event_free(event);
            break;
        }
        case 9:
        {
            lantern_sync_event* event = NULL;
            if (lantern_read_sync_event(text, length, NULL, &event, &error) == LANTERN_OK)
            {
                (void)lantern_sync_event_get_collection(event);
                (void)lantern_sync_event_get_rev(event);
                lantern_sync_event_free(event);
            }
            break;
        }
        case 10:
        {
            lantern_shutdown_event* event = NULL;
            if (lantern_read_shutdown_event(text, length, NULL, &event, &error) == LANTERN_OK)
                lantern_shutdown_event_free(event);
            break;
        }
        case 11:
        case 12:
        {
            /* An index document for a file whose SHA-256 and size come first: 32 bytes and 8 */
            if (length < 40)
                break;
            uint64_t file_size = 0;
            memcpy(digest, bytes, 32);
            memcpy(&file_size, bytes + 32, 8);
            lantern_chunk_index* index = NULL;
            if (lantern_read_chunk_index(
                    text + 40, length - 40, NULL, digest, file_size, NULL, &index, &error)
                == LANTERN_OK)
            {
                uint64_t total     = 0;
                const size_t count = lantern_chunk_index_count(index);
                for (size_t at = 0; at < count; ++at)
                {
                    uint32_t chunk = 0;
                    uint8_t sha[32];
                    check(lantern_chunk_index_at(index, at, &chunk, sha));
                    total += chunk;
                }
                check(total == lantern_chunk_index_size(index));
                lantern_chunk_index_free(index);
            }
            break;
        }
        case 13:
            if (lantern_parse_sync_time(text, &number))
            {
                char out[32];
                lantern_format_sync_time(number, out);
                int64_t again = 0;
                check(lantern_parse_sync_time(out, &again) && again == number);
            }
            break;
        case 14:
        {
            lantern_wish* wish = NULL;
            if (lantern_read_wish(text, length, NULL, &wish, &error) == LANTERN_OK)
                lantern_wish_free(wish);
            break;
        }
        default:
        {
            lantern_installed_value* installed = NULL;
            if (lantern_read_installed(text, length, NULL, &installed, &error) == LANTERN_OK)
            {
                (void)lantern_installed_value_get_device(installed);
                lantern_installed_value_free(installed);
            }
            break;
        }
    }
    free(text);
    return 0;
}
