/* A folder as the static library's sink (lantern_static_sink_callbacks), in plain POSIX, for
 * demo_server.c's --export. A file is written under a temporary name and renamed when it ends, so that a
 * reader of the folder never sees half a file. */
#ifndef LANTERN_DEMO_FOLDER_SINK_H
#define LANTERN_DEMO_FOLDER_SINK_H

#include <lantern/lantern.h>

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* A folder as the static library's sink (lantern_static_sink_callbacks): a
 * file is written under a temporary name and renamed when it ends, so that
 * a reader of the folder never sees half a file. */
typedef struct folder_sink
{
    char root[1024];
    char target[1280]; /* the file being written, and the name it is written under */
    char temporary[1296];
    FILE* file;
} folder_sink;

static lantern_status folder_error(lantern_error* error, const char* what)
{
    snprintf(error->detail, sizeof(error->detail), "%s: %s", what, strerror(errno));
    return LANTERN_ERROR_STORAGE;
}

static bool join_path(char* out, size_t size, const char* root, const char* path)
{
    const int length = snprintf(out, size, "%s/%s", root, path);
    return length > 0 && (size_t)length < size;
}

static lantern_status folder_read_handshake(
    void* user, lantern_static_handshake_sink* sink, lantern_error* error)
{
    const folder_sink* folder = user;
    char path[1280];
    if (!join_path(path, sizeof(path), folder->root, "lantern.json"))
        return folder_error(error, "the folder's name is too long");
    FILE* file = fopen(path, "rb");
    if (file == NULL)
        return LANTERN_OK; /* none */
    size_t size    = 0;
    size_t reserve = 4096;
    uint8_t* bytes = malloc(reserve);
    for (size_t got; bytes != NULL && (got = fread(bytes + size, 1, reserve - size, file)) > 0;)
    {
        size += got;
        if (size == reserve)
        {
            uint8_t* larger = realloc(bytes, reserve * 2);
            if (larger == NULL)
            {
                free(bytes);
                bytes = NULL;
                break;
            }
            bytes = larger;
            reserve *= 2;
        }
    }
    fclose(file);
    if (bytes == NULL)
        return LANTERN_ERROR_MEMORY;
    const lantern_status status = lantern_static_handshake_sink_set(sink, bytes, size);
    free(bytes);
    return status;
}

static lantern_status folder_has_tree(void* user, bool* present, lantern_error* error)
{
    const folder_sink* folder = user;
    char path[1280];
    if (!join_path(path, sizeof(path), folder->root, "v1"))
        return folder_error(error, "the folder's name is too long");
    const int fd = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
    *present     = fd >= 0;
    if (fd >= 0)
        close(fd);
    return LANTERN_OK;
}

/* Removes `name` of the folder `parent` (AT_FDCWD: of the working folder), and what it holds. Nothing is
 * checked before it is opened: a folder is opened without following a link, and what is not one is unlinked.
 */
static int remove_all(int parent, const char* name)
{
    const int fd = openat(parent, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
    if (fd < 0)
    {
        if (errno == ENOENT)
            return 0;
        return unlinkat(parent, name, 0);
    }
    DIR* directory = fdopendir(fd);
    if (directory == NULL)
    {
        close(fd);
        return -1;
    }
    struct dirent* entry;
    int failed = 0;
    while (!failed && (entry = readdir(directory)) != NULL)
    {
        if (strcmp(entry->d_name, ".") != 0 && strcmp(entry->d_name, "..") != 0)
            failed = remove_all(fd, entry->d_name) != 0;
    }
    closedir(directory);
    return failed || unlinkat(parent, name, AT_REMOVEDIR) != 0 ? -1 : 0;
}

static lantern_status folder_remove_tree(void* user, lantern_error* error)
{
    const folder_sink* folder = user;
    char path[1280];
    if (!join_path(path, sizeof(path), folder->root, "v1"))
        return folder_error(error, "the folder's name is too long");
    return remove_all(AT_FDCWD, path) == 0 ? LANTERN_OK : folder_error(error, "cannot remove v1/");
}

static bool make_folders(char* path)
{
    for (char* slash = strchr(path + 1, '/'); slash != NULL; slash = strchr(slash + 1, '/'))
    {
        *slash         = '\0';
        const int made = mkdir(path, 0777);
        *slash         = '/';
        if (made != 0 && errno != EEXIST)
            return false;
    }
    return true;
}

static lantern_status folder_begin(void* user, lantern_str path, lantern_error* error)
{
    folder_sink* folder = user;
    if (path.size == 0 || !join_path(folder->target, sizeof(folder->target), folder->root, path.data)
        || snprintf(folder->temporary, sizeof(folder->temporary), "%s.part", folder->target)
            >= (int)sizeof(folder->temporary))
        return folder_error(error, "the file's name is too long");
    if (!make_folders(folder->target))
        return folder_error(error, "cannot make the folders");
    folder->file = fopen(folder->temporary, "wb");
    return folder->file != NULL ? LANTERN_OK : folder_error(error, "cannot write the file");
}

static lantern_status folder_append(void* user, const uint8_t* bytes, size_t size, lantern_error* error)
{
    folder_sink* folder = user;
    if (folder->file == NULL)
        return folder_error(error, "no file is open");
    return size == 0 || fwrite(bytes, 1, size, folder->file) == size ? LANTERN_OK
                                                                     : folder_error(error, "cannot write");
}

static lantern_status folder_end(void* user, bool keep, lantern_error* error)
{
    folder_sink* folder = user;
    if (folder->file == NULL)
        return folder_error(error, "no file is open");
    const bool flushed = fclose(folder->file) == 0;
    folder->file       = NULL;
    if (!keep || !flushed)
    {
        unlink(folder->temporary);
        return flushed ? LANTERN_OK : folder_error(error, "cannot write");
    }
    return rename(folder->temporary, folder->target) == 0 ? LANTERN_OK : folder_error(error, "cannot rename");
}

#endif
