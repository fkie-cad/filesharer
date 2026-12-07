#include "helper/env.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>
#include <stdint.h>

#include "helper/types.h"
#include "helper/print.h"
#if defined(_WIN32)
#include "files/FilesW.h"
#elif defined(_LINUX)
#include "files/FilesL.h"
#endif
#include "files/FilesFlags.h"
#include "FsHeader.h"
#include "Share.h"


#define LISTING_START_SIZE (0x1000)


// callback params struct for listing a directory
typedef struct _LCBParams {
    const char* root;
    size_t root_ln;
    uint8_t* entries;
    size_t entries_size;
    size_t entries_capacity;
    uint32_t entry_count;
    int failed;
} LCBParams, *PLCBParams;


static int isAbsolutePath(
    const char* path
);

static void listCB(
    char* file,
    char* base_name,
    void* p
);


static int isAbsolutePath(const char* path)
{
    if ( path[0] == LIN_PATH_SEPARATOR || path[0] == WIN_PATH_SEPARATOR )
        return 1;
    // drive letter
    if ( path[0] != 0 && path[1] == ':' )
        return 1;
    return 0;
}

int resolveSharePath(
    const char* root,
    const char* rel,
    char* full_path,
    uint32_t full_path_size,
    int allow_sub
)
{
    FEnter();

    char tmp_path[MAX_PATH];
    size_t cb;
    int bw;
    int s = 0;
    
    if ( root == NULL || root[0] == 0 )
    {
        s = SHARE_PATH_NO_ROOT;
        EPrintP("No shared dir set! (0x%x)\n", s);
        goto clean;
    }

    size_t root_ln = strlen(root);
    
    memset(full_path, 0, full_path_size);

    if ( rel == NULL )
        rel = "";

    DPrint("  root: %s\n", root);
    DPrint("  rel: %s\n", rel);
    DPrint("  allow_sub: %d\n", allow_sub);

    if ( isAbsolutePath(rel) )
    {
        s = SHARE_PATH_ABSOLUTE;
        EPrintP("Absolute paths are not accepted! (0x%x)\n", s);
        goto clean;
    }

    if ( rel[0] == 0 || ( rel[0] == '.' && rel[1] == 0 ) )
        bw = snprintf(tmp_path, MAX_PATH, "%s", root);
    else
        bw = snprintf(tmp_path, MAX_PATH, "%s%c%s", root, PATH_SEPARATOR, rel);
    if ( bw < 0 || (uint32_t)bw >= MAX_PATH )
    {
        s = SHARE_PATH_TOO_LONG;
        EPrintP("Requested path too long! (0x%x)\n", s);
        goto clean;
    }
    convertPathSeparator(tmp_path);
    cropTrailingSlash(tmp_path);

    // resolves symlinks, so a link leaving the share is caught by the root check
    cb = getFullPathName(tmp_path, full_path_size, full_path, NULL);
    if ( !cb || cb >= full_path_size )
    {
        s = SHARE_PATH_UNRESOLVED;
        EPrintP("Requested path \"%s\" not found! (0x%x)\n", rel, s);
        goto clean;
    }

    if ( strncmp(full_path, root, root_ln) != 0
        || ( full_path[root_ln] != PATH_SEPARATOR && full_path[root_ln] != 0 ) )
    {
        s = SHARE_PATH_OUTSIDE;
        EPrintP("Requested path \"%s\" is outside of the shared dir! (0x%x)\n", rel, s);
        goto clean;
    }

    if ( !allow_sub
        && full_path[root_ln] != 0
        && strchr(&full_path[root_ln + 1], PATH_SEPARATOR) != NULL )
    {
        s = SHARE_PATH_SUB_DIR;
        EPrintP("Sub dirs are not shared! (0x%x)\n", s);
        goto clean;
    }
    
    // realpath_noent also resolves non existing paths, so check explicitly.
    // This also guarantees the whole path was resolved, not just its existing prefix.
    if ( !fileExists(full_path) && !dirExists(full_path) )
    {
        s = SHARE_PATH_NOT_FOUND;
        EPrintP("Requested path \"%s\" not found! (0x%x)\n", rel, s);
        goto clean;
    }

    DPrint("  full_path: %s\n", full_path);

clean:
    if ( s != 0 )
    {
        if ( full_path[0] != 0 )
            memset(full_path, 0, full_path_size);
    }
    
    FLeave();
    return s;
}

static void listCB(char* file, char* base_name, void* p)
{
    PLCBParams params = (PLCBParams)p;
    size_t file_ln = strlen(file);
    size_t rel_id = params->root_ln + 1;
    size_t rel_ln;
    size_t entry_size;
    size_t entry_offset;
    size_t i;
    uint8_t* tmp = NULL;
    size_t file_size = 0;
    uint64_t entry_file_size;
    uint16_t path_ln;

    (void)base_name;

    if ( params->failed )
        return;

    // links may resolve out of the share, those are not shared
    if ( file_ln <= rel_id || strncmp(file, params->root, params->root_ln) != 0 )
        return;

    rel_ln = file_ln - rel_id;
    if ( rel_ln > UINT16_MAX )
        return;
    path_ln = (uint16_t)rel_ln;
    entry_size = FS_LIST_ENTRY_MIN_SIZE + path_ln;

    while ( params->entries_size + entry_size > params->entries_capacity )
    {
        tmp = (uint8_t*)realloc(params->entries, params->entries_capacity << 1);
        if ( tmp == NULL )
        {
            EPrintP("Growing listing buffer failed! (0x%x)\n", -1);
            params->failed = 1;
            return;
        }
        params->entries = tmp;
        params->entries_capacity <<= 1;
    }

    if ( getFileSize(file, &file_size) != 0 )
        file_size = 0;
    entry_file_size = (uint64_t)file_size;

    entry_offset = params->entries_size;
    memcpy(&(params->entries)[entry_offset], &entry_file_size, sizeof(entry_file_size));
    memcpy(&(params->entries)[entry_offset + 0x8], &path_ln, sizeof(path_ln));
    memcpy(&(params->entries)[entry_offset + FS_LIST_ENTRY_MIN_SIZE], &file[rel_id], path_ln);

    // normalize the separator for the other os
    for ( i = 0; i < path_ln; i++ )
    {
        if ( (params->entries)[entry_offset + FS_LIST_ENTRY_MIN_SIZE + i] == WIN_PATH_SEPARATOR )
            (params->entries)[entry_offset + FS_LIST_ENTRY_MIN_SIZE + i] = LIN_PATH_SEPARATOR;
    }

    params->entries_size += entry_size;
    params->entry_count++;
}

int buildListing(
    const char* root,
    const char* start,
    int recursive,
    uint8_t** entries,
    size_t* entries_size,
    uint32_t* entry_count
)
{
    FEnter();

    LCBParams params;
    int killed = 0;
    uint32_t act_flags = 0;

    memset(&params, 0, sizeof(params));
    params.root = root;
    params.root_ln = strlen(root);
    params.entries_capacity = LISTING_START_SIZE;
    params.entries = (uint8_t*)malloc(params.entries_capacity);
    if ( params.entries == NULL )
    {
        EPrintP("Malloc listing buffer failed! (0x%x)\n", -1);
        return -1;
    }

    if ( recursive )
        act_flags |= FILES_FLAG_RECURSIVE;
    DPrint("  act_flags: %u\n", act_flags);

    if ( !actOnFilesInDir(start, &listCB, NULL, act_flags, &params, &killed) )
    {
        EPrintP("Listing dir \"%s\" failed! (0x%x)\n", start, -3);
        free(params.entries);
        FLeave();
        return -3;
    }

    if ( params.failed )
    {
        free(params.entries);
        FLeave();
        return -2;
    }

    *entries = params.entries;
    *entries_size = params.entries_size;
    *entry_count = params.entry_count;

    DPrint("  entry_count: 0x%x\n", params.entry_count);
    DPrint("  entries_size: 0x%zx\n", params.entries_size);

    FLeave();
    return 0;
}

void printListing(uint8_t* entries, size_t entries_size, uint32_t entry_count)
{
    size_t offset = 0;
    uint32_t i;
    uint64_t file_size;
    uint16_t path_ln;

    printf("%u entries\n", entry_count);
    for ( i = 0; i < entry_count; i++ )
    {
        if ( offset + FS_LIST_ENTRY_MIN_SIZE > entries_size )
            break;
        memcpy(&file_size, &entries[offset], sizeof(file_size));
        memcpy(&path_ln, &entries[offset + 0x8], sizeof(path_ln));
        offset += FS_LIST_ENTRY_MIN_SIZE;

        if ( offset + path_ln > entries_size )
            break;
        printf("  0x%012"PRIx64"  %.*s\n", file_size, path_ln, (char*)&entries[offset]);
        offset += path_ln;
    }
}