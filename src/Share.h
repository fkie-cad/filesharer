#ifndef SHARED_SHARE_H
#define SHARED_SHARE_H

#include <stdint.h>
#include <stdlib.h>

// results of resolveSharePath
#define SHARE_PATH_ABSOLUTE   (-1) // absolute paths are not accepted
#define SHARE_PATH_TOO_LONG   (-2)
#define SHARE_PATH_UNRESOLVED (-3) // the path could not be resolved
#define SHARE_PATH_OUTSIDE    (-4) // resolves outside of the share
#define SHARE_PATH_SUB_DIR    (-5) // sub dirs are not shared
#define SHARE_PATH_NOT_FOUND  (-6)
#define SHARE_PATH_NO_ROOT    (-7) // no shared dir set

/**
 * Resolve a client supplied relative path against the shared root dir.
 * Rejects absolute paths and everything leaving root after symlink resolution.
 * If allow_sub is 0, only entries directly in root are accepted.
 *
 * @param root char* the absolute, slash cropped root dir
 * @param rel char* the client supplied relative path, "" or "." for root itself
 * @param full_path char* out buffer of full_path_size bytes
 * @param full_path_size uint32_t
 * @param allow_sub int sub dirs are part of the share
 * @return int 0 on success
 */
int resolveSharePath(
    const char* root,
    const char* rel,
    char* full_path,
    uint32_t full_path_size,
    int allow_sub
);

/**
 * Collect all shared files below start into an allocated entry blob.
 * Caller has to free *entries.
 * entry := uint64_t size | uint16_t path_ln | char path[path_ln]
 * The paths are relative to root and always use the linux separator.
 *
 * @param root char* the absolute root dir, entries outside are skipped
 * @param start char* the absolute dir to start in, inside of root
 * @param recursive int descend into sub dirs
 * @return int 0 on success
 */
int buildListing(
    const char* root,
    const char* start,
    int recursive,
    uint8_t** entries,
    size_t* entries_size,
    uint32_t* entry_count
);

/**
 * Print a received entry blob.
 */
void printListing(
    uint8_t* entries,
    size_t entries_size,
    uint32_t entry_count
);

#endif
