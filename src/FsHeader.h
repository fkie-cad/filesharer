#ifndef SHARED_FS_HEADER_H
#define SHARED_FS_HEADER_H

#include "helper/env.h"

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>

#include "helper/types.h"
#include "values.h"
#if defined(_WIN32)
#include "crypto/windows/HasherCNG.h"
#elif defined(_LINUX)
#include "crypto/linux/HasherOpenSSL.h"
#endif
#include "crypto/crypto.h"

//#define FS_KEY_HEADER_BUFFER_SIZE (AES_SECRET_SIZE + AES_IV_SIZE)

#define FS_TYPE_KEY_HEADER (0x005244485f59454b) // "KEY_HDR"
#define FS_TYPE_FILE_HEADER (0x4F464E49454C4946) // "FILEINFO"
#define FS_TYPE_SIG_HEADER (0x525554414E474953) // "SIGNATUR"
#define FS_TYPE_ANSWER (0x0000524557534E41) // "ANSWER"
#define FS_TYPE_REQ_HEADER (0x005244485F514552)  // "REQ_HDR"
#define FS_TYPE_LIST_HEADER (0x4F464E495453494C) // "LISTINFO"
#define FS_TYPE_NOTICE (0x0000454349544F4E) // "NOTICE"

//
// RSA encrypted key header.
// Includes type and AES secret.
// AES secret is used for forther header and data encryption.
//

// prevent padding
#if defined(_WIN32)
#pragma pack(1)
#endif
typedef struct FsKeyHeader {
    uint64_t type;
    uint8_t secret[AES_SECRET_SIZE];
}
#ifdef _LINUX
__attribute__ ((__packed__))
#endif
FsKeyHeader, * PFsKeyHeader
;
#if defined(_WIN32)
#pragma pack()
#endif
#define FS_KEY_HEADER_SIZE (AES_SECRET_SIZE + 0x8)

typedef struct FsKeyHeaderOffsets {
    uint16_t secret;
    uint16_t type;
} FsKeyHeaderOffsets, * PFsKeyHeaderOffsets;
extern FsKeyHeaderOffsets fs_key_header_offsets;

typedef struct FsFileHeader {
    uint64_t type; // 00 | 00
    size_t file_size; // 08 | 08
    uint32_t parts_block_size; // 0C | 10 
    uint32_t parts_count; // 10 | 14
    uint32_t parts_rest; // 14 | 18
    uint16_t base_name_ln; // 18 | 1C
    uint16_t sub_dir_ln; // 1A | 1E
    uint16_t hash_ln; // 1C | 20
    const char* sub_dir; // 1E | 22
    const char* base_name;
    uint8_t* hash;
} FsFileHeader, * PFsFileHeader;
// #if defined(_64BIT)
// #define FS_FILE_HEADER_MIN_SIZE (0x22)
// #else
// #define FS_FILE_HEADER_MIN_SIZE (0x1E)
// #endif

typedef struct FsFileHeaderOffsets {
    uint16_t type;
    uint16_t file_size;
    uint16_t parts_block_size;
    uint16_t parts_count;
    uint32_t parts_rest;
    uint16_t base_name_ln;
    uint16_t sub_dir_ln;
    uint16_t hash_ln;
    uint16_t sub_dir;
    uint16_t base_name;
    uint16_t hash;
} FsFileHeaderOffsets, * PFsHeaderOffsets;

typedef struct FsSigHeader {
    uint64_t type;
    uint8_t* sig;
} FsSigHeader, * PFsSigHeader;

typedef struct FsSigHeaderOffsets {
    uint16_t type;
    uint8_t sig;
} FsSigHeaderOffsets, * PFsSigHeaderOffsets;



//extern FsHeaderOffsets fs_header_offsets;

int saveFsKeyHeader(
    PFsKeyHeader h
);

void printFsKeyHeader(
    PFsKeyHeader h, 
    char* prefix
);

size_t saveFsFileHeader(
    uint8_t* buffer, 
    uint32_t buffer_size,
    PFsFileHeader h
);

int loadFsFileHeader(
    uint8_t* buffer, 
    size_t buffer_size,
    PFsFileHeader h, 
    char* base_name, 
    uint16_t base_name_size, 
    char* sub_dir, 
    uint16_t sub_dir_size, 
    uint8_t* hash, 
    uint16_t hash_size
);

void printFsFileHeader(
    PFsFileHeader h, 
    char* prefix
);

//
// Request header.
// Sent by a get/list client in the protocol slot of a file header.
// The paths are stored as a blob of path_count NUL separated relative paths.
//

#define FS_OP_LIST (0x1)
#define FS_OP_GET (0x2)

typedef struct FsReqHeader {
    uint64_t type; // 00
    uint32_t op; // 08
    uint32_t block_size; // 0C
    uint16_t flags; // 10
    uint16_t path_count; // 12
    uint16_t path_ln; // 14
    const char* path; // 16
} FsReqHeader, * PFsReqHeader;
#define FS_REQ_HEADER_MIN_SIZE (0x16)

typedef struct FsReqHeaderOffsets {
    uint16_t type;
    uint16_t op;
    uint16_t block_size;
    uint16_t flags;
    uint16_t path_count;
    uint16_t path_ln;
    uint16_t path;
} FsReqHeaderOffsets, * PFsReqHeaderOffsets;
extern FsReqHeaderOffsets fs_req_header_offsets;

size_t saveFsReqHeader(
    uint8_t* buffer,
    uint32_t buffer_size,
    PFsReqHeader h
);

int loadFsReqHeader(
    uint8_t* buffer,
    size_t buffer_size,
    PFsReqHeader h,
    char* path,
    uint16_t path_size
);

void printFsReqHeader(
    PFsReqHeader h,
    char* prefix
);


//
// List header.
// Sent by the server in the protocol slot of a file header.
// The entry blob follows in the same block scheme as file data.
// entry := uint64_t size | uint16_t path_ln | char path[path_ln]
//

typedef struct FsListHeader {
    uint64_t type; // 00
    uint64_t data_size; // 08
    uint32_t parts_block_size; // 10
    uint32_t parts_count; // 14
    uint32_t parts_rest; // 18
    uint32_t entry_count; // 1C
} FsListHeader, * PFsListHeader;
#define FS_LIST_HEADER_SIZE (0x20)
#define FS_LIST_ENTRY_MIN_SIZE (0xA)

typedef struct FsListHeaderOffsets {
    uint16_t type;
    uint16_t data_size;
    uint16_t parts_block_size;
    uint16_t parts_count;
    uint16_t parts_rest;
    uint16_t entry_count;
} FsListHeaderOffsets, * PFsListHeaderOffsets;
extern FsListHeaderOffsets fs_list_header_offsets;

size_t saveFsListHeader(
    uint8_t* buffer,
    uint32_t buffer_size,
    PFsListHeader h
);

int loadFsListHeader(
    uint8_t* buffer,
    size_t buffer_size,
    PFsListHeader h
);




typedef struct FsAnswer {
    uint64_t type;
    size_t info;
    uint32_t code;
    uint8_t state;
} FsAnswer, * PFsAnswer;

typedef struct FsAnswerOffsets {
    uint16_t type;
    uint8_t info;
    uint8_t code;
    uint8_t state;
} FsAnswerOffsets, *PFsAnswerOffsets;

#if defined(_WIN64) || defined(_LINUX)
#define FS_ANSWER_SEND_SIZE (10)
#elif defined(_WIN32)
#define FS_ANSWER_SEND_SIZE (6)
#endif



#if defined(_WIN32)
#pragma pack(1)
#endif
typedef struct FsAad {
    uint32_t part_index;
    uint32_t part_count;
}
#ifdef _LINUX
__attribute__ ((__packed__))
#endif
FsAad, * PFsAad
;
#if defined(_WIN32)
#pragma pack()
#endif
#define FS_AAD_SIZE (sizeof(FsAad))


//extern FsAnswerOffsets fs_answer_offsets;



size_t saveFsAnswer(
    uint8_t* buffer, 
    PFsAnswer h
);

int loadFsAnswer(
    uint8_t* buffer, 
    uint32_t buffer_size, 
    PFsAnswer h
);

void printFsAnswer(
    PFsAnswer h, 
    char* prefix
);

const char* getFsErrorText(
    uint32_t code
);

void printFsError(
    uint32_t code
);

#endif
