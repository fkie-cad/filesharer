#include "string.h"

#include "FsHeader.h"
#include "helper/print.h"
#include "inc/cross.h"

FsKeyHeaderOffsets fs_key_header_offsets = {
    .type = 0,
    .secret = 8
};

int saveFsKeyHeader(
    PFsKeyHeader h
)
{
//    uint64_t type = FS_TYPE_KEY_HEADER;
//    uint8_t* buffer = (uint8_t*)h;
    int s;
//    memset(buffer, 0, BUFFER_SIZE);

    h->type = FS_TYPE_KEY_HEADER;

    s = generateSecret(h->secret, AES_SECRET_SIZE);
    if ( s != 0 )
    {
        printf("ERROR (0x%x): Generating secret failed!\n", s);
        return s;
    }
//#ifdef DEBUG_PRINT
//    printf("secret                 ");
//    printMemory(h->secret, AES_SECRET_SIZE, 0x10, 0);
//#endif

    return 0;
}

void printFsKeyHeader(
    PFsKeyHeader h,
    char* prefix
)
{
    uint16_t i;
    printf("%ssecret: ", prefix);
    for ( i = 0; i < AES_SECRET_SIZE; i++ )
        printf("%02x ", h->secret[i]);
    printf("\n");
}


#if defined(_64BIT)
FsFileHeaderOffsets fs_f_header_offsets = {
    .type = 0,
    .file_size = 8,
    .parts_block_size = 16,
    .parts_count = 20,
    .parts_rest = 24,
    .base_name_ln = 28,
    .sub_dir_ln = 30,
    .hash_ln = 32,
    .sub_dir = 34,
    .base_name = 34, // + sub_dir_ln
    .hash = 34
};
#elif defined(_32BIT)
FsFileHeaderOffsets fs_f_header_offsets = {
    .type = 0,
    .file_size = 8,
    .parts_block_size = 12,
    .parts_count = 16,
    .parts_rest = 20,
    .base_name_ln = 24,
    .sub_dir_ln = 26,
    .hash_ln = 28,
    .sub_dir = 30,
    .base_name = 30, // + sub_dir_ln
    .hash = 30
};
#endif


size_t saveFsFileHeader(
    uint8_t* buffer,
    uint32_t buffer_size,
    PFsFileHeader h
)
{
    uint64_t type = FS_TYPE_FILE_HEADER;
    size_t offset = 0;
    memset(buffer, 0, buffer_size);

    size_t recv_size = fs_f_header_offsets.sub_dir + h->sub_dir_ln + h->base_name_ln + h->hash_ln;
    if ( recv_size > buffer_size )
    {
#ifdef ERROR_PRINT
        printf("ERROR: Header to big for predefined buffer!\n");
#endif
        return 0;
    }

    memcpy(&buffer[fs_f_header_offsets.type], &type, sizeof(h->type));
    memcpy(&buffer[fs_f_header_offsets.file_size], &(h->file_size), sizeof(h->file_size));
    memcpy(&buffer[fs_f_header_offsets.parts_block_size], &(h->parts_block_size), sizeof(h->parts_block_size));
    memcpy(&buffer[fs_f_header_offsets.parts_count], &(h->parts_count), sizeof(h->parts_count));
    memcpy(&buffer[fs_f_header_offsets.parts_rest], &(h->parts_rest), sizeof(h->parts_rest));
    memcpy(&buffer[fs_f_header_offsets.base_name_ln], &(h->base_name_ln), sizeof(h->base_name_ln));
    memcpy(&buffer[fs_f_header_offsets.sub_dir_ln], &(h->sub_dir_ln), sizeof(h->sub_dir_ln));
    memcpy(&buffer[fs_f_header_offsets.hash_ln], &(h->hash_ln), sizeof(h->hash_ln));
    memcpy(&buffer[fs_f_header_offsets.sub_dir], h->sub_dir, h->sub_dir_ln);
    offset = fs_f_header_offsets.sub_dir+h->sub_dir_ln;
    memcpy(&buffer[offset], h->base_name, h->base_name_ln);
    offset += h->base_name_ln;
    memcpy(&buffer[offset], h->hash, h->hash_ln);

    return offset + h->hash_ln;
}

/*
 * Load buffer into header. 
 * 
 */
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
)
{
    size_t offset = 0;
    
    memset(base_name, 0, base_name_size);
    memset(sub_dir, 0, sub_dir_size);
    memset(hash, 0, hash_size);


    DPrint("buffer_size: 0x%zx\n", buffer_size);
    DPrint("minsize1: 0x%x\n", (fs_f_header_offsets.sub_dir));
    if ( buffer_size < fs_f_header_offsets.sub_dir )
        return -1;
    
    size_t expected_size = fs_f_header_offsets.sub_dir + *(uint16_t*)&buffer[fs_f_header_offsets.sub_dir_ln] + *(uint16_t*)&buffer[fs_f_header_offsets.base_name_ln] + *(uint16_t*)&buffer[fs_f_header_offsets.hash_ln];
    DPrint("expected_size: 0x%zx\n", expected_size);
    if ( buffer_size < expected_size )
        return -1;

    memcpy(&(h->type), &buffer[fs_f_header_offsets.type], sizeof(h->type));
    memcpy(&(h->file_size), &buffer[fs_f_header_offsets.file_size], sizeof(h->file_size));
    memcpy(&(h->parts_block_size), &buffer[fs_f_header_offsets.parts_block_size], sizeof(h->parts_block_size));
    memcpy(&(h->parts_count), &buffer[fs_f_header_offsets.parts_count], sizeof(h->parts_count));
    memcpy(&(h->parts_rest), &buffer[fs_f_header_offsets.parts_rest], sizeof(h->parts_rest));
    memcpy(&(h->base_name_ln), &buffer[fs_f_header_offsets.base_name_ln], sizeof(h->base_name_ln));
    if ( h->base_name_ln >= base_name_size )
        h->base_name_ln = base_name_size - 1;
    memcpy(&(h->sub_dir_ln), &buffer[fs_f_header_offsets.sub_dir_ln], sizeof(h->sub_dir_ln));
    if ( h->sub_dir_ln >= sub_dir_size )
        h->sub_dir_ln = sub_dir_size - 1;
    memcpy(&(h->hash_ln), &buffer[fs_f_header_offsets.hash_ln], sizeof(h->hash_ln));
    if ( h->hash_ln > hash_size )
        h->hash_ln = hash_size;
    memcpy(sub_dir, (char*)&buffer[fs_f_header_offsets.sub_dir], h->sub_dir_ln);
    offset = fs_f_header_offsets.sub_dir + h->sub_dir_ln;
    memcpy(base_name, (char*)&buffer[offset], h->base_name_ln);
    offset += h->base_name_ln;
    memcpy(hash, &buffer[offset], h->hash_ln);
    h->sub_dir= sub_dir;
    h->base_name = base_name;
    h->hash = hash;

    return 0;
}

void printFsFileHeader(
    PFsFileHeader h,
    char* prefix
)
{
    printf("%sfile_size: 0x%zx\n", prefix, h->file_size);
    printf("%spartsBlockSize: 0x%x\n", prefix, h->parts_block_size);
    printf("%spartsNr: 0x%x\n", prefix, h->parts_count);
    printf("%spartsRest: 0x%x\n", prefix, h->parts_rest);
    printf("%ssub_dir: %.*s (0x%x)\n", prefix, h->sub_dir_ln, h->sub_dir, h->sub_dir_ln);
    printf("%sbase_name: %s (0x%x)\n", prefix, h->base_name, h->base_name_ln);
    if ( h->hash_ln > 0 )
        printHash(h->hash, h->hash_ln, "  hash: ", "\n");
    else
        printf("%scheck_hash: %s\n", prefix, "disabled");
}

FsReqHeaderOffsets fs_req_header_offsets = {
    .type = 0x00,
    .op = 0x08,
    .block_size = 0x0C,
    .flags = 0x10,
    .path_count = 0x12,
    .path_ln = 0x14,
    .path = 0x16
};

size_t saveFsReqHeader(
    uint8_t* buffer,
    uint32_t buffer_size,
    PFsReqHeader h
)
{
    uint64_t type = FS_TYPE_REQ_HEADER;
    size_t req_size = (size_t)fs_req_header_offsets.path + h->path_ln;

    if ( req_size > buffer_size )
    {
#ifdef ERROR_PRINT
        printf("ERROR: Request header to big for predefined buffer!\n");
#endif
        return 0;
    }
    memset(buffer, 0, buffer_size);

    memcpy(&buffer[fs_req_header_offsets.type], &type, sizeof(h->type));
    memcpy(&buffer[fs_req_header_offsets.op], &(h->op), sizeof(h->op));
    memcpy(&buffer[fs_req_header_offsets.block_size], &(h->block_size), sizeof(h->block_size));
    memcpy(&buffer[fs_req_header_offsets.flags], &(h->flags), sizeof(h->flags));
    memcpy(&buffer[fs_req_header_offsets.path_count], &(h->path_count), sizeof(h->path_count));
    memcpy(&buffer[fs_req_header_offsets.path_ln], &(h->path_ln), sizeof(h->path_ln));
    if ( h->path_ln > 0 )
        memcpy(&buffer[fs_req_header_offsets.path], h->path, h->path_ln);

    return req_size;
}

int loadFsReqHeader(
    uint8_t* buffer,
    size_t buffer_size,
    PFsReqHeader h,
    char* path,
    uint16_t path_size
)
{
    size_t expected_size;

    memset(path, 0, path_size);

    if ( buffer_size < fs_req_header_offsets.path )
        return -1;

    expected_size = (size_t)fs_req_header_offsets.path + *(uint16_t*)&buffer[fs_req_header_offsets.path_ln];
    DPrint("expected_size: 0x%zx\n", expected_size);
    if ( buffer_size < expected_size )
        return -1;

    memcpy(&(h->type), &buffer[fs_req_header_offsets.type], sizeof(h->type));
    memcpy(&(h->op), &buffer[fs_req_header_offsets.op], sizeof(h->op));
    memcpy(&(h->block_size), &buffer[fs_req_header_offsets.block_size], sizeof(h->block_size));
    memcpy(&(h->flags), &buffer[fs_req_header_offsets.flags], sizeof(h->flags));
    memcpy(&(h->path_count), &buffer[fs_req_header_offsets.path_count], sizeof(h->path_count));
    memcpy(&(h->path_ln), &buffer[fs_req_header_offsets.path_ln], sizeof(h->path_ln));
    // keep room for a terminating 0 of the last path
    if ( h->path_ln >= path_size )
        h->path_ln = path_size - 1;
    memcpy(path, (char*)&buffer[fs_req_header_offsets.path], h->path_ln);
    h->path = path;

    return 0;
}

void printFsReqHeader(
    PFsReqHeader h,
    char* prefix
)
{
    uint16_t i;
    size_t offset = 0;

    printf("%sop: %s\n", prefix, (h->op==FS_OP_LIST) ? "list" : ((h->op==FS_OP_GET) ? "get" : "unknown"));
    printf("%sblock_size: 0x%x\n", prefix, h->block_size);
    printf("%sflags: 0x%x\n", prefix, h->flags);
    printf("%spath_count: 0x%x\n", prefix, h->path_count);
    for ( i = 0; i < h->path_count && offset < h->path_ln; i++ )
    {
        printf("%spath: %s\n", prefix, &(h->path)[offset]);
        offset += strlen(&(h->path)[offset]) + 1;
    }
}


FsListHeaderOffsets fs_list_header_offsets = {
    .type = 0x00,
    .data_size = 0x08,
    .parts_block_size = 0x10,
    .parts_count = 0x14,
    .parts_rest = 0x18,
    .entry_count = 0x1C
};

size_t saveFsListHeader(
    uint8_t* buffer,
    uint32_t buffer_size,
    PFsListHeader h
)
{
    uint64_t type = FS_TYPE_LIST_HEADER;

    if ( buffer_size < FS_LIST_HEADER_SIZE )
    {
#ifdef ERROR_PRINT
        printf("ERROR: List header to big for predefined buffer!\n");
#endif
        return 0;
    }
    memset(buffer, 0, buffer_size);

    memcpy(&buffer[fs_list_header_offsets.type], &type, sizeof(h->type));
    memcpy(&buffer[fs_list_header_offsets.data_size], &(h->data_size), sizeof(h->data_size));
    memcpy(&buffer[fs_list_header_offsets.parts_block_size], &(h->parts_block_size), sizeof(h->parts_block_size));
    memcpy(&buffer[fs_list_header_offsets.parts_count], &(h->parts_count), sizeof(h->parts_count));
    memcpy(&buffer[fs_list_header_offsets.parts_rest], &(h->parts_rest), sizeof(h->parts_rest));
    memcpy(&buffer[fs_list_header_offsets.entry_count], &(h->entry_count), sizeof(h->entry_count));

    return FS_LIST_HEADER_SIZE;
}

int loadFsListHeader(
    uint8_t* buffer,
    size_t buffer_size,
    PFsListHeader h
)
{
    if ( buffer_size < FS_LIST_HEADER_SIZE )
        return -1;

    memcpy(&(h->type), &buffer[fs_list_header_offsets.type], sizeof(h->type));
    memcpy(&(h->data_size), &buffer[fs_list_header_offsets.data_size], sizeof(h->data_size));
    memcpy(&(h->parts_block_size), &buffer[fs_list_header_offsets.parts_block_size], sizeof(h->parts_block_size));
    memcpy(&(h->parts_count), &buffer[fs_list_header_offsets.parts_count], sizeof(h->parts_count));
    memcpy(&(h->parts_rest), &buffer[fs_list_header_offsets.parts_rest], sizeof(h->parts_rest));
    memcpy(&(h->entry_count), &buffer[fs_list_header_offsets.entry_count], sizeof(h->entry_count));

    return 0;
}

FsSigHeaderOffsets fs_sig_header_offsets = {
    .type = 0,
    .sig = 8
};


#if defined(_64BIT)
FsAnswerOffsets fs_answer_offsets = {
    .type = 0,
    .info = 8,
    .code = 16,
    .state = 20
};
#elif defined(_32BIT)
FsAnswerOffsets fs_answer_offsets = {
    .type = 0,
    .info = 2,
    .code = 6,
    .state = 10
};
#endif



size_t saveFsAnswer(uint8_t* buffer, PFsAnswer a)
{
    uint64_t type = ( a->type != 0 ) ? a->type : FS_TYPE_ANSWER;
    size_t answer_size = fs_answer_offsets.state + member_size(FsAnswer, state);
    memset(buffer, 0, answer_size);

    memcpy(&buffer[fs_answer_offsets.type], &type, sizeof(a->type));
    memcpy(&buffer[fs_answer_offsets.info], &(a->info), sizeof(a->info));
    memcpy(&buffer[fs_answer_offsets.code], &(a->code), sizeof(a->code));
    memcpy(&buffer[fs_answer_offsets.state], &(a->state), sizeof(a->state));

    return answer_size;
}

int loadFsAnswer(uint8_t* buffer, uint32_t buffer_size, PFsAnswer a)
{
    if ( buffer_size < fs_answer_offsets.state + member_size(FsAnswer, state) )
    {
        DPrint("loadFsAnswer::buffer size too small: 0x%x < 0x%x\n", buffer_size, (uint32_t)(fs_answer_offsets.state+sizeof(a->state)));
        return -1;
    }
    memcpy(&(a->type), &buffer[fs_answer_offsets.type], sizeof(a->type));
    memcpy(&(a->info), &buffer[fs_answer_offsets.info], sizeof(a->info));
    memcpy(&(a->code), &buffer[fs_answer_offsets.code], sizeof(a->code));
    memcpy(&(a->state), &buffer[fs_answer_offsets.state], sizeof(a->state));

    return 0;
}

void printFsAnswer(PFsAnswer a, char* prefix)
{
    printf("%sstate: %u\n", prefix, a->state);
    printf("%scode: 0x%x\n", prefix, a->code);
    printf("%sinfo: 0x%zx\n", prefix, a->info);
}

const char* getFsErrorText(uint32_t code)
{
    switch ( code )
    {
        case FS_PACKET_SUCCESS: return "Success.";
        case FS_ERROR_RECV_HEADER: return "Header receiving failed!";
        case FS_ERROR_WRONG_HEADER_SIZE: return "Wrong header size!";
        case FS_ERROR_WRONG_HEADER_TYPE: return "Wrong header type!";
        case FS_ERROR_CREATE_FILE: return "Creating file failed!";
        case FS_ERROR_WRITE_FILE: return "Writing file failed!";
        case FS_ERROR_CREATE_DIR: return "Creating directory failed!";
        case FS_ERROR_ALLOC_FILE_BUFFER: return "Allocating file buffer failed!";
        case FS_ERROR_NULL_FILE_BUFFER: return "No file buffer!";
        case FS_ERROR_FILE_PATH_TOO_BIG: return "File path too long!";
        case FS_ERROR_INVALID_SIZE: return "Invalid size!";
        case FS_ERROR_PATH_NOT_FOUND: return "Path not found!";
        case FS_ERROR_PATH_FORBIDDEN: return "Path is not shared!";
        case FS_ERROR_NOT_SHARING: return "Server does not share files!";
        case FS_ERROR_WRONG_REQUEST: return "Invalid request!";
        case FS_ERROR_LIST_FAILED: return "Listing failed!";
        case FS_ERROR_OPEN_FILE: return "Opening file failed!";
        case FS_ERROR_DECRYPT_AES_KEY: return "Decrypting AES key failed!";
        case FS_ERROR_GENERATE_AES_KEY: return "Generating AES key failed!";
        case FS_ERROR_DECRYPT_FILE_HEADER: return "Decrypting file header failed!";
        case FS_ERROR_DECRYPT_FILE_DATA: return "Decrypting file data failed!";
        default: return "Unknown error!";
    }
}

void printFsError(uint32_t code)
{
    printf("ERROR (0x%x): %s\n", code, getFsErrorText(code));
}
