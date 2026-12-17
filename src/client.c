#include "helper/env.h"

#if defined(_WIN32)
    #include "warnings.h"
    #include "net/winSock.h"
#elif defined(_LINUX)
    #include "net/linSock.h"
#endif
#include "net/sock.h"

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <inttypes.h>
#if defined(_LINUX)
#include <errno.h>
#endif



#include "helper/types.h"
#include "helper/print.h"
#if defined(_WIN32)
#include "files/filesW.h"
#include "crypto/windows/HasherCNG.h"
#elif defined(_LINUX)
#include "files/FilesL.h"
#include "crypto/linux/HasherOpenSSL.h"
#endif
#include "crypto/crypto.h"
#include "FsHeader.h"
#include "flags.h"
#include "transfer.h"

// callback params struct for directory sharing
typedef struct _FCBParams {
    SOCKET sock;
    const char* start_dir;
    uint16_t flags;
    bool killed;
    int s; // the error that broke the stream
} FCBParams, *PFCBParams;


#define APP_NAME "FsClient"


static uint8_t gBuffer[BUFFER_SIZE];
static uint32_t enc_block_buffer_size = STD_BLOCK_SIZE; // has to be \in [PAGE_SIZE, ULONG_MAX]

// the transaction key of a serve transaction, restored after each file
static uint8_t transaction_secret[AES_SECRET_SIZE];
static bool has_transaction_secret = false;
static uint32_t key_header_index = 0;

// file counts of the current send or serve run
static uint32_t files_sent = 0;
static uint32_t files_failed = 0;

#define REQ_PATH_MAX_SIZE (0x800)



int sendFile(
    const char* file_path, 
    const char* base_name, 
    uint16_t sd_id, 
    uint16_t sd_ln, 
    SOCKET s, 
    uint16_t flags
);

int sendBytes(
    SOCKET sock, 
    uint8_t* buffer, 
    size_t* data_bytes_sent, 
    uint32_t bytes_size, 
    size_t data_full_size
);

int loadBlockIntoBuffer(
    FILE* file, 
    size_t offset, 
    uint8_t* buffer, 
    uint32_t read_size, 
    uint32_t buffer_size, 
    bool is_encrypted,
    uint32_t part_index, 
    uint32_t part_count
);

int sendDir(
    const char* dir_path, 
    SOCKET s, 
    uint16_t flags
);

void fileCB(
    char* file, 
    char* base_name, 
    void* p
);

bool receiveAnswer(
    PFsAnswer answer, 
    SOCKET sock, 
    bool is_encrypted
);

int sendBlockChunks(
    SOCKET sock, 
    uint8_t* buffer, 
    size_t buffer_size, 
    size_t* data_bytes_sent, 
    size_t data_full_size
);

int runRequestClient(
    int argc, 
    char** argv, 
    int start_i, 
    SOCKET sock, 
    uint16_t flags, 
    char* out_dir
);

static int sendSkipNotice(
    SOCKET sock, 
    uint16_t flags, 
    uint32_t code, 
    size_t info
);

int runClient(
    int argc,
    char** argv,
    int start_i,
    uint32_t block_size,
    SOCKET sock,
    PADDRINFOA addr_info,
    uint16_t flags, 
    char* out_dir
)
{
    FEnter();
    
    bool s = 0;
    size_t cb = 0;

    int nr_of_files;
    int i;
    int j;

    char path[MAX_PATH];
    char* base_name = NULL;
    
    if ( (flags & FLAG_SEND) && start_i >= argc )
        return -1;

    nr_of_files = argc - start_i;
    enc_block_buffer_size = block_size;



    //
    // check block size

    if ( enc_block_buffer_size < BUFFER_SIZE )
    {
        enc_block_buffer_size = BUFFER_SIZE;
        printf("Block size too small! Setting to 0x%x!\n", enc_block_buffer_size);
    }

    //if ( enc_block_buffer_size > UINT32_MAX )
    //{
    //    enc_block_buffer_size = STD_BLOCK_SIZE;
    //    printf("Block size too big! Setting to 0x%x!\n", enc_block_buffer_size);
    //}

    printf("\n");


    //
    // connect

    s = connectSock(sock, addr_info);
    if ( s != 0 )
    {
        goto clean;
    }

    //
    // get/list request or file loop

    if ( !(flags & FLAG_SEND) )
    {
        s = runRequestClient(argc, argv, start_i, sock, flags, out_dir);
        goto done;
    }
    
    resetSendStats();
    
    for ( i = start_i, j=1; i < argc; i++, j++ )
    {
        DPrint("argv[%d]: %s\n", i, argv[i]);
        printf("Path %d / %d : %s\n", j, nr_of_files, argv[i]);

        if ( strnlen(argv[i], MAX_PATH) >= MAX_PATH )
            argv[i][MAX_PATH - 1] = 0;
        
        memset(path, 0, MAX_PATH);
        cb = getFullPathName(argv[i], MAX_PATH, path, &base_name);
        if ( !cb )
        {
            s = getLastError();
            EPrintP("Get full path failed! (0x%x)\n", s);
            break;
        }
        cropTrailingSlash(path);
        DPrint("  path: %s\n", path);
        DPrint("  base_name: %s\n", base_name);

        if ( fileExists(path) )
        {
            s = sendFile(path, base_name, 0, 0, sock, flags);
            if ( s == SEND_FILE_SKIPPED )
                s = sendSkipNotice(sock, flags, FS_ERROR_OPEN_FILE, (size_t)j);
        }
        else if ( dirExists(path) )
        {
            s = sendDir(path, sock, flags);
        }
        else
        {
            EPrintP("Path \"%s\" does not exist! (0x%x)\n", path, -1);
            files_failed++;
            s = sendSkipNotice(sock, flags, FS_ERROR_PATH_NOT_FOUND, (size_t)j);
        }

        // a skipped file left nothing on the wire, anything else broke the stream
        if ( s < 0 )
            break;
        s = 0;
    }

    printSendStats();
    
done:

    printf("Bye.\n");

clean:
    shutdown(sock, SD_BOTH);

    FLeave();
    return s;
}

void setBlockSize(uint32_t block_size)
{
    enc_block_buffer_size = ( block_size < BUFFER_SIZE ) ? BUFFER_SIZE : block_size;
    DPrint("enc_block_buffer_size: 0x%x\n", enc_block_buffer_size);
}

void clearTransactionSecret(void)
{
    memset(transaction_secret, 0, AES_SECRET_SIZE);
    has_transaction_secret = false;
    key_header_index = 0;
}

void setTransactionSecret(const uint8_t* secret, uint32_t secret_ln)
{
    if ( secret == NULL || secret_ln != AES_SECRET_SIZE )
    {
        clearTransactionSecret();
        return;
    }
    memcpy(transaction_secret, secret, AES_SECRET_SIZE);
    has_transaction_secret = true;
    key_header_index = 0;
}

/*
 * Send a fresh key header and switch to the key it carries.
 * RSA wrapped in send direction, AES wrapped with the transaction key in serve direction,
 * where the index binds the header to its position in the transaction.
 */
static int sendKeyHeader(SOCKET sock, uint16_t flags, PFsKeyHeader key_header)
{
    FEnter();

    sendlen_t bytes_sent;
    FsAnswer answer;
    uint8_t* buffer_ptr = NULL;
    uint8_t nonce[AES_GCM_NONCE_SIZE];
    uint32_t key_buffer_size;
    uint32_t key_aad;
    size_t send_size;
    int errsv;
    int s;

    s = saveFsKeyHeader(key_header);
    if ( s != 0 )
    {
        EPrintP("saveFsKeyHeader failed! (0x%x)\n", s);
        goto clean;
    }

#ifdef DEBUG_PRINT
    DPrint("key header:\n");
    printFsKeyHeader(key_header, "  ");
#endif

    if ( flags & FLAG_AES_KEY_WRAP )
    {
        s = generateNonce(nonce, AES_GCM_NONCE_SIZE);
        if ( s != 0 )
        {
            EPrintP("Generating Nonce failed! (0x%x)\n", s);
            goto clean;
        }
        // prefix data with nonce [0:11] (tag goes to [12:27])
        memcpy(gBuffer, nonce, AES_GCM_NONCE_SIZE);

        buffer_ptr = &gBuffer[AES_GCM_PREFIX_SIZE];
        memcpy(buffer_ptr, key_header, FS_KEY_HEADER_SIZE);
        key_buffer_size = BUFFER_SIZE - AES_GCM_PREFIX_SIZE;
        key_aad = key_header_index;

        s = encryptData(
            buffer_ptr, 
            FS_KEY_HEADER_SIZE, 
            &buffer_ptr, 
            &key_buffer_size, 
            nonce, 
            AES_GCM_NONCE_SIZE, 
            &gBuffer[AES_GCM_NONCE_SIZE], 
            AES_GCM_TAG_SIZE, 
            (uint8_t*)&key_aad, 
            (uint32_t)sizeof(key_aad)
        );
        if ( s != 0 )
        {
            EPrintP("Encrypting key header failed! (0x%x)\n", s);
            goto clean;
        }
        send_size = AES_GCM_PREFIX_SIZE + key_buffer_size;
        key_header_index++;
    }
    else
    {
        key_buffer_size = BUFFER_SIZE;
        buffer_ptr = (uint8_t*)gBuffer;
        s = encryptKey(
            (uint8_t*)key_header, 
            FS_KEY_HEADER_SIZE,
            &buffer_ptr, 
            &key_buffer_size
        );
        if ( s != 0 )
        {
            EPrintP("Encrypting key header failed! (0x%x)\n", s);
            goto clean;
        }
        send_size = key_buffer_size;
    }

    // Install the fresh key only after the header has been wrapped with the old one.
    s = generateAESKey(key_header->secret, AES_SECRET_SIZE);
    if ( s != 0 )
    {
        EPrintP("Generating AES key failed! (0x%x)\n", s);
        goto clean;
    }

    DPrint("encrypted key header\n");
    DPrintMemCol8(gBuffer, send_size, 0);

    bytes_sent = send(sock, (char*)gBuffer, (int)send_size, 0);
    if ( bytes_sent < 0 )
    {
        errsv = getLastSError();
        EPrintP("Send key header failed! (0x%x)\n", errsv);
        s = -1;
        goto clean;
    }
    DPrint("Bytes sent 0x%x\n", (int)bytes_sent);
    DPrint("Waiting for answer.\n");

    // Wait for key-header-received answer to keep it separated
    s = receiveAnswer(&answer, sock, true);

clean:
    FLeave();
    return s;
}

/*
 * Tell the receiver that a path or file meant to be sent was skipped.
 * Only valid while nothing of it was sent, so the stream is still in sync.
 * In send direction every item starts with its own RSA wrapped key header,
 * so an encrypted notice gets one too. A serving sender is still on the transaction key.
 *
 * @return 0, or a negative error: the stream is broken
 */
static int sendSkipNotice(SOCKET sock, uint16_t flags, uint32_t code, size_t info)
{
    FsKeyHeader key_header;
    bool is_encrypted = IS_ENCRYPTED(flags);
    bool own_key = is_encrypted && !(flags & FLAG_AES_KEY_WRAP);
    int s = 0;

    memset(&key_header, 0, sizeof(key_header));

    if ( own_key )
    {
        s = sendKeyHeader(sock, flags, &key_header);
        if ( s != 0 )
            goto clean;
    }

    s = sendNotice(code, info, sock, is_encrypted);

clean:
    memset(&key_header, 0, sizeof(key_header));
    if ( own_key )
        delete_AESKey();

    return ( s > 0 ) ? -1 : s;
}

int sendFile(const char* file_path, const char* base_name, uint16_t sd_id, uint16_t sd_ln, SOCKET sock, uint16_t flags)
{
    sendlen_t bytes_sent;
    size_t file_bytes_sent;

    FsKeyHeader key_header;
    FsFileHeader file_header;
    FsAnswer answer;

    bool is_encrypted = IS_ENCRYPTED(flags);
    uint32_t header_size;
    size_t buffer_size;
    uint32_t header_enc_size; // in/out length of the encrypted file header, keeps buffer_size for the blocks
    size_t send_size;
    int errsv;
    int s;

    size_t enc_file_size = 0;
    uint32_t enc_part_i;
    uint32_t enc_parts;
    uint32_t enc_rest;
    uint32_t enc_data_max_size = 0;
    bool committed = false; // something was sent, the receiver expects this file
        
    FILE* file = NULL;
    uint8_t* file_buffer = NULL;
    size_t file_offset;

    uint8_t hash[SHA256_BYTES_LN];
    uint8_t nonce[AES_GCM_NONCE_SIZE];

    uint32_t gBuffer_file_header_offset = 0;
    uint8_t* gBuffer_file_header_ptr = NULL;
    uint8_t* gBuffer_tag_ptr = NULL;
    uint32_t gBuffer_rest_size = BUFFER_SIZE;

    printf("send: %s\n", file_path);
    
    memset(&key_header, 0, sizeof(key_header));
    memset(&file_header, 0, sizeof(file_header));

    if ( flags&FLAG_CHECK_FILE_HASH )
    {
        memset(hash, 0, SHA256_BYTES_LN);
        printf("Calculating hash...");
        s = sha256File(file_path, hash, SHA256_BYTES_LN);
        if ( s != 0 )
        {
            EPrintP("Calculating hash failed! (0x%x)\n", s);
            goto exit;
        }
        printf("\r");
    }
    
    

    // 
    // file and block size calculations

    s = getFileSize(file_path, &file_header.file_size);
    if ( s != 0 || file_header.file_size == 0 )
    {
        printf("INFO: File size is 0!\n");
        if ( s == 0 ) s = -1;
        goto exit;
    }


    if ( is_encrypted )
    {
        enc_data_max_size = enc_block_buffer_size - AES_GCM_PREFIX_SIZE; // nonce + tag
        enc_parts = (uint32_t)(file_header.file_size / enc_data_max_size);
        enc_rest = (uint32_t)(file_header.file_size % enc_data_max_size);
        enc_file_size = ( enc_parts * (size_t)enc_block_buffer_size ) + ( enc_rest ? AES_GCM_PREFIX_SIZE + enc_rest : 0 );

        gBuffer_file_header_offset = AES_GCM_PREFIX_SIZE;
        gBuffer_file_header_ptr = &gBuffer[gBuffer_file_header_offset];
        gBuffer_tag_ptr = &gBuffer[AES_GCM_NONCE_SIZE]; // [12:27]
        gBuffer_rest_size -= AES_GCM_PREFIX_SIZE;
    }
    else
    {
        enc_data_max_size = enc_block_buffer_size;
        enc_parts = (uint32_t)(file_header.file_size / enc_data_max_size);
        enc_rest = (uint32_t)(file_header.file_size % enc_data_max_size);
        enc_file_size = file_header.file_size;
        
        gBuffer_file_header_ptr = &gBuffer[0];
        //gBuffer_file_header_offset = 0;
        //gBuffer_rest_size = BUFFER_SIZE;
    }

    DPrint("enc_data_max_size: 0x%x\n", enc_data_max_size);
    DPrint("enc_file_size: 0x%zx\n", enc_file_size);
    DPrint("enc_parts: 0x%x\n", enc_parts);
    DPrint("enc_rest: 0x%x\n", enc_rest);
    DPrint("gBuffer_rest_size: 0x%x\n", gBuffer_rest_size);
    DPrint("gBuffer_file_header_offset: 0x%x\n", gBuffer_file_header_offset);
    DPrint("gBuffer_file_header_ptr: %p\n", gBuffer_file_header_ptr);
    //
    // Prepare everything that can fail before anything is sent:
    // after the first header the receiver is committed to this file.

    buffer_size = (file_header.file_size > enc_data_max_size) 
                    ? enc_block_buffer_size 
                    : ( is_encrypted ? AES_GCM_PREFIX_SIZE : 0 ) + (uint32_t)file_header.file_size;
    file_buffer = (uint8_t*)malloc(buffer_size);
    if ( file_buffer == NULL )
    {
        EPrintP("malloc file_buffer failed! (0x%x)\n", getLastError());
        s = -1;
        goto exit;
    }
    DPrint("buffer of 0x%zx bytes allocated.\n", buffer_size);

    errno = 0;
    file = fopen(file_path, "rb");
    errsv = errno;
    if ( file == NULL )
    {
        // exit already got two newlines
        EPrintP("Can't open file \"%s\"! (0x%x)", file_path, errsv);
        s = -2;
        goto exit;
    }

    committed = true;


    //
    // send key header (AES secret)

    if ( is_encrypted )
    {
        s = sendKeyHeader(sock, flags, &key_header);
        if ( s != 0 )
            goto exit;
        DPrint("Answer OK.\n");
        DPrint("Sending file header.\n");
    }

    //
    // send file header

    if ( is_encrypted )
    {
        //
        // generate iv for file header

        s = generateNonce(nonce, AES_GCM_NONCE_SIZE);
        if ( s != 0 )
        {
            EPrintP("Generating Nonce failed! (0x%x)\n", s);
            goto exit;
        }
        // prefix data with nonce [0:11] (tag goes to [12:27])
        memcpy(gBuffer, nonce, AES_GCM_NONCE_SIZE);
    }
    // fill file header
    file_header.parts_block_size = enc_block_buffer_size;
    file_header.parts_count = enc_parts;
    file_header.parts_rest = ( is_encrypted ) ? ( enc_rest ? AES_GCM_PREFIX_SIZE + enc_rest : 0 ) : enc_rest;
    file_header.hash_ln = (flags&FLAG_CHECK_FILE_HASH) ? SHA256_BYTES_LN : 0;
    file_header.hash = (flags&FLAG_CHECK_FILE_HASH) ? hash : NULL;
    file_header.base_name_ln = (uint16_t)strlen(base_name);
    file_header.sub_dir_ln = sd_ln;
    file_header.sub_dir = &file_path[sd_id];
    file_header.base_name = (char*)base_name;
    header_size = (uint32_t)saveFsFileHeader(gBuffer_file_header_ptr, gBuffer_rest_size, &file_header);
    printf("header (0x%x):                \n", header_size);
    printFsFileHeader(&file_header, "  ");
    
    // encrypt file header
    if ( is_encrypted )
    {
        DPrint("file header\n");
        DPrintMemCol8(gBuffer_file_header_ptr, header_size, 0);

        header_enc_size = gBuffer_rest_size;
        s = encryptData(
            gBuffer_file_header_ptr, 
            header_size, 
            &gBuffer_file_header_ptr, 
            &header_enc_size, 
            nonce, 
            AES_GCM_NONCE_SIZE,
            gBuffer_tag_ptr,
            AES_GCM_TAG_SIZE,
            NULL,
            0
        );
        if ( s != 0 )
        {
            EPrintP("\nEncrypting file header failed! (0x%x)\n", s);
            goto exit;
        }
        DPrint("encrypted file header (0x%x)\n", header_enc_size);
        DPrintMemCol8(gBuffer_file_header_ptr, header_enc_size, 0);
        send_size = AES_GCM_PREFIX_SIZE + header_enc_size;
    }
    else
    {
        send_size = header_size;
    }
    
    DPrint("header_size: 0x%x\n", header_size);
    DPrint("send_size: 0x%zx\n", send_size);
    bytes_sent = send(sock, (char*)gBuffer, (int)send_size, 0);
    if ( bytes_sent < 0 )
    {
        errsv = getLastSError();
        EPrintP("Send header failed! (0x%x)\n", errsv);
        s = -1;
        goto exit;
    }
    DPrint("bytes sent: 0x%x\n", (int)bytes_sent);
    DPrint("Waiting for answer.\n");

    // Wait for header-received answer from server to keep it separated from file
    s = receiveAnswer(&answer, sock, is_encrypted);
    if ( s != 0 )
    {
        goto exit;
    }
    DPrint("Answer OK.\n");
    DPrint("Sending file.\n");



    //
    // send file parts

    //SYSTEMTIME time = {0};
    //GetSystemTime(&time);
    //printf("time: %02u:%02u:%02u:%03u\n", time.wHour, time.wMinute, time.wSecond, time.wMilliseconds);

    // encrypt parts and send
    file_offset = 0;
    file_bytes_sent = 0;
    for ( enc_part_i = 0; enc_part_i < enc_parts; enc_part_i++ )
    {
        DPrint("block: 0x%x\n", enc_part_i);
        DPrint("file_offset: 0x%zx\n", file_offset);
        
        s = loadBlockIntoBuffer(file, file_offset, file_buffer, enc_data_max_size, (uint32_t)buffer_size, is_encrypted, enc_part_i, enc_parts);
        if ( s != 0 )
        {
            s = -3;
            goto exit;
        }

        // send encrypted block in network chunks of BUFFER_SIZE
        s = sendBlockChunks(sock, file_buffer, buffer_size, &file_bytes_sent, enc_file_size);
        if ( s != 0 )
        {
            goto exit;
        }
                
        DPrint("waiting for part 0x%x received answer.\n", enc_part_i);
        // Wait for enc_block-received answer from server
        s = receiveAnswer(&answer, sock, is_encrypted);
        if ( s != 0 )
        {
            goto exit;
        }

        file_offset += enc_data_max_size;
    }
    if ( enc_rest > 0 )
    {
        DPrint("rest\n");
        DPrint("file_offset: 0x%zx\n", file_offset);
        
        s = loadBlockIntoBuffer(file, file_offset, file_buffer, enc_rest, (uint32_t)buffer_size, is_encrypted, enc_part_i, enc_parts);
        if ( s != 0 )
        {
            goto exit;
        }
        
        if ( is_encrypted )
            enc_rest = AES_GCM_PREFIX_SIZE + enc_rest; // nonce + tag + data
        
        // send encrypted block in network chunks of BUFFER_SIZE
        s = sendBlockChunks(sock, file_buffer, enc_rest, &file_bytes_sent, enc_file_size);
        if ( s != 0 )
        {
            goto exit;
        }
        
        // Wait for enc_block-received answer from server
        DPrint("waiting for rest received answer.\n");
        s = receiveAnswer(&answer, sock, is_encrypted);
        if ( s != 0 )
        {
            goto exit;
        }
    }
    
    
    // does not work, if block answer is sent without intermediate wait for other sides's response,
    // because the two answers (block answer, and fully-received answer) might be buffered and sent at once.
//    // wait for file-fully-received answer
//    DPrint("waiting for fully received answer.\n");
//    s = receiveAnswer(&answer, sock, is_encrypted);
//    if ( s != 0 )
//    {
//        goto exit;
//    }

    //GetSystemTime(&time);
    //printf("\ntime: %02u:%02u:%02u:%03u\n", time.wHour, time.wMinute, time.wSecond, time.wMilliseconds);

exit:
    printf("\n\n");
    if ( file )
        fclose(file);
    file = NULL;
    if ( file_buffer != NULL )
        free(file_buffer);
    file_buffer = NULL;
    memset(&key_header, 0, sizeof(key_header));
    if ( flags & FLAG_AES_KEY_WRAP )
    {
        // the transaction key has to survive for the next key header
        if ( has_transaction_secret )
            generateAESKey(transaction_secret, AES_SECRET_SIZE);
    }
    else
    {
        delete_AESKey();
    }
    
    // A file that failed before anything was sent is skipped, 
    // the stream is still in sync.
    // Any later error broke the stream.
    if ( s != 0 )
        s = ( committed ) ? ( ( s < 0 ) ? s : -1 ) : SEND_FILE_SKIPPED;
    if ( s == 0 )
        files_sent++;
    else
        files_failed++;
    
    return s;
}

int sendBytes(SOCKET sock, uint8_t* buffer, size_t* data_bytes_sent, uint32_t bytes_size, size_t data_full_size)
{
    FEnter();
    sendlen_t bytes_sent;
    uint32_t pc;

    bytes_sent = send(sock, (char*)buffer, bytes_size, 0);
    if ( bytes_sent <= 0 || (uint32_t)bytes_sent != bytes_size )
    {
        EPrintP("Send file bytes failed! (0x%x)\n", getLastSError());
        FLeave();
        return -1;
    }

    *data_bytes_sent += bytes_sent;
    pc = (uint32_t)((*data_bytes_sent) * 100 / data_full_size);
#ifdef DEBUG_PRINT
    DPrint("Bytes sent: 0x%zx/0x%zx (%u%%).\n", *data_bytes_sent, (size_t)data_full_size, pc);
#else
    printf("Bytes sent: 0x%zx/0x%zx (%u%%).\r", *data_bytes_sent, (size_t)data_full_size, pc);
#endif

    FLeave();
    return 0;
}

int sendBlockChunks(SOCKET sock, uint8_t* buffer, size_t buffer_size, size_t* data_bytes_sent, size_t data_full_size)
{
    FEnter();

    int s = 0;
    uint32_t send_part_i;
    uint32_t send_parts_count = (uint32_t)(buffer_size / BUFFER_SIZE);
    uint32_t send_parts_rest = (uint32_t)(buffer_size % BUFFER_SIZE);
    uint32_t sb_offset = 0;

    for ( send_part_i = 0; send_part_i < send_parts_count; send_part_i++ )
    {
        s = sendBytes(sock, &buffer[sb_offset], data_bytes_sent, BUFFER_SIZE, data_full_size);
        if ( s != 0 )
        {
            FLeave();
            return s;
        }
        sb_offset += BUFFER_SIZE;
    }

    if ( send_parts_rest != 0 )
    {
        s = sendBytes(sock, &buffer[sb_offset], data_bytes_sent, send_parts_rest, data_full_size);
    }

    FLeave();
    return s;
}

int sendListing(uint8_t* entries, size_t entries_size, uint32_t entry_count, SOCKET sock, uint16_t flags)
{
    FEnter();
    
    sendlen_t bytes_sent;
    size_t data_bytes_sent = 0;
    
    FsListHeader list_header;
    FsKeyHeader key_header;
    FsAnswer answer;
    
    bool is_encrypted = IS_ENCRYPTED(flags);
    uint32_t header_size;
    uint32_t enc_size;
    size_t send_size;
    int errsv;
    int s = 0;

    size_t enc_full_size = 0;
    uint32_t enc_part_i;
    uint32_t enc_parts;
    uint32_t enc_rest;
    uint32_t enc_data_max_size;

    uint8_t* block_buffer = NULL;
    size_t block_buffer_size;
    size_t data_offset;
    uint8_t* data_ptr = NULL;
    uint32_t data_rest_size;

    uint8_t nonce[AES_GCM_NONCE_SIZE];

    uint8_t* gBuffer_header_ptr = NULL;
    uint32_t gBuffer_rest_size = BUFFER_SIZE;

    memset(&list_header, 0, sizeof(list_header));

    if ( entries == NULL && entries_size != 0 )
    {
        EPrintP("No listing buffer! (0x%x)\n", -1);
        return -1;
    }

    memset(&key_header, 0, sizeof(key_header));

    //
    // every payload gets its own key, so the listing needs a key header too

    if ( is_encrypted )
    {
        s = sendKeyHeader(sock, flags, &key_header);
        if ( s != 0 )
            goto exit;
    }
    
    //
    // block size calculations, same scheme as a file

    if ( is_encrypted )
    {
        enc_data_max_size = enc_block_buffer_size - AES_GCM_PREFIX_SIZE;
        enc_parts = (uint32_t)(entries_size / enc_data_max_size);
        enc_rest = (uint32_t)(entries_size % enc_data_max_size);
        enc_full_size = ( enc_parts * (size_t)enc_block_buffer_size ) + ( enc_rest ? AES_GCM_PREFIX_SIZE + enc_rest : 0 );

        gBuffer_header_ptr = &gBuffer[AES_GCM_PREFIX_SIZE];
        gBuffer_rest_size -= AES_GCM_PREFIX_SIZE;
    }
    else
    {
        enc_data_max_size = enc_block_buffer_size;
        enc_parts = (uint32_t)(entries_size / enc_data_max_size);
        enc_rest = (uint32_t)(entries_size % enc_data_max_size);
        enc_full_size = entries_size;

        gBuffer_header_ptr = &gBuffer[0];
    }

    //
    // send list header

    if ( is_encrypted )
    {
        s = generateNonce(nonce, AES_GCM_NONCE_SIZE);
        if ( s != 0 )
        {
            EPrintP("Generating Nonce failed! (0x%x)\n", s);
            goto exit;
        }
        memcpy(gBuffer, nonce, AES_GCM_NONCE_SIZE);
    }

    list_header.data_size = (uint64_t)entries_size;
    list_header.parts_block_size = enc_block_buffer_size;
    list_header.parts_count = enc_parts;
    list_header.parts_rest = ( is_encrypted ) ? ( enc_rest ? AES_GCM_PREFIX_SIZE + enc_rest : 0 ) : enc_rest;
    list_header.entry_count = entry_count;
    header_size = (uint32_t)saveFsListHeader(gBuffer_header_ptr, gBuffer_rest_size, &list_header);
    if ( header_size == 0 )
    {
        EPrintP("Saving list header failed! (0x%x)\n", -1);
        s = -1;
        goto exit;
    }
    printf("list header: 0x%x entries, 0x%zx bytes\n", entry_count, entries_size);

    if ( is_encrypted )
    {
        enc_size = gBuffer_rest_size;
        s = encryptData(
            gBuffer_header_ptr, 
            header_size, 
            &gBuffer_header_ptr, 
            &enc_size, 
            nonce, 
            AES_GCM_NONCE_SIZE,
            &gBuffer[AES_GCM_NONCE_SIZE],
            AES_GCM_TAG_SIZE,
            NULL,
            0
        );
        if ( s != 0 )
        {
            EPrintP("\nEncrypting list header failed! (0x%x)\n", s);
            goto exit;
        }
        send_size = AES_GCM_PREFIX_SIZE + enc_size;
    }
    else
    {
        send_size = header_size;
    }

    bytes_sent = send(sock, (char*)gBuffer, (int)send_size, 0);
    if ( bytes_sent < 0 )
    {
        errsv = getLastSError();
        EPrintP("Send list header failed! (0x%x)\n", errsv);
        s = -1;
        goto exit;
    }

    s = receiveAnswer(&answer, sock, is_encrypted);
    if ( s != 0 )
    {
        goto exit;
    }

    // an empty listing ends with its header, there are no blocks to send
    if ( entries_size == 0 )
        goto exit;
    
    //
    // send entry blocks

    block_buffer_size = ( entries_size > enc_data_max_size ) 
                        ? enc_block_buffer_size 
                        : ( is_encrypted ? AES_GCM_PREFIX_SIZE : 0 ) + entries_size;
    block_buffer = (uint8_t*)malloc(block_buffer_size);
    if ( block_buffer == NULL )
    {
        EPrintP("malloc list buffer failed! (0x%x)\n", getLastError());
        s = -1;
        goto exit;
    }

    data_offset = 0;
    for ( enc_part_i = 0; enc_part_i <= enc_parts; enc_part_i++ )
    {
        uint32_t read_size = ( enc_part_i < enc_parts ) ? enc_data_max_size : enc_rest;
        size_t block_size;

        if ( read_size == 0 )
            break;

        memset(block_buffer, 0, block_buffer_size);
        data_ptr = ( is_encrypted ) ? &block_buffer[AES_GCM_PREFIX_SIZE] : block_buffer;
        memcpy(data_ptr, &entries[data_offset], read_size);

        if ( is_encrypted )
        {
            FsAad aad = { 
                .part_index = enc_part_i,
                .part_count = enc_parts
            };

            s = generateNonce(nonce, AES_GCM_NONCE_SIZE);
            if ( s != 0 )
            {
                EPrintP("Generating Nonce failed! (0x%x)\n", s);
                goto exit;
            }
            memcpy(block_buffer, nonce, AES_GCM_NONCE_SIZE);

            data_rest_size = (uint32_t)(block_buffer_size - AES_GCM_PREFIX_SIZE);
            s = encryptData(
                data_ptr, 
                read_size, 
                &data_ptr, 
                &data_rest_size, 
                nonce, 
                AES_GCM_NONCE_SIZE,
                &block_buffer[AES_GCM_NONCE_SIZE], 
                AES_GCM_TAG_SIZE,
                (uint8_t*)&aad,
                FS_AAD_SIZE
            );
            if ( s != 0 )
            {
                EPrintP("\nEncrypting list data failed! (0x%x)\n", s);
                goto exit;
            }
            block_size = AES_GCM_PREFIX_SIZE + data_rest_size;
        }
        else
        {
            block_size = read_size;
        }

        s = sendBlockChunks(sock, block_buffer, block_size, &data_bytes_sent, enc_full_size);
        if ( s != 0 )
        {
            goto exit;
        }

        s = receiveAnswer(&answer, sock, is_encrypted);
        if ( s != 0 )
        {
            goto exit;
        }

        data_offset += read_size;
    }

exit:
    printf("\n\n");
    if ( block_buffer != NULL )
        free(block_buffer);
    
    memset(&key_header, 0, sizeof(key_header));
    
    if ( flags & FLAG_AES_KEY_WRAP )
    {
        if ( has_transaction_secret )
            generateAESKey(transaction_secret, AES_SECRET_SIZE);
    }

    FLeave();
    return s;
}

int loadBlockIntoBuffer(
    FILE* file, 
    size_t offset, 
    uint8_t* buffer, 
    uint32_t read_size, 
    uint32_t buffer_size, 
    bool is_encrypted,
    uint32_t part_index, 
    uint32_t part_count
)
{
    FEnter();

    int errsv;
    size_t bytes_read;
    int s = 0;

    uint8_t nonce[AES_GCM_NONCE_SIZE];
    
    size_t data_offset = (is_encrypted) ? AES_GCM_PREFIX_SIZE  : 0;
    uint8_t* nonce_ptr = buffer; // [0:11]
    uint8_t* tag_ptr = &buffer[AES_GCM_NONCE_SIZE]; // [12:27]
    uint8_t* data_ptr = &buffer[data_offset]; // [28:]
    uint32_t buffer_rest_size = (is_encrypted) ? buffer_size - AES_GCM_PREFIX_SIZE : buffer_size;

    DPrint("file: %p\n", (void*)file);
    DPrint("offset: 0x%zx\n", offset);
    DPrint("buffer: %p\n", buffer);
    DPrint("read_size: 0x%x\n", read_size);
    DPrint("buffer_size: 0x%x\n", buffer_size);
    DPrint("is_encrypted: 0x%x\n", is_encrypted);
    DPrint("nonce_ptr: %p\n", (void*)nonce_ptr);
    DPrint("tag_ptr: %p\n", (void*)tag_ptr);
    DPrint("data_ptr: %p\n", (void*)data_ptr);
    DPrint("buffer_rest_size: 0x%x\n", buffer_rest_size);

    memset(buffer, 0, buffer_size);

    errno = 0;
    fseek(file, offset, SEEK_SET);
    bytes_read = fread(data_ptr, 1, read_size, file);
    errsv = errno;
    DPrint("bytes_read: 0x%zx\n", bytes_read);
    DPrint("read_size: 0x%x\n", read_size);
    if ( bytes_read != read_size || errsv != 0 )
    {
        EPrintP("Read file bytes failed! (0x%x)\n", errsv);
        s = ( errsv == 0 ) ? -1 : errsv;
        goto clean;
    }

    // encrypt data block
    if ( is_encrypted )
    {
        FsAad aad = { 
            .part_index = part_index,
            .part_count = part_count
        };

        s = generateNonce(nonce, AES_GCM_NONCE_SIZE);
        if ( s != 0 )
        {
            EPrintP("Generating Nonce failed! (0x%x)\n", s);
            goto clean;
        }
        // prefix data with nonce
        memcpy(nonce_ptr, nonce, AES_GCM_NONCE_SIZE);

        DPrint("nonce: %p\n", (void*)nonce_ptr);
        DPrintBytes(nonce, AES_GCM_NONCE_SIZE);

        DPrint("data: %p\n", data_ptr);
        DPrintBytes(data_ptr, read_size);

        s = encryptData(
            data_ptr, 
            (uint32_t)read_size, 
            &data_ptr, 
            &buffer_rest_size, 
            nonce, 
            AES_GCM_NONCE_SIZE,
            tag_ptr, 
            AES_GCM_TAG_SIZE,
            (uint8_t*)&aad,
            FS_AAD_SIZE
        ); 
        if ( s != 0 )
        {
            EPrintP("\nEncrypting file data failed! (0x%x)\n", s);
            goto clean;
        }
        DPrint("enc size: 0x%x\n", buffer_rest_size);
        DPrint("enc data: %p\n", data_ptr);
        DPrintBytes(data_ptr, buffer_rest_size);
    }

clean:

    FLeave();
    return s;
}

int sendDir(const char* dir_path, SOCKET sock, uint16_t flags)
{
    FEnter();
    DPrint("  dir_path: %s\n", dir_path);
    DPrint("  check_file: %d\n", flags&FLAG_CHECK_FILE_HASH);
    DPrint("  recursive: %d\n", flags&FLAG_RECURSIVE);
    DPrint("  flat: %d\n", flags&FLAG_FLAT_COPY);
    FCBParams params = { 
        .sock = sock, 
        .start_dir = dir_path, 
        .flags = flags, 
        .killed = false,
        .s = 0
    };

    uint32_t act_flags = 0;
    if ( flags&FLAG_RECURSIVE )
        act_flags |= FILES_FLAG_RECURSIVE;
    DPrint("  act_flags: %u\n", act_flags);
    actOnFilesInDir(dir_path, &fileCB, NULL, act_flags, &params, &(params.killed));

    return params.s;
}

void fileCB(char* file, char* base_name, void* p)
{
    PFCBParams params = (PFCBParams)p;
    size_t start_dir_size = strlen(params->start_dir);
    size_t base_name_size = strlen(base_name);
    uint16_t sd_id;
    uint16_t sd_ln;
    if ( params->flags&FLAG_FLAT_COPY )
    {
        sd_id = 0;
        sd_ln = 0;
    }
    else
    {
        sd_id = (uint16_t)(start_dir_size + 1);
        sd_ln = (uint16_t)(strlen(file) - sd_id - base_name_size);
        if ( sd_ln > 1 )
            sd_ln--; // remove slash
    }
    
    DPrint("fileCB: %s\n", file);
    DPrint("  start folder: %s (%zu)\n", params->start_dir, start_dir_size);
    DPrint("  sub folder: %.*s (%u)\n", sd_ln, &file[sd_id], sd_ln);
    DPrint("  base_name: %s (%zu)\n", base_name, base_name_size);
    DPrint("  sub_dir_id: %u\n", sd_id);

    int s = sendFile(file, base_name, sd_id, sd_ln, params->sock, params->flags);
    DPrint("  send file result: %d\n", s);

    // A skipped file left nothing on the wire, tell the receiver about it.
    if ( s == SEND_FILE_SKIPPED )
        s = sendSkipNotice(params->sock, params->flags, FS_ERROR_OPEN_FILE, 0);

    // anything else broke the stream
    if ( s < 0 )
    {
        params->s = s;
        params->killed = true;
    }
}

int receiveAnswer(PFsAnswer answer, SOCKET sock, bool is_encrypted)
{
    FEnter();
    int s = 0;

    memset(gBuffer, 0, BUFFER_SIZE);
    memset(answer, 0, sizeof(*answer));
    
    reclen_t bytes_recv = recv(sock, (char*)gBuffer, BUFFER_SIZE, 0);
    if ( bytes_recv == SOCKET_ERROR )
    {
        EPrintP("\nReceiving answer failed! (0x%x)\n", getLastSError());
        s = -1;
        goto clean;
    }
    DPrint("received bytes: 0x%x\n", (int)bytes_recv);
    
    uint8_t* answer_ptr = NULL;
    uint32_t answer_size = 0;
   
    if ( is_encrypted )
    {
        //
        // [0:11] nonce
        // [12:27] tag
        // [28:] answer
        //
        
        if ( bytes_recv < (sendlen_t)(AES_GCM_PREFIX_SIZE + FS_ANSWER_SEND_SIZE) )
        {
            EPrintP("Received 0x%x answer too short! Expected 0x%x bytes!\n", (uint32_t)bytes_recv, (AES_GCM_PREFIX_SIZE + FS_ANSWER_SEND_SIZE));
            s = -1;
            goto clean;
        }

        uint8_t* nonce_ptr = gBuffer; // [0:11]
        uint8_t* tag_ptr = &gBuffer[AES_GCM_NONCE_SIZE]; // [12:27]
        answer_ptr = &gBuffer[AES_GCM_PREFIX_SIZE]; // [28:]
        answer_size = (uint32_t)bytes_recv - AES_GCM_PREFIX_SIZE;

        DPrint("encrypted answer\n");
        DPrintMemCol8(answer_ptr, answer_size, 0);

        s = decryptData(
            answer_ptr, 
            answer_size, 
            &answer_ptr, 
            &answer_size,
            nonce_ptr, 
            AES_GCM_NONCE_SIZE, 
            tag_ptr, 
            AES_GCM_TAG_SIZE, 
            NULL, 
            0
        );
        if ( s != 0 )
        {
            EPrintP("\nDecrypting answer failed! (0x%x)\n", s);
            s = -2;
            goto clean;
        }
        DPrint("decrypted buffer\n");
        DPrintMemCol8(answer_ptr, answer_size, 0);
    }
    else
    {
        //
        // [:] answer
        //

        if ( bytes_recv < FS_ANSWER_SEND_SIZE )
        {
            EPrintP("Received 0x%x answer to short! Expected 0x%x bytes! (0x%x)\n", (uint32_t)bytes_recv, FS_ANSWER_SEND_SIZE, -1);
            s = -1;
            goto clean;
        }

        answer_ptr = (uint8_t*)gBuffer;
        answer_size = bytes_recv;
    }

    s = loadFsAnswer(answer_ptr, answer_size, answer);
    if ( s != 0 )
    {
        EPrintP("Loading answer failed! (0x%x)\n", -1);
        goto clean;
    }
    if ( answer->type != FS_TYPE_ANSWER)
    {
        EPrintP("Expected answer, got 0x%"PRIx64"! (0x%x)\n", answer->type, -1);
        s = -3;
        goto clean;
    }

    DPrint("receiveAnswer\n");
    DPrint("  state: 0x%x\n", answer->state);
    DPrint("  code: 0x%x\n", answer->code);
    DPrint("  info: 0x%zx\n", answer->info);
    
    if ( answer->code != FS_PACKET_SUCCESS )
    {
        printFsError(answer->code);
        printFsAnswer(answer, "  ");
        s = -4;
        goto clean;
    }
    
clean:
    FLeave();
    return s;
}

int runRequestClient(int argc, char** argv, int start_i, SOCKET sock, uint16_t flags, char* out_dir)
{
    FEnter();

    int s = 0;
    int i;
    int errsv;
    sendlen_t bytes_sent;

    FsKeyHeader key_header;
    FsReqHeader req_header;
    // FsAnswer answer;

    bool is_encrypted = IS_ENCRYPTED(flags);
    uint8_t base_secret[AES_SECRET_SIZE];

    char paths[REQ_PATH_MAX_SIZE];
    uint16_t paths_ln = 0;
    uint16_t path_count = 0;
    size_t path_ln;

    char out_full[MAX_PATH];

    uint32_t enc_size;
    uint32_t header_size;
    size_t send_size;
    uint8_t* header_ptr = NULL;
    uint32_t header_rest_size;
    uint8_t nonce[AES_GCM_NONCE_SIZE];

    memset(&key_header, 0, sizeof(key_header));
    memset(&req_header, 0, sizeof(req_header));
    memset(base_secret, 0, AES_SECRET_SIZE);
    memset(paths, 0, REQ_PATH_MAX_SIZE);
    memset(out_full, 0, MAX_PATH);

    //
    // resolve the local target dir, createFilePath needs it absolute

    if ( flags & FLAG_GET )
    {
        if ( !getFullPathName(out_dir, MAX_PATH, out_full, NULL) )
        {
            s = getLastError();
            EPrintP("Output dir \"%s\" not found! (0x%x)\n", out_dir, s);
            goto clean;
        }
        cropTrailingSlash(out_full);
        printf("target dir: %s\n", out_full);
    }

    //
    // collect the requested paths as a NUL separated blob

    for ( i = start_i; i < argc; i++ )
    {
        path_ln = strlen(argv[i]);
        if ( paths_ln + path_ln + 1 >= REQ_PATH_MAX_SIZE )
        {
            s = -1;
            EPrintP("Too many or too long request paths! (0x%x)\n", s);
            goto clean;
        }
        memcpy(&paths[paths_ln], argv[i], path_ln);
        paths_ln += (uint16_t)(path_ln + 1); // keep the terminating 0
        path_count++;
    }
    if ( path_count == 0 )
    {
        // a list request without a path means the share root
        paths[0] = 0;
        paths_ln = 1;
        path_count = 1;
    }

    //
    // send RSA encrypted key header (transaction AES secret)

    if ( is_encrypted )
    {
        s = sendKeyHeader(sock, flags, &key_header);
        if ( s != 0 )
            goto clean;
        memcpy(base_secret, key_header.secret, AES_SECRET_SIZE);
    }

    //
    // send request header

    memset(gBuffer, 0, BUFFER_SIZE);
    if ( is_encrypted )
    {
        s = generateNonce(nonce, AES_GCM_NONCE_SIZE);
        if ( s != 0 )
        {
            EPrintP("Generating Nonce failed! (0x%x)\n", s);
            goto clean;
        }
        memcpy(gBuffer, nonce, AES_GCM_NONCE_SIZE);
        header_ptr = &gBuffer[AES_GCM_PREFIX_SIZE];
        header_rest_size = BUFFER_SIZE - AES_GCM_PREFIX_SIZE;
    }
    else
    {
        header_ptr = &gBuffer[0];
        header_rest_size = BUFFER_SIZE;
    }

    req_header.op = ( flags & FLAG_GET ) ? FS_OP_GET : FS_OP_LIST;
    req_header.block_size = enc_block_buffer_size;
    req_header.flags = flags & (FLAG_RECURSIVE|FLAG_CHECK_FILE_HASH|FLAG_FLAT_COPY);
    req_header.path_count = path_count;
    req_header.path_ln = paths_ln;
    req_header.path = paths;
    header_size = (uint32_t)saveFsReqHeader(header_ptr, header_rest_size, &req_header);
    if ( header_size == 0 )
    {
        s = -1;
        EPrintP("Saving request header failed! (0x%x)\n", s);
        goto clean;
    }
    printf("request:\n");
    printFsReqHeader(&req_header, "  ");

    if ( is_encrypted )
    {
        enc_size = header_rest_size;
        s = encryptData(
            header_ptr, 
            header_size, 
            &header_ptr, 
            &enc_size, 
            nonce, 
            AES_GCM_NONCE_SIZE,
            &gBuffer[AES_GCM_NONCE_SIZE],
            AES_GCM_TAG_SIZE,
            NULL,
            0
        );
        if ( s != 0 )
        {
            EPrintP("\nEncrypting request header failed! (0x%x)\n", s);
            goto clean;
        }
        send_size = AES_GCM_PREFIX_SIZE + enc_size;
    }
    else
    {
        send_size = header_size;
    }

    bytes_sent = send(sock, (char*)gBuffer, (int)send_size, 0);
    if ( bytes_sent < 0 )
    {
        errsv = getLastSError();
        EPrintP("Send request header failed! (0x%x)\n", errsv);
        s = -1;
        goto clean;
    }

    printf("\n");

    //
    // receive what the server sends back

    s = runRecvLoop(sock, out_full, NULL, flags, KEY_MODE_AES, base_secret);

clean:
    memset(&key_header, 0, sizeof(key_header));
    memset(base_secret, 0, AES_SECRET_SIZE);
    if ( is_encrypted )
        delete_AESKey();

    FLeave();
    return s;
}

void resetSendStats(void)
{
    files_sent = 0;
    files_failed = 0;
}

void printSendStats(void)
{
    printf("Files sent: %u, failed: %u\n", files_sent, files_failed);
}
