#include "helper/env.h"

#if defined(_WIN32)
    #include "warnings.h"
    #include "net/winSock.h"
#elif defined(_LINUX)
    #include "net/linSock.h"
#endif
#include "net/sock.h"

#include <stdlib.h>
#include <stdio.h>

#include <inttypes.h>
#include <stdint.h>
#if defined(_LINUX)
#include <errno.h>
#endif
#include <string.h>


#include "helper/print.h"
#if defined(_WIN32)
#include "files/FilesW.h"
#include "crypto/windows/HasherCNG.h"
#elif defined(_LINUX)
#include "files/FilesL.h"
#include "crypto/linux/HasherOpenSSL.h"
#endif
#include "crypto/crypto.h"
#include "FsHeader.h"
#include "flags.h"
#include "transfer.h"
#include "Share.h"

// #define CHECK_EXEC_TIME
#ifdef CHECK_EXEC_TIME
#include "helper/execTime.h"
#endif

#define APP_NAME "FsServer"

//#define FLAG_DECRYPT (0x8)

#define DATA_STATE_NONE (0x0)
#define DATA_STATE_KEY_HEADER (0x1)
#define DATA_STATE_FILE_HEADER (0x2)
#define DATA_STATE_FILE_DATA (0x3)
#define DATA_STATE_DONE (0x4)

#define KEY_HEADER_BUFFER_SIZE (0x100)
#define BASE_NAME_MAX_SIZE (0x200)
#define SUB_DIR_MAX_SIZE (0x200)
#define REQ_PATH_MAX_SIZE (0x800)


typedef struct _CONN_CTXT {
    SOCKET client_socket;
    uint32_t result;
    int data_state;
    bool is_encrypted;
    uint16_t flags;
    uint8_t key_mode;
    uint32_t key_header_index; // aad of the next AES wrapped key header
    char* share_root; // NULL if not sharing
    uint8_t base_secret[AES_SECRET_SIZE]; // transaction key of a get/list transaction
    uint32_t files_started; // file headers accepted
    uint32_t files_ok; // files received completely and, if given, with a correct hash
    uint32_t files_skipped; // files the sender reported as skipped
} CONN_CTXT, *PCONN_CTXT;

typedef struct _CONN_FILE {
    size_t file_bytes_received;
    uint8_t *file_buffer;
    uint32_t file_buffer_ln;
    FILE* fp;
    uint8_t* mem_sink; // listing target instead of fp
    size_t mem_sink_size;
    size_t mem_sink_offset;
    uint32_t entry_count;
} CONN_FILE, *PCONN_FILE;

typedef struct _RECV_DATA {
    uint32_t nrBlocks;
    size_t data_full_size;
    uint32_t block_bytes_received;
} RECV_DATA, *PRECV_DATA;


int handleConnection(
    SOCKET ListenSocket, 
    char* rec_dir, 
    uint16_t flags
);

bool checkHash(
    char* fp, 
    uint8_t* f_hash
);

int createFilePath(
    char* FilePath, 
    uint32_t FilePathSize, 
    char* ParentDir, 
    char* SubDir, 
    char* BaseName, 
    FsFileHeader* FileHeader, 
    SOCKET ClientSocket, 
    bool IsEncrypted
);

void printProgress(
    size_t br, 
    size_t fs
);

int writeBlockToFile(
    bool is_encrypted,
    SOCKET ClientSocket,
    uint8_t* file_buffer,
    uint32_t* buffer_size,
    PCONN_FILE conn_file,
    uint32_t part_index, 
    uint32_t part_count
);

int handleRequest(
    PCONN_CTXT conn_ctxt,
    uint8_t* data_ptr,
    size_t data_size
);

int sendAnswer(
    uint8_t state, 
    uint32_t code, 
    size_t info, 
    SOCKET sock, 
    bool is_encrypted
);

static int handleNotice(
    PCONN_CTXT conn_ctxt,
    PFsAnswer notice
);

int handleData(
    PCONN_CTXT conn_ctxt, 
    PFsKeyHeader key_header,
    PFsFileHeader file_header,
    char* rec_dir,
    PRECV_DATA recv_data,
    PCONN_FILE conn_file,
    uint8_t *hash
);



static char file_path[MAX_PATH];
static char base_name[BASE_NAME_MAX_SIZE];
static char sub_dir[BASE_NAME_MAX_SIZE];
static uint8_t gBuffer[BUFFER_SIZE];

static int running = 0;

#ifdef CHECK_EXEC_TIME
static int64_t t0;
#endif

int runServer(
    int argc, 
    char** argv,
    int start_i,
    SOCKET sock,
    PADDRINFOA addr_info,
    uint16_t flags
)
{
    FEnter();
    bool s = 0;

    char *rec_dir = NULL;
    char full_path[MAX_PATH];
    size_t fpcb = 0;

    if ( start_i >= argc )
        return -1;

    //
    // set target dir

    rec_dir = argv[start_i];
    memset(full_path, 0, MAX_PATH);
    fpcb = getFullPathName(rec_dir, MAX_PATH, full_path, NULL);
    if ( !fpcb )
    {
        EPrintP("Directory \"%s\" not found! (0x%x)", full_path, -1);
        return -1;
    }
    s = checkPath(full_path, true);
    if ( !s )
    {
        EPrintP("Directory \"%s\" not found! (0x%x)", full_path, -1);
        return -1;
    }
    cropTrailingSlash(full_path);
    printf("target dir: %s\n\n", full_path);
    if ( flags & FLAG_SHARE )
        printf("sharing: %s\n\n", (flags&FLAG_RECURSIVE) ? "dir and sub dirs" : "dir only");

#if defined(_LINUX)
    // A restarted server would otherwise fail to bind
    // while connections of the previous session are still in TIME_WAIT.
    int reuse_addr = 1;
    s = setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, (char*)&reuse_addr, sizeof(reuse_addr));
    if ( s == SOCKET_ERROR )
    {
        s = getLastSError();
        EPrintP("setsockopt SO_REUSEADDR failed! (0x%x)\n", s);
        goto clean;
    }
#endif
//#if defined(_WIN32)
//    int iOptval = 1;
//    s = setsockopt(sock, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (char*)&iOptval, sizeof(iOptval));
//    if ( s == SOCKET_ERROR)
//    {
//        printf("ERROR (0x%x): setsockopt for SO_EXCLUSIVEADDRUSE failed.\n", WSAGetLastError());
//        return -1;
//    }
//#endif


    //
    // Setup the TCP listening socket

    errno = 0;
    s = bind(sock, addr_info->ai_addr, (int)addr_info->ai_addrlen);
    if ( s == SOCKET_ERROR )
    {
        s = getLastSError();
        EPrintP("bind failed! (0x%x)\n", s);
        goto clean;
    }
    DPrint("socket bound\n");

    printLocalAddresses();
    printf("\n");

    errno = 0;
    s = listen(sock, 1);
    if ( s == SOCKET_ERROR )
    {
        s = getLastSError();
        EPrintP("listen failed! (0x%x)\n", s);
        goto clean;
    }
    DPrint("listening\n");
    


    //
    // enter accept loop

    running = 1;
    while ( running )
    {
        DPrint("running: 0x%x\n", running);
        handleConnection(sock, full_path, flags);
        printf("\n\n");
    }
    DPrint("running: 0x%x\n", running);

clean:

    FLeave();
    return s;
}

int handleConnection(SOCKET ListenSocket, char* rec_dir, uint16_t flags)
{
    FEnter();
    int le;
    int s = 0;

    SOCKET client_socket = INVALID_SOCKET;
    SOCKADDR_STORAGE addr;
    socklen_t addr_ln = (socklen_t)sizeof(SOCKADDR_STORAGE);

    // Accept a client socket
    printf("waiting for connection...\n");
    client_socket = accept(ListenSocket, (PSOCKADDR)&addr, &addr_ln);
    if ( client_socket == INVALID_SOCKET )
    {
        le = getLastSError();
        printf("  accept failed with error: 0x%x\n", le);
        return 1;
    }
    printf("  connection accepted\n\n");
    if ( addr_ln > 0)
    {
        printf("Connected Client Info:\n");
        printSockAddr(&addr, (int)addr_ln);
        printf("\n");
    }

    s = runRecvLoop(
            client_socket, 
            rec_dir, 
            (flags&FLAG_SHARE) ? rec_dir : NULL, 
            flags, 
            KEY_MODE_RSA, 
            NULL
        );

    shutdown(client_socket, SD_BOTH);
    closeSocket(&client_socket);

    DPrint("running: 0x%x\n", running);
    DPrint("s: 0x%x\n", s);
    FLeave();
    return s;
}

int runRecvLoop(
    SOCKET sock, 
    char* target_dir, 
    char* share_root, 
    uint16_t flags, 
    uint8_t key_mode, 
    uint8_t* base_secret
)
{
    FEnter();
    int le;
    int s = 0;
    reclen_t bytes_recv;
    
    CONN_CTXT conn_ctxt = { 0 };
    RECV_DATA recv_data = { 0 };
    CONN_FILE conn_file = { 0 };

    FsKeyHeader key_header;
    FsFileHeader file_header;
    // gets a pointer in file_header, so it has to survive the handleData stack
    uint8_t hash[SHA256_BYTES_LN];

    conn_ctxt.client_socket = sock;
    conn_ctxt.is_encrypted = IS_ENCRYPTED(flags);
    conn_ctxt.flags = flags;
    conn_ctxt.key_mode = key_mode;
    conn_ctxt.share_root = share_root;
    if ( base_secret != NULL )
        memcpy(conn_ctxt.base_secret, base_secret, AES_SECRET_SIZE);

    conn_ctxt.data_state = (conn_ctxt.is_encrypted) ? DATA_STATE_KEY_HEADER : DATA_STATE_FILE_HEADER;

    memset(&file_header, 0, sizeof(file_header));
    memset(&key_header, 0, sizeof(key_header));

    // Receive from the other side until the connection is closed
    do
    {
        memset(gBuffer, 0, BUFFER_SIZE);
        DPrint("Waiting for data.\n");

        bytes_recv = recv(conn_ctxt.client_socket, (char*)gBuffer, BUFFER_SIZE, 0);
        DPrint("result: 0x%x\n", (int)bytes_recv);
        if ( bytes_recv > 0 )
        {
            conn_ctxt.result = (uint32_t)bytes_recv;
            s = handleData(
                    &conn_ctxt, 
                    &key_header,
                    &file_header,
                    target_dir,
                    &recv_data,
                    &conn_file,
                    hash
                );
            if ( s != 0 )
                goto clean;
        }
        else if ( bytes_recv == 0 )
        {
            printf("\n\n");
            printf("Closing connection ...\n");
        }
        else
        {
            printf("\n\n");
            
            le = getLastSError();
            checkReceiveError(le);
            
            s = -1;
            goto clean;
        }
    }
    while ( bytes_recv > 0 && conn_ctxt.data_state != DATA_STATE_DONE );
    
clean:
    if ( conn_ctxt.files_started > 0 || conn_ctxt.files_skipped > 0 )
    {
        printf("\nFiles received: %u, failed: %u\n", 
            conn_ctxt.files_ok, 
            conn_ctxt.files_started - conn_ctxt.files_ok + conn_ctxt.files_skipped);
    }
    memset(&key_header, 0, sizeof(key_header));
    memset(conn_ctxt.base_secret, 0, AES_SECRET_SIZE);
    
    if ( conn_file.fp )
        fclose(conn_file.fp);
    if ( conn_file.file_buffer )
        free(conn_file.file_buffer);
    if ( conn_file.mem_sink )
        free(conn_file.mem_sink);
    
    FLeave();
    return s;
}

int handleData(
    PCONN_CTXT conn_ctxt, 
    PFsKeyHeader key_header,
    PFsFileHeader file_header,
    char* rec_dir,
    PRECV_DATA recv_data,
    PCONN_FILE conn_file,
    uint8_t *hash
)
{
    uint8_t* buffer_ptr = NULL;
    uint32_t bytes_received = conn_ctxt->result;

    int s = 0;
    uint32_t buffer_size = BUFFER_SIZE;
    //int le;
    int errsv;

    uint8_t* data_ptr = NULL;
    uint32_t data_size = 0;

    if ( conn_ctxt->data_state == DATA_STATE_KEY_HEADER )
    {
    memset(key_header, 0, sizeof(*key_header));

        if ( conn_ctxt->key_mode == KEY_MODE_RSA )
        {
#ifdef _LINUX
            // Somehow AES padding does not work with a new connection and old context, or cross os with more than one file.
            // ERROR (0x6065064): EVP_DecryptFinal_ex failed when decrypting first file info header of new client connection.
            clean_AES();
            init_AES();
#endif

            buffer_ptr = (uint8_t*)key_header;
            conn_ctxt->result = bytes_received; // openssl rsa wants plain buffer of encrypted size
            DPrint("encrypted key header\n");
            DPrintBytes(gBuffer, bytes_received);

            s = decryptKey(
                gBuffer, 
                bytes_received, 
                &buffer_ptr, 
                &conn_ctxt->result
            );
            if ( s != 0 )
            {
                EPrintP("\nDecrypting key header failed! (0x%x)\n", s);
                goto clean;
            }
        }
        else
        {
            //
            // The sender owns no private key, so the key header is AES wrapped
            // with the still active transaction key.
            //
            
            // the data size below must not underflow
            if ( conn_ctxt->result <= AES_GCM_PREFIX_SIZE )
            {
                EPrintP("\nMessage too short! (0x%x)\n", conn_ctxt->result);
                s = -1;
                goto clean;
            }

            uint8_t* nonce_ptr = gBuffer; // [0:11]
            uint8_t* tag_ptr = &gBuffer[AES_GCM_NONCE_SIZE]; // [12:27]
            data_ptr = &gBuffer[AES_GCM_PREFIX_SIZE]; // [28:]
            data_size = conn_ctxt->result - AES_GCM_PREFIX_SIZE;
            buffer_size = BUFFER_SIZE - AES_GCM_PREFIX_SIZE;

            //
            // A key header has a fixed size and carries its index as aad.
            // Anything shorter can only be an answer, which carries none.
            //

            if ( conn_ctxt->result < AES_GCM_PREFIX_SIZE + FS_KEY_HEADER_SIZE )
            {
                // an answer ends the transaction, 
                // a notice reports a skipped path or file
                FsAnswer end_answer;

                s = decryptData(
                    data_ptr, 
                    data_size, 
                    &data_ptr, 
                    &buffer_size,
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
                    goto clean;
                }

                memset(&end_answer, 0, sizeof(end_answer));
                loadFsAnswer(data_ptr, buffer_size, &end_answer);
                if ( end_answer.type == FS_TYPE_NOTICE )
                {
                    // a skipped path or file, the transaction goes on
                    s = handleNotice(conn_ctxt, &end_answer);
                    goto clean;
                }
                printf("Server ended the transaction:\n");
                printFsError(end_answer.code);
                conn_ctxt->data_state = DATA_STATE_DONE;
                goto clean;
            }

            if ( conn_ctxt->result != AES_GCM_PREFIX_SIZE + FS_KEY_HEADER_SIZE )
            {
                EPrintP("\nUnexpected key header size 0x%x! (0x%x)\n", conn_ctxt->result, -1);
                s = -1;
                goto clean;
            }

            uint32_t key_aad = conn_ctxt->key_header_index;
            s = decryptData(
                data_ptr, 
                data_size, 
                &data_ptr, 
                &buffer_size,
                nonce_ptr, 
                AES_GCM_NONCE_SIZE, 
                tag_ptr, 
                AES_GCM_TAG_SIZE,
                (uint8_t*)&key_aad,
                (uint32_t)sizeof(key_aad)
            );
            if ( s != 0 )
            {
                EPrintP("\nDecrypting key header failed! (0x%x)\n", s);
                goto clean;
            }
            conn_ctxt->key_header_index++;

            if ( buffer_size < FS_KEY_HEADER_SIZE )
            {
                EPrintP("\nDecrypted key header too short! (0x%x)\n", buffer_size);
                s = -1;
                goto clean;
            }
            memcpy(key_header, data_ptr, FS_KEY_HEADER_SIZE);
        }
        
        printf("Key header received: 0x%x\n", bytes_received);
        DPrint("decrypted key header\n");

        if ( key_header->type != FS_TYPE_KEY_HEADER )
        {
            EPrintP("\nExpected key header, but got 0x%"PRIx64"! (0x%x)\n", key_header->type, s);
            s = -1;
            goto clean;
        }

#ifdef DEBUG_PRINT
        DPrint("key header:\n");
        printFsKeyHeader(key_header, "  ");
#endif

        // generate key out of secret
        s = generateAESKey(key_header->secret, AES_SECRET_SIZE);
        if ( s != 0 )
        {
            EPrintP("\nGenerating AES key failed! (0x%x)\n", s);
            goto clean;
        }
        
        // The latest RSA wrapped key is the transaction key, 
        // if a request follows instead of a file header.
        if ( conn_ctxt->key_mode == KEY_MODE_RSA )
            memcpy(conn_ctxt->base_secret, key_header->secret, AES_SECRET_SIZE);
        
        // send header-received answer
        errsv = sendAnswer(1, FS_PACKET_SUCCESS, bytes_received, conn_ctxt->client_socket, conn_ctxt->is_encrypted);
        if ( errsv != 0 )
        {
            goto clean;
        }

        conn_ctxt->data_state = DATA_STATE_FILE_HEADER;
    }
    else if ( conn_ctxt->data_state == DATA_STATE_FILE_HEADER )
    {
        memset(file_header, 0, sizeof(*file_header));

        conn_file->file_bytes_received = 0;
                
        if ( conn_ctxt->is_encrypted )
        {
            DPrint("encrypted file header\n");
            DPrintBytes(gBuffer, conn_ctxt->result);

            if ( conn_ctxt->result < AES_GCM_PREFIX_SIZE )
            {
                EPrintP("\nFile header too short for GCM prefix! (0x%x)\n", conn_ctxt->result);
                sendAnswer(4, FS_ERROR_WRONG_HEADER_SIZE, 0, conn_ctxt->client_socket, conn_ctxt->is_encrypted);
                goto clean;
            }

            uint8_t* nonce_ptr = gBuffer; // [0:11]
            uint8_t* tag_ptr = &gBuffer[AES_GCM_NONCE_SIZE]; // [12:27]
            data_ptr = &gBuffer[AES_GCM_PREFIX_SIZE]; // [28:]
            data_size = conn_ctxt->result - AES_GCM_PREFIX_SIZE;
            buffer_size = BUFFER_SIZE - AES_GCM_PREFIX_SIZE;

            s = decryptData(
                data_ptr, 
                data_size, 
                &data_ptr, 
                &buffer_size,
                nonce_ptr, 
                AES_GCM_NONCE_SIZE, 
                tag_ptr, 
                AES_GCM_TAG_SIZE,
                NULL,
                0
            );
            if ( s != 0 )
            {
                EPrintP("\nDecrypting file header failed! (0x%x)\n", s);
                sendAnswer(4, FS_ERROR_DECRYPT_FILE_HEADER, 0, conn_ctxt->client_socket, conn_ctxt->is_encrypted);
                goto clean;
            }
            DPrint("decrypted file header\n");
            DPrintMemCol8(data_ptr, buffer_size, 0);
        }
        else
        {
            data_ptr = &gBuffer[0];
            data_size = conn_ctxt->result;
            buffer_size =conn_ctxt-> result;
        }

                //
        // the header slot carries a file header, a request or a listing

        uint64_t header_type = ( buffer_size >= sizeof(uint64_t) ) ? MAKE_UINT64(data_ptr) : 0;
        DPrint("header_type: 0x%"PRIx64"\n", header_type);

        if ( header_type == FS_TYPE_REQ_HEADER )
        {
            s = handleRequest(conn_ctxt, data_ptr, buffer_size);
            conn_ctxt->data_state = DATA_STATE_DONE;
            goto clean;
        }
        
        if ( header_type == FS_TYPE_NOTICE )
        {
            // a skipped path or file, the transaction goes on
            FsAnswer notice;
            memset(&notice, 0, sizeof(notice));
            loadFsAnswer(data_ptr, (uint32_t)buffer_size, &notice);
            s = handleNotice(conn_ctxt, &notice);
            goto clean;
        }

        if ( header_type == FS_TYPE_ANSWER )
        {
            FsAnswer end_answer;
            memset(&end_answer, 0, sizeof(end_answer));
            loadFsAnswer(data_ptr, (uint32_t)buffer_size, &end_answer);
            printf("Server ended the transaction:\n");
            printFsError(end_answer.code);
            conn_ctxt->data_state = DATA_STATE_DONE;
            goto clean;
        }
        
        if ( header_type == FS_TYPE_LIST_HEADER )
        {
            FsListHeader list_header;
            memset(&list_header, 0, sizeof(list_header));
            printf("List header received: 0x%x\n", conn_ctxt->result);
            
            s = loadFsListHeader(data_ptr, buffer_size, &list_header);
            if ( s != 0 )
            {
                EPrintP("\nList header too short! (0x%x)\n", s);
                sendAnswer(4, FS_ERROR_WRONG_HEADER_SIZE, 0, conn_ctxt->client_socket, conn_ctxt->is_encrypted);
                goto clean;
            }
            
            // reuse the file header for the block bookkeeping
            file_header->type = FS_TYPE_LIST_HEADER;
            file_header->file_size = (size_t)list_header.data_size;
            file_header->parts_block_size = list_header.parts_block_size;
            file_header->parts_count = list_header.parts_count;
            file_header->parts_rest = list_header.parts_rest;
            file_header->hash_ln = 0;

            if ( conn_ctxt->is_encrypted )
                recv_data->data_full_size = ( list_header.parts_count * (size_t)list_header.parts_block_size ) + list_header.parts_rest;
            else
                recv_data->data_full_size = (size_t)list_header.data_size;
            recv_data->nrBlocks = list_header.parts_count;
            
            buffer_size = ( list_header.parts_count > 0 ) 
                        ? list_header.parts_block_size 
                        : list_header.parts_rest;
            if ( list_header.data_size == 0 )
            {
                // an empty listing ends with its header, no blocks follow
                printf("\n");
                printListing(NULL, 0, list_header.entry_count);

                errsv = sendAnswer(1, FS_PACKET_SUCCESS, bytes_received, conn_ctxt->client_socket, conn_ctxt->is_encrypted);
                if ( errsv != 0 )
                    goto clean;

                if ( conn_ctxt->key_mode == KEY_MODE_AES && conn_ctxt->is_encrypted )
                {
                    // restore the transaction key for the next key header
                    s = generateAESKey(conn_ctxt->base_secret, AES_SECRET_SIZE);
                    if ( s != 0 )
                    {
                        EPrintP("\nRestoring transaction key failed! (0x%x)\n", s);
                        goto clean;
                    }
                }

                conn_ctxt->data_state = (conn_ctxt->is_encrypted) ? DATA_STATE_KEY_HEADER : DATA_STATE_FILE_HEADER;
                memset(key_header, 0, sizeof(*key_header));
                printf("\n");
                goto clean;
            }
            if ( !buffer_size )
            {
                EPrintP("Invalid listing size! (0x%x)\n", -1);
                sendAnswer(4, FS_ERROR_INVALID_SIZE, 0, conn_ctxt->client_socket, conn_ctxt->is_encrypted);
                s = -1;
                goto clean;
            }
            
            conn_file->file_buffer = (uint8_t*)malloc(buffer_size);
            conn_file->mem_sink = (uint8_t*)malloc((size_t)list_header.data_size);
            if ( !conn_file->file_buffer || !conn_file->mem_sink )
            {
                EPrintP("Malloc listing buffer failed! (0x%x)\n", -1);
                sendAnswer(4, FS_ERROR_ALLOC_FILE_BUFFER, 0, conn_ctxt->client_socket, conn_ctxt->is_encrypted);
                s = -1;
                goto clean;
            }
            conn_file->file_buffer_ln = buffer_size;
            conn_file->mem_sink_size = (size_t)list_header.data_size;
            conn_file->mem_sink_offset = 0;
            conn_file->entry_count = list_header.entry_count;

            errsv = sendAnswer(1, FS_PACKET_SUCCESS, bytes_received, conn_ctxt->client_socket, conn_ctxt->is_encrypted);
            if ( errsv != 0 )
            {
                goto clean;
            }

            conn_ctxt->data_state = DATA_STATE_FILE_DATA;
            goto clean;
        }

        printf("File header received: 0x%x\n", conn_ctxt->result);

        s = loadFsFileHeader(data_ptr, buffer_size, file_header, base_name, BASE_NAME_MAX_SIZE, sub_dir, SUB_DIR_MAX_SIZE, hash, SHA256_BYTES_LN);
        if ( s != 0 )
        {
            EPrintP("\nExpected file header too short! (0x%x)\n", s);
            sendAnswer(4, FS_ERROR_WRONG_HEADER_SIZE, 0, conn_ctxt->client_socket, conn_ctxt->is_encrypted);
            goto clean;
        }
        printFsFileHeader(file_header, "  ");

        if ( file_header->type != FS_TYPE_FILE_HEADER )
        {
            EPrintP("\nExpected file header, but got 0x%"PRIx64"! (0x%x)\n", key_header->type, s);
            sendAnswer(4, FS_ERROR_WRONG_HEADER_TYPE, 0, conn_ctxt->client_socket, conn_ctxt->is_encrypted);
            goto clean;
        }
        conn_ctxt->files_started++;
        
        if ( strlen(rec_dir) + file_header->sub_dir_ln + file_header->base_name_ln + 3 >= MAX_PATH )
        {
            sendAnswer(4, FS_ERROR_FILE_PATH_TOO_BIG, 0, conn_ctxt->client_socket, conn_ctxt->is_encrypted);
            s = -1;
            goto clean;
        }
        
        s = createFilePath(file_path, MAX_PATH, rec_dir, sub_dir, base_name, file_header, conn_ctxt->client_socket, conn_ctxt->is_encrypted);
        if ( s != 0 )
            goto clean;

        printf("  file_path: %s\n", file_path);
#ifdef CHECK_EXEC_TIME
        t0 = timing_begin("  ");
#endif
        
        if ( conn_ctxt->is_encrypted )
            recv_data->data_full_size = ( file_header->parts_count * (size_t)file_header->parts_block_size ) + file_header->parts_rest;
        else
            recv_data->data_full_size = file_header->file_size;
        recv_data->nrBlocks = file_header->parts_count;

        // allocate file block buffer
        buffer_size = ( file_header->parts_count > 0 ) 
                    ? file_header->parts_block_size 
                    : file_header->parts_rest;
        if ( !buffer_size )
        {
            EPrintP("Nothing to malloc, invalid size! (0x%x)\n", -1);
            sendAnswer(4, FS_ERROR_INVALID_SIZE, 0, conn_ctxt->client_socket, conn_ctxt->is_encrypted);
            s = -1;
            goto clean;
        }
        conn_file->file_buffer = (uint8_t*)malloc(buffer_size);
        if ( !conn_file->file_buffer )
        {
            EPrintP("Malloc file buffer failed! (0x%x)\n", -1);
            sendAnswer(4, FS_ERROR_ALLOC_FILE_BUFFER, 0, conn_ctxt->client_socket, conn_ctxt->is_encrypted);
            s = -1;
            goto clean;
        }
        DPrint("  buffer of 0x%x bytes allocated.\n", buffer_size);
        conn_file->file_buffer_ln = buffer_size;
        
        // create file
        errno = 0;
        conn_file->fp = fopen(file_path, "wb");
        errsv = errno;
        if ( conn_file->fp == NULL )
        {
            EPrintP("Creating file \"%s\" failed! (0x%x)\n", file_path, errsv);
            sendAnswer(2, FS_ERROR_CREATE_FILE, 0, conn_ctxt->client_socket, conn_ctxt->is_encrypted);
            s = -1;
            goto clean;
        }
        DPrint("  file created\n");

        // send header-received answer
        errsv = sendAnswer(1, FS_PACKET_SUCCESS, bytes_received, conn_ctxt->client_socket, conn_ctxt->is_encrypted);
        if ( errsv != 0 )
        {
            goto clean;
        }
        
        conn_ctxt->data_state = DATA_STATE_FILE_DATA;
    }
    else if ( conn_ctxt->data_state == DATA_STATE_FILE_DATA )
    {
        DPrint("File data received: 0x%x\n", conn_ctxt->result);
        DPrint("nrBlocks: 0x%x\n", recv_data->nrBlocks);
        
        if ( !conn_file->file_buffer )
        {
            EPrintP("No file buffer found! (0x%x)\n", -1);
            sendAnswer(4, FS_ERROR_NULL_FILE_BUFFER, 0, conn_ctxt->client_socket, conn_ctxt->is_encrypted);
            s = -1;
            goto clean;
        }
        if ( recv_data->block_bytes_received + bytes_received > conn_file->file_buffer_ln )
        {
            EPrintP("Block overflow: 0x%x + 0x%x > 0x%x!\n", recv_data->block_bytes_received, bytes_received, conn_file->file_buffer_ln);
            sendAnswer(4, FS_ERROR_INVALID_SIZE, 0, conn_ctxt->client_socket, conn_ctxt->is_encrypted);
            s = -1;
            goto clean;
        }
        DPrint("copy bytes into file buffer\n");
        memcpy(&(conn_file->file_buffer)[recv_data->block_bytes_received], gBuffer, bytes_received);
        
        recv_data->block_bytes_received += bytes_received;
        conn_file->file_bytes_received += bytes_received;
        DPrint("block_bytes_received: 0x%x\n", recv_data->block_bytes_received);
        DPrint("file_bytes_received: 0x%zx\n", conn_file->file_bytes_received);

        printProgress(conn_file->file_bytes_received, recv_data->data_full_size);

        // writing block 
        if ( recv_data->nrBlocks > 0 && recv_data->block_bytes_received == file_header->parts_block_size )
        {
            uint32_t part_index = file_header->parts_count - (recv_data->nrBlocks);
            DPrint("Writing block 0x%x\n", part_index);
            buffer_size = (uint32_t)file_header->parts_block_size;
            s = writeBlockToFile(conn_ctxt->is_encrypted, conn_ctxt->client_socket, conn_file->file_buffer, &buffer_size, conn_file, part_index, file_header->parts_count);
            if ( s != 0 )
                goto clean;
            
            recv_data->nrBlocks--;
            
            DPrint("\n");
            DPrint("File block received successfully\n");
            
            memset(conn_file->file_buffer, 0, conn_file->file_buffer_ln);
            recv_data->block_bytes_received = 0;

            DPrint("Awaiting next block\n");
        }

        // writing rest 
        if ( recv_data->nrBlocks == 0 
            && file_header->parts_rest != 0
            && recv_data->block_bytes_received == file_header->parts_rest )
        {
            DPrint("Writing rest\n");
            uint32_t part_index = file_header->parts_count - recv_data->nrBlocks;
            buffer_size = (uint32_t)file_header->parts_rest;
            s = writeBlockToFile(
                conn_ctxt->is_encrypted, 
                conn_ctxt->client_socket, 
                conn_file->file_buffer, 
                &buffer_size, 
                conn_file, 
                part_index, 
                file_header->parts_count
            );
            if ( s != 0 )
                goto clean;

            DPrint("File rest received successfully\n");
            
            memset(conn_file->file_buffer, 0, conn_file->file_buffer_ln);
            recv_data->block_bytes_received = 0;
        }

        // fully received, send answer, check hash
        if ( conn_file->file_bytes_received == recv_data->data_full_size )
        {
            DPrint("File fully received.\n");

            // does not work, if block answer is sent without intermediate wait for other sides's response,
            // because the two answers (block answer, and fully-received answer) might be buffered and sent at once.
//            DPrint("Sending answer.\n");
//            // send file-fully-received answer
//            errsv = sendAnswer(2, FS_PACKET_SUCCESS, conn_file->file_bytes_received, ClientSocket, is_encrypted);
//            if ( errsv != 0 )
//            {
//                goto clean;
//            }
            if ( conn_file->file_buffer )
                free(conn_file->file_buffer);
            conn_file->file_buffer = NULL;

            if ( conn_file->mem_sink )
            {
                printf("\n\n");
                printListing(conn_file->mem_sink, conn_file->mem_sink_offset, conn_file->entry_count);
                free(conn_file->mem_sink);
                conn_file->mem_sink = NULL;
                conn_file->mem_sink_size = 0;
                conn_file->mem_sink_offset = 0;
            }
            else
            {
                printf("\n");
                printf("File received successfully\n");
#ifdef CHECK_EXEC_TIME
                // int64_t d = 
                timing_end("  ", t0);

                //CHAR cmd[0x200] = { 0 };
                //snprintf(cmd, 0x200, "echo 0x%x : %lld.%06lld s >> C:\\bin\\fs-speed-test.txt", file_header->parts_block_size,  (long long)(d / 1000000LL), (long long)(d % 1000000LL));
                //system(cmd);
#endif

                // Close before calculating hash
                if ( conn_file->fp )
                    fclose(conn_file->fp);
                conn_file->fp = NULL;

                if ( file_header->hash_ln > 0 )
                {
                    if ( checkHash(file_path, file_header->hash) )
                    {
                        printf("  Checking hash: correct.\n");
                        conn_ctxt->files_ok++;
                    }
                    else
                    {
                        printf("  Checking hash: ERROR!\n");
                    }
                }
                else
                {
                    conn_ctxt->files_ok++;
                }
            }

            if ( conn_ctxt->key_mode == KEY_MODE_AES && conn_ctxt->is_encrypted )
            {
                // restore the transaction key for the next key header
                s = generateAESKey(conn_ctxt->base_secret, AES_SECRET_SIZE);
                if ( s != 0 )
                {
                    EPrintP("\nRestoring transaction key failed! (0x%x)\n", s);
                    goto clean;
                }
            }

            conn_ctxt->data_state = (conn_ctxt->is_encrypted) ? DATA_STATE_KEY_HEADER : DATA_STATE_FILE_HEADER;
            memset(key_header, 0, sizeof(*key_header)); 

            // only a receiving server waits for whatever comes next,
            // a get/list client follows the server's transaction
            if ( conn_ctxt->flags & FLAG_SERVER )
                printf("Ready for next\n");
            printf("\n");
        }
    }

clean:
    if ( s != 0 )
    {
        if ( conn_file->fp )
            fclose(conn_file->fp);
        conn_file->fp = NULL;

        if ( conn_file->file_buffer )
            free(conn_file->file_buffer);
        conn_file->file_buffer = NULL;
    }
    return s;
}

static int sendFsMessage(uint64_t type, uint8_t state, uint32_t code, size_t info, SOCKET sock, bool is_encrypted)
{
    FEnter();

    int errsv;
    sendlen_t bytes_sent;
    sendlen_t send_size;
    int s = 0;

    size_t answer_offset = ( is_encrypted ) ? AES_GCM_PREFIX_SIZE : 0;
    uint8_t* answer_ptr = &gBuffer[answer_offset];
    uint8_t* tag_ptr = ( is_encrypted ) ? &gBuffer[AES_GCM_NONCE_SIZE] : NULL;
    //size_t rest_size = BUFFER_SIZE - AES_GCM_PREFIX_SIZE;

    FsAnswer a = { .type = type, .state = state, .code = code, .info = info };
    uint32_t answer_size = (uint32_t)saveFsAnswer(answer_ptr, &a);
    uint32_t data_buffer_size = BUFFER_SIZE;
    //uint8_t* buffer_ptr = (uint8_t*)gBuffer;
    
    DPrint("sendAnswer\n");
    DPrint("  gBuffer: %p\n", gBuffer);

    DPrint("  plain answer: %p\n", answer_ptr);
    DPrintMemCol8(answer_ptr, answer_size, 0);
    
    if ( is_encrypted )
    {
        uint8_t nonce[AES_GCM_NONCE_SIZE];
        s = generateNonce(nonce, AES_GCM_NONCE_SIZE);
        if ( s != 0 )
        {
            EPrintP("Generating Nonce failed! (0x%x)\n", s);
            goto clean;
        }
        // prefix with nonce [0:11]
        memcpy(gBuffer, nonce, AES_GCM_NONCE_SIZE);
        data_buffer_size -= AES_GCM_PREFIX_SIZE;
        DPrint("  nonce: %p\n", (void*)nonce);
        DPrintBytes(gBuffer, AES_GCM_NONCE_SIZE);

        s = encryptData(
            answer_ptr, 
            answer_size, 
            &answer_ptr, 
            &data_buffer_size, 
            nonce, 
            AES_GCM_NONCE_SIZE,
            tag_ptr,
            AES_GCM_TAG_SIZE,
            NULL,
            0
        );
        if ( s != 0 )
        {
            EPrintP("\nEncrypting answer failed! (0x%x)\n", s);
            goto clean;
        }
        DPrint("  encrypted answer:\n");
        DPrintBytes(answer_ptr, data_buffer_size);

        send_size = AES_GCM_PREFIX_SIZE + data_buffer_size;
    }
    else
    {
        send_size = answer_size;
    }
    DPrint("send_size: 0x%zx\n", (size_t)send_size);

    // make compiler happy sanity check
    if ( send_size < 0 || (uint32_t)send_size > BUFFER_SIZE )
    {
        EPrintP("Answer send size out of range! (0x%x)\n", (uint32_t)send_size);
        s = -1;
        goto clean;
    }
    errno = 0;

#if defined(_WIN32)
// disabling false positive:
// warning C6385: Reading invalid data from 'gBuffer'
#pragma warning(disable: 6385)
#endif
    bytes_sent = send(sock, (char*)gBuffer, send_size, 0);
#if defined(_WIN32)
#pragma warning(default: 6385)
#endif
    
    DPrint("  bytes_sent: 0x%x\n", (int)bytes_sent);
    if ( bytes_sent < 0 )
    {
        errsv = getLastSError();
        EPrintP("Sending answer failed! (0x%x)\n", errsv);
        return -3;
    }

clean:

    FLeave();
    return s;
}

int sendAnswer(uint8_t state, uint32_t code, size_t info, SOCKET sock, bool is_encrypted)
{
    return sendFsMessage(FS_TYPE_ANSWER, state, code, info, sock, is_encrypted);
}

int sendNotice(uint32_t code, size_t info, SOCKET sock, bool is_encrypted)
{
    FsAnswer answer;
    int s;

    s = sendFsMessage(FS_TYPE_NOTICE, 3, code, info, sock, is_encrypted);
    if ( s != 0 )
        return s;

    // keep the ping-pong: the receiver acknowledges the notice
    return receiveAnswer(&answer, sock, is_encrypted);
}

bool checkHash(char* path, uint8_t* f_hash)
{
    uint8_t hash[SHA256_BYTES_LN];
    int s;

    printf("Calculating hash...");
    s = sha256File(path, hash, SHA256_BYTES_LN);
    if ( s != 0 )
    {
        EPrintCr();
        EPrintP("Calculating hash failed! (0x%x)\n", s);
        return false;
    }
    printf("\r");
    printHash(hash, SHA256_BYTES_LN, "  hash: ", "\n");

    return memcmp(hash, f_hash, SHA256_BYTES_LN) == 0;
}

int createFilePath(
    char* FilePath, // out
    uint32_t FilePathMaxSize, 
    char* ParentDir, 
    char* SubDir, 
    char* BaseName, 
    FsFileHeader* FileHeader, 
    SOCKET ClientSocket, 
    bool IsEncrypted
)
{
    FEnter();
    
    int s = 0;

    int pb = 0;
    int bw = 0;
    size_t fpbw = 0;
    size_t pd_cb = strlen(ParentDir);
    
    // DPrint("  FilePath: %s\n", FilePath);
    DPrint("  FilePathMaxSize: 0x%x\n", FilePathMaxSize);
    DPrint("  ParentDir: %s\n", ParentDir);
    DPrint("  SubDir: %s\n", SubDir);
    DPrint("  BaseName: %s\n", BaseName);
    DPrint("  FileHeader: %p\n", (void*)FileHeader);
    // DPrint("  ClientSocket: %p\n", (void*)ClientSocket);
    DPrint("  IsEncrypted: %d\n", IsEncrypted);

    char* tmpPath = malloc(FilePathMaxSize);
    if ( !tmpPath )
    {
        s = getLastError();
        goto clean;
    }
    
    memset(FilePath, 0, FilePathMaxSize);
    memset(tmpPath, 0, FilePathMaxSize);
    bw = sprintf(tmpPath, "%s", ParentDir);
    if ( bw == -1 )
    {
        s = -1;
        goto clean;
    }
    pb += bw;

    // tmpPath = ParentDir
    if ( FileHeader->sub_dir_ln != 0 )
    {
        convertPathSeparator(SubDir);
        cropTrailingSlash(SubDir);
        // construct directory string
        bw = sprintf(&tmpPath[pb], "%c%s", PATH_SEPARATOR, SubDir);
        if ( bw == -1 )
        {
            s = -1;
            goto clean;
        }
        pb += bw;
        // tmpPath = ParentDir/SubDir
        
        // get abs path
        fpbw = getFullPathName(tmpPath, FilePathMaxSize, FilePath, NULL);
        // check if we are still in ParentDir
        if ( !fpbw || fpbw >= FilePathMaxSize
            || strncmp(FilePath, ParentDir, pd_cb) != 0
            || (FilePath[pd_cb] != PATH_SEPARATOR && FilePath[pd_cb] != '\0') )
        {
            s = -2;
            goto clean;
        }

        // create directory
        s = mkdir_r(FilePath);
        if ( s != 0 )
            goto clean;
    }

    // add BaseName to construct full file path
    bw = sprintf(&tmpPath[pb], "%c%s", PATH_SEPARATOR, BaseName);
    // tmpPath = ParentDir/SubDir/BaseName
    if ( bw < 0 || (uint32_t)bw >= FilePathMaxSize )
    {
        s = getLastError();
        EPrintP("sprintf failed! (0x%x)\n", s);
        goto clean;
    }
    DPrint("  tmpPath: %s\n", tmpPath);
    // get abs path
    char* checkBaseName = NULL;
    fpbw = getFullPathName(tmpPath, FilePathMaxSize, FilePath, (char**)&checkBaseName);
    // check if we are still in ParentDir and baseName fits

    DPrint("FilePath: %s\n", FilePath);
    DPrint("ParentDir: %s\n", ParentDir);
    DPrint("checkBaseName: %s\n", checkBaseName);
    DPrint("BaseName: %s\n", BaseName);
    // DPrint("fpbw: 0x%zx\n", fpbw);
    // DPrint("FilePathMaxSize: 0x%x\n", FilePathMaxSize);
    // DPrint("pd_cb: 0x%zx\n", pd_cb);
    // DPrint("strncmp(FilePath, ParentDir, pd_cb): 0x%x\n", strncmp(FilePath, ParentDir, pd_cb));
    DPrint("FilePath[%zx]: 0x%x\n", pd_cb, FilePath[pd_cb]);
    // DPrint("strcmp(checkBaseName, BaseName): 0x%x\n", strcmp(checkBaseName, BaseName));

    if ( !fpbw || fpbw >= FilePathMaxSize
        || strncmp(FilePath, ParentDir, pd_cb) != 0
        || (FilePath[pd_cb] != PATH_SEPARATOR && FilePath[pd_cb] != '\0')
        || strcmp(checkBaseName, BaseName) != 0 )
    {
        s = -3;
        EPrintP("parent dir check failed! (0x%x)\n", s);
        goto clean;
    }
    s = 0;

    //memcpy(FilePath, tmpPath, pb);
    DPrint("  FilePath: %s\n", FilePath);
    
clean:
    if ( s != 0 )
    {
        sendAnswer(4, FS_ERROR_CREATE_DIR, 0, ClientSocket, IsEncrypted);
        memset(FilePath, 0, FilePathMaxSize);
    }
    if ( tmpPath )
        free(tmpPath);
    
    FLeave();
    return s;
}

void printProgress(size_t br, size_t fs)
{
    uint16_t pc = (uint16_t)(br * 100 / fs);
    printf("Bytes received: 0x%zx/0x%zx (%u%%).", br, fs, pc);
#ifdef DEBUG_PRINT
    printf("\n");
#else
    printf("\r");
#endif
}

int writeBlockToFile(
    bool is_encrypted,
    SOCKET ClientSocket,
    uint8_t* file_buffer,
    uint32_t* buffer_size,
    PCONN_FILE conn_file,
    uint32_t part_index, 
    uint32_t part_count
)
{
    int s = 0;

    //uint8_t* buffer_ptr = NULL;
    size_t bytes_written;

    uint8_t* data_ptr = file_buffer; // reassigned to [28:] in the encrypted branch
    uint32_t data_size = 0;
    
    DPrint("writeBlockToFile\n");

    // decrypt block buffer
    if ( is_encrypted )
    {
        FsAad aad = { 
            .part_index = part_index,
            .part_count = part_count
        };

        uint8_t* nonce_ptr = file_buffer; // [0:11]
        uint8_t* tag_ptr = &file_buffer[AES_GCM_NONCE_SIZE]; // [12:27]
        data_ptr = &file_buffer[AES_GCM_PREFIX_SIZE]; // [28:]
        data_size = *buffer_size - AES_GCM_PREFIX_SIZE;

        s = decryptData(
            data_ptr, 
            data_size,
            &data_ptr, 
            buffer_size,
            nonce_ptr, 
            AES_GCM_NONCE_SIZE,
            tag_ptr,
            AES_GCM_TAG_SIZE,
            (uint8_t*)&aad,
            FS_AAD_SIZE
        );
        if ( s != 0 )
        {
            EPrintP("\nDecrypting file data failed! (0x%x)\n", s);
            sendAnswer(4, FS_ERROR_DECRYPT_FILE_DATA, *buffer_size, ClientSocket, is_encrypted);
            return s;
        }
        DPrint("  file decrypted\n");
        data_size = *buffer_size;
    }
    else
    {
        data_size = *buffer_size;
    }
    DPrint("  buffer size: 0x%x\n", *buffer_size);
    
    // write file block or append to the listing buffer
    if ( conn_file->mem_sink != NULL )
    {
        if ( conn_file->mem_sink_offset + data_size > conn_file->mem_sink_size )
        {
            EPrintP("Listing overflow: 0x%zx + 0x%x > 0x%zx!\n", conn_file->mem_sink_offset, data_size, conn_file->mem_sink_size);
            sendAnswer(4, FS_ERROR_INVALID_SIZE, 0, ClientSocket, is_encrypted);
            return -1;
        }
        memcpy(&(conn_file->mem_sink)[conn_file->mem_sink_offset], data_ptr, data_size);
        conn_file->mem_sink_offset += data_size;
        bytes_written = data_size;
        s = 0;
    }
    else
    {
        errno = 0;
        bytes_written = fwrite(data_ptr, 1, data_size, conn_file->fp);
        s = errno;
    }

    if ( bytes_written != data_size )
    {
        EPrintP("Writing file failed! (0x%x)", s);
        sendAnswer(2, FS_ERROR_WRITE_FILE, bytes_written, ClientSocket, is_encrypted);
        if ( s == 0 )
            s = -1;
        return s;
    }

    DPrint("  block written\n");
    DPrint("  sending answer\n");

    // send file-block-received answer
    s = sendAnswer(2, FS_PACKET_SUCCESS, data_size, ClientSocket, is_encrypted);

    return s;
}

int handleRequest(PCONN_CTXT conn_ctxt, uint8_t* data_ptr, size_t data_size)
{
    FEnter();

    int s = 0;
    FsReqHeader req_header;
    char req_paths[REQ_PATH_MAX_SIZE];
    char full_path[MAX_PATH];
    char* req_base_name = NULL;
    uint8_t* entries = NULL;
    size_t entries_size = 0;
    uint32_t entry_count = 0;
    uint16_t send_flags = 0;
    size_t offset = 0;
    size_t rel_ln;
    uint16_t i;
    const char* rel = NULL;
    int allow_sub;

    memset(&req_header, 0, sizeof(req_header));
    memset(req_paths, 0, REQ_PATH_MAX_SIZE);
    memset(full_path, 0, MAX_PATH);

    if ( !IS_SHARING(conn_ctxt->flags) || conn_ctxt->share_root == NULL )
    {
        EPrintP("Not sharing! (0x%x)\n", -1);
        sendAnswer(4, FS_ERROR_NOT_SHARING, 0, conn_ctxt->client_socket, conn_ctxt->is_encrypted);
        s = -1;
        goto clean;
    }

    s = loadFsReqHeader(data_ptr, data_size, &req_header, req_paths, REQ_PATH_MAX_SIZE);
    if ( s != 0 )
    {
        EPrintP("Request header too short! (0x%x)\n", s);
        sendAnswer(4, FS_ERROR_WRONG_HEADER_SIZE, 0, conn_ctxt->client_socket, conn_ctxt->is_encrypted);
        goto clean;
    }
    printf("request received:\n");
    printFsReqHeader(&req_header, "  ");

    if ( req_header.op != FS_OP_GET && req_header.op != FS_OP_LIST )
    {
        EPrintP("Unknown request op 0x%x! (0x%x)\n", req_header.op, -1);
        sendAnswer(4, FS_ERROR_WRONG_REQUEST, 0, conn_ctxt->client_socket, conn_ctxt->is_encrypted);
        s = -1;
        goto clean;
    }

    // do not trust the announced count, the blob is the truth
    for ( offset = 0, i = 0; offset < req_header.path_ln; i++ )
        offset += strlen(&req_paths[offset]) + 1;
    if ( i != req_header.path_count )
    {
        EPrintP("Request path count mismatch: 0x%x != 0x%x! (0x%x)\n", i, req_header.path_count, -1);
        sendAnswer(4, FS_ERROR_WRONG_REQUEST, 0, conn_ctxt->client_socket, conn_ctxt->is_encrypted);
        s = -1;
        goto clean;
    }

    if ( req_header.block_size >= BUFFER_SIZE )
        setBlockSize(req_header.block_size);

    // the sub dirs of the share are only reachable if the server allows it
    allow_sub = ( conn_ctxt->flags & FLAG_RECURSIVE ) ? 1 : 0;

    send_flags = (uint16_t)(conn_ctxt->flags & FLAG_ENCRYPTED) | FLAG_AES_KEY_WRAP;
    if ( req_header.flags & FLAG_CHECK_FILE_HASH )
        send_flags |= FLAG_CHECK_FILE_HASH;
    if ( req_header.flags & FLAG_FLAT_COPY )
        send_flags |= FLAG_FLAT_COPY;
    if ( allow_sub && ( req_header.flags & FLAG_RECURSIVE ) )
        send_flags |= FLAG_RECURSIVE;

    if ( conn_ctxt->is_encrypted )
        setTransactionSecret(conn_ctxt->base_secret, AES_SECRET_SIZE);

    //
    // serve every requested path
    // A path that fails before anything of it was sent is reported 
    // to the client with a notice, and the next path is served.

    resetSendStats();

    offset = 0;
    for ( i = 0; i < req_header.path_count; i++ )
    {
        rel = &req_paths[offset];
        rel_ln = strlen(rel);
        offset += rel_ln + 1;

        printf("\nrequested: \"%s\"\n", rel);

        s = resolveSharePath(conn_ctxt->share_root, rel, full_path, MAX_PATH, allow_sub);
        if ( s != 0 )
        {
            // Only paths inside the reachable share can be reported as not found,
            // anything outside is refused before its existence is checked.
            uint32_t code = FS_ERROR_PATH_FORBIDDEN;
            if ( s == SHARE_PATH_NOT_FOUND )
                code = FS_ERROR_PATH_NOT_FOUND;
            else if ( s == SHARE_PATH_TOO_LONG )
                code = FS_ERROR_FILE_PATH_TOO_BIG;

            s = sendNotice(code, i + 1, conn_ctxt->client_socket, conn_ctxt->is_encrypted);
            if ( s != 0 )
                goto clean;
            continue;
        }
        
        // resolveSharePath only checks the requested path, not what is walked from it
        if ( !allow_sub 
            && dirExists(full_path) 
            && strcmp(full_path, conn_ctxt->share_root) != 0 )
        {
            EPrintP("Sub dirs are not shared! (0x%x)\n", -1);
            s = sendNotice(FS_ERROR_PATH_FORBIDDEN, i + 1, conn_ctxt->client_socket, conn_ctxt->is_encrypted);
            if ( s != 0 )
                goto clean;
            continue;
        }
        
        if ( req_header.op == FS_OP_LIST )
        {
            if ( !dirExists(full_path) )
            {
                EPrintP("Listing needs a directory! (0x%x)\n", -1);
                s = sendNotice(FS_ERROR_WRONG_REQUEST, i + 1, conn_ctxt->client_socket, conn_ctxt->is_encrypted);
                if ( s != 0 )
                    goto clean;
                continue;
            }

            s = buildListing(
                    conn_ctxt->share_root, 
                    full_path, 
                    allow_sub && ( req_header.flags & FLAG_RECURSIVE ), 
                    &entries, 
                    &entries_size, 
                    &entry_count
                );
            if ( s != 0 )
            {
                s = sendNotice(FS_ERROR_LIST_FAILED, i + 1, conn_ctxt->client_socket, conn_ctxt->is_encrypted);
                if ( s != 0 )
                    goto clean;
                continue;
            }

            s = sendListing(entries, entries_size, entry_count, conn_ctxt->client_socket, send_flags);
            free(entries);
            entries = NULL;
            if ( s != 0 )
                goto clean;
        }
        else if ( fileExists(full_path) )
        {
            getBaseName(full_path, strlen(full_path), &req_base_name);
            s = sendFile(full_path, req_base_name, 0, 0, conn_ctxt->client_socket, send_flags);
            if ( s == SEND_FILE_SKIPPED )
            {
                // nothing of it was sent, so the client can still be told
                s = sendNotice(FS_ERROR_OPEN_FILE, i + 1, conn_ctxt->client_socket, conn_ctxt->is_encrypted);
            }
            if ( s != 0 )
                goto clean;
        }
        else if ( dirExists(full_path) )
        {
            // files of the dir that fail early are reported by fileCB
            s = sendDir(full_path, conn_ctxt->client_socket, send_flags);
            if ( s != 0 )
                goto clean;
        }
        else
        {
            s = sendNotice(FS_ERROR_PATH_NOT_FOUND, i + 1, conn_ctxt->client_socket, conn_ctxt->is_encrypted);
            if ( s != 0 )
                goto clean;
        }
    }
    
    printf("\nRequest served.\n");
    if ( req_header.op == FS_OP_GET )
        printSendStats();
    
clean:
    if ( entries != NULL )
        free(entries);
    clearTransactionSecret();
    memset(req_paths, 0, REQ_PATH_MAX_SIZE);
    
    // the end of the transaction, the client's recv returns 0
    shutdown(conn_ctxt->client_socket, SD_SEND);
    
    FLeave();
    return s;
}

static int handleNotice(PCONN_CTXT conn_ctxt, PFsAnswer notice)
{
    int s;

    if ( notice->info > 0 )
        printf("Sender skipped path %zu: %s\n", notice->info, getFsErrorText(notice->code));
    else
        printf("Sender skipped a file: %s\n", getFsErrorText(notice->code));
    printf("\n");
    conn_ctxt->files_skipped++;

    // acknowledge, the sender waits for it before going on
    s = sendAnswer(1, FS_PACKET_SUCCESS, 0, conn_ctxt->client_socket, conn_ctxt->is_encrypted);

    // A notice replaces a whole item, so the next one starts from its beginning:
    // a key header if encrypted, a file header otherwise.
    conn_ctxt->data_state = (conn_ctxt->is_encrypted) 
                            ? DATA_STATE_KEY_HEADER 
                            : DATA_STATE_FILE_HEADER;

    return s;
}
