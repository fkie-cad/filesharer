#ifndef SHARED_TRANSFER_H
#define SHARED_TRANSFER_H

#include "helper/env.h"

#if defined(_WIN32)
#include "net/winSock.h"
#elif defined(_LINUX)
#include "net/linSock.h"
#endif
#include "net/sock.h"

#include <stdint.h>

#include "helper/types.h"
#include "FsHeader.h"

// the key header is RSA wrapped, the receiver owns the private key (send direction)
#define KEY_MODE_RSA (0x1)
// the key header is AES wrapped with the transaction key (serve direction)
#define KEY_MODE_AES (0x2)

// sendFile result: the file failed before anything was sent, the stream is still in sync
#define SEND_FILE_SKIPPED (1)

//
// sender side, implemented in client.c
//

void setBlockSize(
    uint32_t block_size
);

void setTransactionSecret(
    const uint8_t* secret, 
    uint32_t secret_ln
);

void clearTransactionSecret(void);

void resetSendStats(void);

void printSendStats(void);

int runRequestClient(
    int argc, 
    char** argv, 
    int start_i, 
    SOCKET sock, 
    uint16_t flags, 
    char* out_dir
);

int sendFile(
    const char* file_path,
    const char* base_name,
    uint16_t sd_id,
    uint16_t sd_ln,
    SOCKET sock,
    uint16_t flags
);

int sendDir(
    const char* dir_path,
    SOCKET sock,
    uint16_t flags
);

int sendListing(
    uint8_t* entries,
    size_t entries_size,
    uint32_t entry_count,
    SOCKET sock,
    uint16_t flags
);

int receiveAnswer(
    PFsAnswer answer,
    SOCKET sock,
    bool is_encrypted
);


//
// receiver side, implemented in server.c
//

int runRecvLoop(
    SOCKET sock,
    char* target_dir,
    char* share_root,
    uint16_t flags,
    uint8_t key_mode,
    uint8_t* base_secret
);

int sendAnswer(
    uint8_t state,
    uint32_t code,
    size_t info,
    SOCKET sock,
    bool is_encrypted
);

/**
 * Send a notice about a skipped path or file and wait for its acknowledgement.
 * Unlike an error answer it does not end the transaction.
 * info: the 1-based index of the requested path, 0 for a file inside a requested dir
 */
int sendNotice(
    uint32_t code,
    size_t info,
    SOCKET sock,
    bool is_encrypted
);

#endif
