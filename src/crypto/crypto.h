#ifndef SHARED_CRYPTO_H
#define SHARED_CRYPTO_H

#include "../helper/env.h"

#ifdef _WIN32
#include "windows/AESCNG.h"
#include "windows/RSACNG.h"
#elif defined(_LINUX)
#include "linux/AESOpenSSL.h"
#include "linux/RSAOpenSSL.h"
#endif

#include <stdint.h>

#ifdef _WIN32
#define RSA_PADDING BCRYPT_PAD_OAEP
#elif defined(_LINUX)
#define RSA_PADDING RSA_PKCS1_OAEP_PADDING
#endif



#define INIT_PUB_KEY (0x1)
#define INIT_PRIV_KEY (0x2)

int c_init(
    char* path,
    int type
);

int init_AES();

int clean_AES();

int delete_AESKey();

int generateSecret(
    uint8_t* secret,
    uint32_t secret_ln
);

int generateIV(
        uint8_t* iv,
        uint32_t iv_ln
);

int generateNonce(
    uint8_t* nonce,
    uint32_t nonce_ln
);

int generateRand(
        uint8_t* rand,
        uint32_t rand_ln
);

int importPubKeyFromFile(
    const char* path
);

int importPrivKeyFromFile(
    const char* path
);

int generateAESKey(
    uint8_t* secret,
    uint32_t secret_ln
);

/**
 * Encrypt key header (aes secret) with RSA.
 */
int encryptKey(
    uint8_t* plain,
    uint32_t plain_ln,
    uint8_t** encrypted,
    uint32_t* encrypted_ln
);

/**
 * Decrypt key header (aes secret) with RSA.
 */
int decryptKey(
    uint8_t* encrypted,
    uint32_t encrypted_ln,
    uint8_t** plain,
    uint32_t* plain_ln
);

/**
 * Encrypt file header or data with AES
 */
int encryptDataCBC(
    uint8_t* plain,
    uint32_t plain_ln,
    uint8_t** encrypted,
    uint32_t* encrypted_ln,
    uint8_t* iv,
    uint32_t iv_ln
);

/**
 * Decrypt file header or data with AES
 */
int decryptDataCBC(
    uint8_t* encrypted,
    uint32_t encrypted_ln,
    uint8_t** plain,
    uint32_t* plain_ln,
    uint8_t* iv,
    uint32_t iv_ln
);

int encryptData(
    uint8_t* plaintext,
    uint32_t plaintext_ln,
    uint8_t** ciphertext,
    uint32_t* ciphertext_ln, // in: buffer size, out: cipher size
    uint8_t* nonce,
    uint32_t nonce_ln,
    uint8_t* tag, // out
    uint32_t tag_ln,
    uint8_t* aad, 
    uint32_t aad_ln
);

int decryptData(
    uint8_t* ciphertext,
    uint32_t ciphertext_ln,
    uint8_t** plaintext,
    uint32_t* plaintext_ln,
    uint8_t* nonce,
    uint32_t nonce_ln,
    uint8_t* tag, // IN: verified by decrypt
    uint32_t tag_ln,
    uint8_t* aad, 
    uint32_t aad_ln
);

int c_clean();

#endif
