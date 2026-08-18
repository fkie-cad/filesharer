#ifndef SHARED_AES_CNG_H
#define SHARED_AES_CNG_H

#include <windows.h>
#include <bcrypt.h>

#include <stdint.h>


#define AES_STD_BLOCK_SIZE (0x10)
#define AES_IV_SIZE AES_STD_BLOCK_SIZE

#define AES_GCM_NONCE_SIZE (0xC)
#define AES_GCM_TAG_SIZE (0x10)
#define AES_GCM_PREFIX_SIZE (AES_GCM_NONCE_SIZE + AES_GCM_TAG_SIZE)  // 0x1C

#define GET_ENC_AES_CBC_SIZE(__ds__) ( __ds__ + ( AES_STD_BLOCK_SIZE - ( __ds__ % AES_STD_BLOCK_SIZE ) ) )


typedef struct _AES_CTXT {
    BCRYPT_ALG_HANDLE alg;
    BCRYPT_KEY_HANDLE key;
    PUCHAR key_obj;
    ULONG key_obj_ln;
    ULONG block_size;
} AES_CTXT, * PAES_CTXT;

/**
 * Open RSA provider, get block size, set cipher mode.
 * Remember to clean.
 */
int AES_init(
    PAES_CTXT ctxt
);

/**
 * Generate AES key with given secret.
 * Remember to destroy.
 */
int AES_generateKey(
    PAES_CTXT ctxt,
    PUCHAR secret,
    ULONG secret_ln
);

/**
 * Encrypt buffer.
 * Allocates encrypted buffer. Be sure to free it afterwards.
 */
int AES_cbc_encrypt(
    PAES_CTXT ctxt,
    PUCHAR plain,
    ULONG plain_ln,
    PUCHAR* enrypted,
    PULONG encrypted_ln,
    PUCHAR iv,
    ULONG iv_ln
);

/**
 * Decrypt buffer.
 * Allocates plain buffer. Be sure to free it afterwards.
 */
int AES_cbc_decrypt(
    PAES_CTXT ctxt,
    PUCHAR encrypted,
    ULONG encrypted_ln,
    PUCHAR* plain,
    PULONG plain_ln,
    PUCHAR iv,
    ULONG iv_ln
);

/**
 * Encrypt buffer.
 * Allocates encrypted buffer. 
 * Be sure to free it afterwards.
 */
int AES_gcm_encrypt(
    _In_ PAES_CTXT ctxt,
    _In_ PUCHAR plaintext, 
    _In_ ULONG plaintext_ln,
    _In_ PUCHAR nonce, 
    _In_ ULONG nonce_ln, // 12
    _Inout_ PUCHAR *ciphertext, 
    _Inout_ PULONG ciphertext_ln, 
    _Out_ PUCHAR tag,
    _In_ ULONG tag_ln, // 16
    _In_opt_ PUCHAR aad, 
    _In_ ULONG aad_ln
);

/**
 * Decrypt buffer.
 * Allocates plain buffer. 
 * Be sure to free it afterwards.
 */
int AES_gcm_decrypt(
    _In_ PAES_CTXT ctxt,
    _In_ PUCHAR ciphertext, 
    _In_ ULONG ciphertext_ln,
    _In_ PUCHAR nonce,
    _In_ ULONG nonce_ln,
    _In_ PUCHAR tag,
    _In_ ULONG tag_ln,
    _Inout_ PUCHAR *plaintext,
    _Inout_ PULONG plaintext_ln,
    _In_opt_ PUCHAR aad, 
    _In_ ULONG aad_ln
);

/**
 * Clean up.
 * Close provider, destroy key, free key buffer.
 */
int AES_clean(
    PAES_CTXT ctxt
);

/**
 * Clean up.
 * Destroy key, free key buffer.
 */
int AES_deleteKey(
    PAES_CTXT ctxt
);

#endif
