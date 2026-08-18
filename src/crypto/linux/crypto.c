#include "../crypto.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../../FsHeader.h"
#include "../../helper/numbers.h"

static RSA_CTXT rsa_ctxt;
static AES_CTXT aes_ctxt;

int c_init(
    char* path,
    int type
)
{
    int s = 0;

    s = RSA_init(&rsa_ctxt, RSA_PKCS1_OAEP_PADDING);
    if ( s != 0 )
    {
#ifdef ERROR_PRINT
        printf("RSA_init failed\n");
#endif
        return s;
    }

    if ( type == INIT_PUB_KEY )
    {
        s = importPubKeyFromFile(path);
        if ( s != 0 )
        {
#ifdef ERROR_PRINT
            printf("ERROR (0x%x): importPubKeyFromFile failed\n", s);
#endif
            return s;
        }
    }
    else if ( type == INIT_PRIV_KEY )
    {
        s = importPrivKeyFromFile(path);
        if ( s != 0 )
        {
#ifdef ERROR_PRINT
            printf("ERROR (0x%x): importPrivKeyFromFile failed\n", s);
#endif
            return s;
        }
    }
    else
    {
#ifdef ERROR_PRINT
        printf("ERROR: unknown key type to import!\n");
#endif
        return -1;
    }

    s = init_AES();

    return s;
}

int init_AES()
{
    int s = AES_init(&aes_ctxt);
    if ( s < 0 )
    {
#ifdef ERROR_PRINT
        printf("AES_init failed\n");
#endif
        return -1;
    }

    return s;
}

int generateSecret(
    uint8_t* secret,
    uint32_t secret_ln
)
{
    return generateRand(secret, secret_ln);
}

int generateIV(
    uint8_t* iv,
    uint32_t iv_ln
)
{
    return generateRand(iv, iv_ln);
}

int generateNonce(
    uint8_t* nonce,
    uint32_t nonce_ln
)
{
    return generateRand(nonce, nonce_ln);
}

int generateRand(
    uint8_t* rand,
    uint32_t rand_ln
)
{
    int status;
    memset(rand, 0, rand_ln);
    status = AES_generateRandom(
        rand,
        (int)rand_ln
    );
    if ( status != 0 )
    {
#ifdef ERROR_PRINT
        printf("AES_generateRandom failed\n");
#endif
        rand = NULL;
        rand_ln = 0;
    }

    return status;
}

int importPubKeyFromFile(
    const char* path
)
{
    int s = RSA_importPubKeyFromFile(&rsa_ctxt, path);
    if ( s != 0 )
    {
#ifdef ERROR_PRINT
        printf("RSA_importPubKeyFromFile failed\n");
#endif
        return s;
    }

    return 0;
}

int importPrivKeyFromFile(
    const char* path
)
{
    int s = RSA_importPrivKeyFromFile(&rsa_ctxt, path);
    if ( s != 0 )
    {
#ifdef ERROR_PRINT
        printf("RSA_importPrivKeyFromFile failed\n");
#endif
        return s;
    }

    return 0;
}

int generateAESKey(
    uint8_t* secret,
    uint32_t secret_ln
)
{
    int s;

    if ( aes_ctxt.key != NULL )
    {
        AES_deleteKey(&aes_ctxt);
    }

    s = AES_generateKey(
        &aes_ctxt,
        secret,
        secret_ln
    );
    if ( s < 0 )
    {
#ifdef ERROR_PRINT
        printf("AES_generateKey failed\n");
#endif
        return s;
    }
    return 0;
}

int encryptKey(
    uint8_t* plain,
    uint32_t plain_ln,
    uint8_t** encrypted,
    uint32_t* encrypted_ln
)
{
    int s = 0;

//    if ( plain_ln < FS_KEY_HEADER_SIZE )
//    {
//#ifdef ERROR_PRINT
//        printf("Header buffer too small\n");
//#endif
//        return s;
//    }

    s = RSA_encrypt(
        &rsa_ctxt, 
        plain, 
        plain_ln, 
        encrypted, 
        encrypted_ln
    );
    if ( s != 0 )
    {
#ifdef ERROR_PRINT
        printf("RSA_encrypt failed\n");
#endif
        return s;
    }

    return 0;
}

int decryptKey(
    uint8_t* encrypted,
    uint32_t encrypted_ln,
    uint8_t** plain,
    uint32_t* plain_ln
)
{
    int s = 0;

    s = RSA_decrypt(
        &rsa_ctxt, 
        encrypted, 
        encrypted_ln, 
        plain, 
        plain_ln
    );
    if ( s != 0 )
    {
#ifdef ERROR_PRINT
        printf("RSA_decrypt failed\n");
#endif
        return s;
    }

    return 0;
}

int encryptDataCBC(
    uint8_t* plain,
    uint32_t plain_ln,
    uint8_t** encrypted,
    uint32_t* encrypted_ln,
    uint8_t* iv,
    uint32_t iv_ln
)
{
    int s = 0;
    
    s = AES_encrypt(
        &aes_ctxt,
        plain,
        plain_ln,
        encrypted,
        encrypted_ln,
        iv,
        iv_ln
    );
    if ( s < 0 )
    {
#ifdef ERROR_PRINT
        printf("AES_encrypt failed\n");
#endif
        return s;
    }

    return 0;
}

int decryptDataCBC(
    uint8_t* encrypted,
    uint32_t encrypted_ln,
    uint8_t** plain,
    uint32_t* plain_ln,
    uint8_t* iv,
    uint32_t iv_ln
)
{
    int s = 0;

    s = AES_decrypt(
        &aes_ctxt,
        encrypted,
        encrypted_ln,
        plain,
        plain_ln,
        iv,
        iv_ln
    );
    if ( s != 0 )
    {
#ifdef ERROR_PRINT
        printf("AES_decrypt failed\n");
#endif
        return s;
    }

    return 0;
}

int encryptData(
    uint8_t* plaintext,
    uint32_t plaintext_ln,
    uint8_t** ciphertext,
    uint32_t* ciphertext_ln,
    uint8_t* nonce,
    uint32_t nonce_ln,
    uint8_t* tag,
    uint32_t tag_ln,
    uint8_t* aad, 
    uint32_t aad_ln
)
{
    ULONG out_ln = 0;
    int s = AES_gcm_encrypt(
        &aes_ctxt,
        plaintext,
        plaintext_ln,
        nonce,
        nonce_ln,
        ciphertext,
        ciphertext_ln,
        tag,
        tag_ln,
        aad,
        aad_ln
    );
    if ( s < 0 )
    {
#ifdef ERROR_PRINT
        printf("ERROR: AES_gcm_encrypt failed (0x%x)\n", s);
#endif
        return s;
    }

    return 0;
}

int decryptData(
    uint8_t* ciphertext,
    uint32_t ciphertext_ln,
    uint8_t** plaintext,
    uint32_t* plaintext_ln,
    uint8_t* nonce,
    uint32_t nonce_ln,
    uint8_t* tag,
    uint32_t tag_ln,
    uint8_t* aad, 
    uint32_t aad_ln
)
{
    ULONG out_ln = 0;
    int s = AES_gcm_decrypt(
        &aes_ctxt,
        ciphertext,
        ciphertext_ln,
        nonce,
        nonce_ln,
        tag,
        tag_ln, // verified internally
        *plaintext, 
        plaintext_ln,
        aad,
        aad_ln
    );
    if ( s < 0 )
    {
#ifdef ERROR_PRINT
        printf("ERROR: AES_gcm_decrypt failed / tag mismatch (0x%x)\n", s);
#endif
        return s;
    }
    //*plaintext_ln = (uint32_t)out_ln;
    return 0;
}

int c_clean()
{
    clean_AES();
    RSA_clean(&rsa_ctxt);

    return 0;
}

int clean_AES()
{
    AES_clean(&aes_ctxt);
    return 0;
}

int delete_AESKey()
{
    return AES_deleteKey(&aes_ctxt);
}
