#include "AESCNG.h"

#include <winternl.h>
#include <stdio.h>
#include <wincrypt.h> // old
#include <stdlib.h>

#include "../../inc/winDefs.h"
#include "../../helper/print.h"
#include "../../helper/winErrPrint.h"


int AES_init(
    PAES_CTXT ctxt
)
{
    NTSTATUS status = STATUS_SUCCESS;
    ULONG size;
    
    RtlZeroMemory(ctxt, sizeof(AES_CTXT));

    // Open provider.
    status = BCryptOpenAlgorithmProvider(
        &ctxt->alg,
        BCRYPT_AES_ALGORITHM,
        NULL,
        0
    );
    if ( !NT_SUCCESS(status) )
    {
        EPrint("BCryptOpenAlgorithmProvider failed! (0x%x)\n", status);
        return -1;
    }

    // Calculate the block length
    status = BCryptGetProperty(
        ctxt->alg, 
        BCRYPT_BLOCK_LENGTH, 
        (PUCHAR)&ctxt->block_size, 
        sizeof(ctxt->block_size), 
        &size, 
        0
    );
    if ( !NT_SUCCESS(status) )
    {
        EPrint("get block length failed! (0x%x)\n", status);
        PrintCSBackupAPIErrorMessage(status);
        ctxt->block_size = 0;
        return -1;
    }

    // Set chain mode CBC
    status = BCryptSetProperty(
        ctxt->alg, 
        BCRYPT_CHAINING_MODE, 
        (PBYTE)BCRYPT_CHAIN_MODE_GCM, 
        sizeof(BCRYPT_CHAIN_MODE_GCM), 
        0
    );
    if ( !NT_SUCCESS(status) )
    {
        EPrint("set chain mode failed! (0x%x)\n", status);
        PrintCSBackupAPIErrorMessage(status);
        return -1;
    }

    return 0;
}

int AES_generateKey(
    PAES_CTXT ctxt,
    PUCHAR secret,
    ULONG secret_ln
)
{
    NTSTATUS status = STATUS_SUCCESS;
    ULONG data_ln;

    // get needed length of key block
    status = BCryptGetProperty(
        ctxt->alg,
        BCRYPT_OBJECT_LENGTH, 
        (PBYTE)&ctxt->key_obj_ln, 
        sizeof(ULONG), 
        &data_ln, 
        0
    );
    if ( !NT_SUCCESS(status) )
    {
        EPrint("BCryptGetProperty failed! (0x%x)\n", status);
        goto clean;
    }

    // Allocate the key object on the heap.
    ctxt->key_obj = (PUCHAR)HeapAlloc(GetProcessHeap(), 0, ctxt->key_obj_ln);
    if( ctxt->key_obj == NULL )
    {
        EPrint("HeapAlloc failed! (0x%x)\n", GetLastError());
        PrintCSBackupAPIErrorMessage(GetLastError());
        status = STATUS_INSUFFICIENT_RESOURCES;
        goto clean;
    }

    // generate key 
    status = BCryptGenerateSymmetricKey(
        ctxt->alg,
        &ctxt->key,
        ctxt->key_obj,
        ctxt->key_obj_ln,
        secret,
        secret_ln,
        0
    );
    if ( !NT_SUCCESS(status) )
    {
        EPrint("BCryptGenerateSymmetricKey failed! (0x%x)\n", status);
        PrintCSBackupAPIErrorMessage(status);
        goto clean;
    }

clean:
    ;
    return (int)status;
}

BOOLEAN buffersAreOverlapping(PVOID Buffer1, ULONG Buffer1Size, PVOID Buffer2, ULONG Buffer2Size, BOOLEAN mayBeEqual)
{
    SIZE_T Address1 = (SIZE_T)Buffer1;
    SIZE_T Address2 = (SIZE_T)Buffer2;

    if ( Buffer1 == NULL || Buffer2 == NULL )
        return FALSE;
    if ( Address1 == Address2 )
        return !mayBeEqual;

    if ( Address1 < Address2 )
    {
        return !(Address1 + Buffer1Size <= Address2);
    }
    else
    {
        return !(Address2 + Buffer2Size <= Address1);
    }
}

int AES_cbc_encrypt(
    PAES_CTXT ctxt,
    PUCHAR plain,
    ULONG plain_ln,
    PUCHAR* encrypted,
    PULONG encrypted_ln,
    PUCHAR iv,
    ULONG iv_ln
)
{
    NTSTATUS status = STATUS_SUCCESS;
    UCHAR ivt[AES_STD_BLOCK_SIZE];
    ULONG size;
    
    // check if buffers are overlapping
    if ( buffersAreOverlapping(plain, plain_ln, *encrypted, *encrypted_ln, TRUE) )
    {
        status = STATUS_BUFFER_OVERFLOW; // is there better status??
        EPrint("Buffers are overlapping! (0x%x)\n", status);
        goto clean;
    }
    
    // copy iv, because it will be consumed during encryption
    if ( iv_ln != AES_STD_BLOCK_SIZE )
    {
        status = STATUS_UNSUCCESSFUL;
        EPrint("unknown size of IV! (0x%x)\n", status);
        goto clean;
    }
    memcpy(ivt, iv, iv_ln);
    
    // Get the output buffer size.
    status = BCryptEncrypt(
        ctxt->key, 
        plain, 
        plain_ln,
        NULL,
        ivt,
        ctxt->block_size,
        NULL, 
        0, 
        &size, 
        BCRYPT_BLOCK_PADDING
    );
    if( !NT_SUCCESS(status) )
    {
        EPrint("BCryptEncrypt get size failed! (0x%x)\n", status);
        goto clean;
    }
    
    if ( *encrypted == NULL )
    {
        *encrypted = (PUCHAR)malloc(size);
        if ( *encrypted == NULL )
        {
            EPrint("malloc out buffer failed! (0x%x)\n", GetLastError());
            PrintCSBackupAPIErrorMessage(GetLastError());
            status = STATUS_INSUFFICIENT_RESOURCES;
            goto clean;
        }
    }
    else
    {
        if ( size > *encrypted_ln )
        {
            EPrint("Provided encryption buffer[0x%x] is too small! 0x%x needed.\n", *encrypted_ln, size);
            status = STATUS_INSUFFICIENT_RESOURCES;
            goto clean;
        }
    }
    *encrypted_ln = size;
    
    if ( plain != *encrypted )
        RtlZeroMemory(*encrypted, *encrypted_ln);
    
    // Use the key to encrypt the plaintext buffer.
    // For block sized messages, block padding will add an extra block.
    status = BCryptEncrypt(
        ctxt->key, 
        plain, 
        plain_ln,
        NULL,
        ivt,
        ctxt->block_size, 
        *encrypted, 
        *encrypted_ln, 
        &size, 
        BCRYPT_BLOCK_PADDING
    );
    if ( !NT_SUCCESS(status) )
    {
        EPrint("BCryptEncrypt failed! (0x%x)\n", status);
        PrintCSBackupAPIErrorMessage(status);
        goto clean;
    }

clean:
    ;

    return (int)status;
}

int AES_cbc_decrypt(
    PAES_CTXT ctxt,
    PUCHAR encrypted,
    ULONG encrypted_ln,
    PUCHAR* plain,
    PULONG plain_ln,
    PUCHAR iv,
    ULONG iv_ln
)
{
    NTSTATUS status = STATUS_SUCCESS;
    UCHAR ivt[AES_STD_BLOCK_SIZE];
    ULONG size = encrypted_ln;
    
    // check if buffers are overlapping
    if ( buffersAreOverlapping(encrypted, encrypted_ln, *plain, *plain_ln, TRUE) )
    {
        status = STATUS_BUFFER_OVERFLOW; // is there better status??
        EPrint("Buffers are overlapping! (0x%x)\n", status);
        goto clean;
    }
    
    // copy iv, because it will be consumed during encryption
    if ( iv_ln != AES_STD_BLOCK_SIZE )
    {
        status = STATUS_UNSUCCESSFUL;
        EPrint("unknown size of IV! (0x%x)\n", status);
        goto clean;
    }
    memcpy(ivt, iv, iv_ln);
    
    if ( *plain == NULL )
    {
        *plain = (PUCHAR)malloc(size);
        if ( *plain == NULL )
        {
#ifdef ERROR_PRINT
            EPrint("malloc out buffer failed! (0x%x)\n", GetLastError());
            PrintCSBackupAPIErrorMessage(GetLastError());
#endif
            status = STATUS_INSUFFICIENT_RESOURCES;
            goto clean;
        }
    }
    else
    {
        if ( size > *plain_ln )
        {
            status = STATUS_BUFFER_TOO_SMALL;
            EPrint("Provided plain buffer[0x%x] is too small! 0x%x needed! (0x%x)\n", *plain_ln, size, status);
            goto clean;
        }
    }
    *plain_ln = size;
    
    if ( encrypted != *plain )
        RtlZeroMemory(*plain, *plain_ln);
    
    status = BCryptDecrypt(
        ctxt->key,
        encrypted, 
        encrypted_ln, 
        NULL,
        ivt,
        ctxt->block_size,
        *plain, 
        *plain_ln, 
        plain_ln, 
        BCRYPT_BLOCK_PADDING
    );
    if ( !NT_SUCCESS(status) )
    {
        EPrint("BCryptDecrypt failed! (0x%x)\n", status);
        PrintCSBackupAPIErrorMessage(status);
        goto clean;
    }

clean:
    ;

    return (int)status;
}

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
)
{
    NTSTATUS status;
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO info;
    ULONG size;

    BCRYPT_INIT_AUTH_MODE_INFO(info);
    info.pbNonce = nonce;
    info.cbNonce = nonce_ln;
    info.pbTag = tag;
    info.cbTag = tag_ln;
    info.pbAuthData = aad_ln ? aad : NULL;
    info.cbAuthData = aad_ln;
    
    // check if buffers are overlapping
    if ( buffersAreOverlapping(plaintext, plaintext_ln, *ciphertext, *ciphertext_ln, TRUE) )
    {
        status = STATUS_BUFFER_OVERFLOW; // is there better status??
        EPrint("Buffers are overlapping! (0x%x)\n", status);
        goto clean;
    }

    size = plaintext_ln;
    
    if ( *ciphertext == NULL )
    {
        *ciphertext = (PUCHAR)malloc(size);
        if ( *ciphertext == NULL )
        {
            status = STATUS_INSUFFICIENT_RESOURCES;
            EPrint("Malloc out buffer failed! (0x%x)\n", status);
            PrintCSBackupAPIErrorMessage(GetLastError());
            goto clean;
        }
        *ciphertext_ln = size;
    }
    else
    {
        if ( size > *ciphertext_ln )
        {
            status = STATUS_BUFFER_TOO_SMALL;
            EPrint("Provided encryption buffer[0x%x] is too small! 0x%x needed! (0x%x)\n", *ciphertext_ln, size, status);
            goto clean;
        }
    }
    
    if ( plaintext != *ciphertext )
        RtlZeroMemory(*ciphertext, *ciphertext_ln);

    status = BCryptEncrypt(
            ctxt->key,
            plaintext,
            plaintext_ln,
            &info,
            NULL, 
            0, // no IV for GCM
            *ciphertext, 
            *ciphertext_ln, 
            &size,
            0 // NO BCRYPT_BLOCK_PADDING for GCM
        );
    if ( status != 0 )
        goto clean;

    *ciphertext_ln = size;

clean:
    return (int)status;
}

//
// return 
// STATUS_AUTH_TAG_MISMATCH (0xC000A002) => tampering. 
//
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
)
{
    NTSTATUS status;
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO info;
    BCRYPT_INIT_AUTH_MODE_INFO(info);
    info.pbNonce = nonce;
    info.cbNonce = nonce_ln;
    info.pbTag = tag;
    info.cbTag = tag_ln;
    info.pbAuthData = aad_ln ? aad : NULL;
    info.cbAuthData = aad_ln;
    
    ULONG size = ciphertext_ln;

    // check if buffers are overlapping
    if ( buffersAreOverlapping(ciphertext, ciphertext_ln, *plaintext, *plaintext_ln, TRUE) )
    {
        status = STATUS_BUFFER_OVERFLOW; // is there better status??
        EPrint("Buffers are overlapping! (0x%x)\n", status);
        goto clean;
    }
    
    if ( *plaintext == NULL )
    {
        *plaintext = (PUCHAR)malloc(size);
        if ( *plaintext == NULL )
        {
            status = STATUS_INSUFFICIENT_RESOURCES;
#ifdef ERROR_PRINT
            EPrint("Malloc out buffer failed! (0x%x)\n", status);
            PrintCSBackupAPIErrorMessage(GetLastError());
#endif
            goto clean;
        }
        *plaintext_ln = size;
    }
    else
    {
        if ( size > *plaintext_ln )
        {
            status = STATUS_BUFFER_TOO_SMALL;
            EPrint("Provided plain buffer[0x%x] is too small! 0x%x needed! (0x%x)\n", *plaintext_ln, size, status);
            goto clean;
        }
    }

    status = BCryptDecrypt(
                ctxt->key,
                ciphertext, ciphertext_ln,
                &info,
                NULL, 0,
                *plaintext, 
                *plaintext_ln, 
                &size,
                0
            );
    if ( status != 0 )
        goto clean;

    *plaintext_ln = size;

clean:
    return (int)status;
}

int AES_clean(
    PAES_CTXT ctxt
)
{
    if (ctxt->alg)
    {
        BCryptCloseAlgorithmProvider(ctxt->alg, 0);
        ctxt->alg = NULL;
    }

    AES_deleteKey(ctxt);

    ZeroMemory(ctxt, sizeof(*ctxt));

    return 0;
}

int AES_deleteKey(
    PAES_CTXT ctxt
)
{
    if ( ctxt->key )
    {
        BCryptDestroyKey(ctxt->key);
        ctxt->key = NULL;
    }

    if ( ctxt->key_obj )
    {
        ZeroMemory(ctxt->key_obj, ctxt->key_obj_ln);
        HeapFree(GetProcessHeap(), 0, ctxt->key_obj);
        ctxt->key_obj = NULL;
        ctxt->key_obj_ln = 0;
    }

    return 0;
}
