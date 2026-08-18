#ifndef SHARED_WIN_DEFS_H
#define SHARED_WIN_DEFS_H

#include <windows.h>
#include <winternl.h>


#define NT_SUCCESS(Status) (((NTSTATUS)(Status)) >= 0)

// warnings
#define STATUS_BUFFER_OVERFLOW               ((NTSTATUS)0x80000005L)

// errors
#define STATUS_SUCCESS                       ((NTSTATUS)0x00000000L)
#define STATUS_UNSUCCESSFUL                  ((NTSTATUS)0xC0000001L)
#define STATUS_NO_SUCH_FILE                  ((NTSTATUS)0xC000000FL)
#define STATUS_INVALID_DEVICE_REQUEST        ((NTSTATUS)0xC0000010L)
#define STATUS_ACCESS_DENIED                 ((NTSTATUS)0xC0000022L)
#define STATUS_BUFFER_TOO_SMALL              ((NTSTATUS)0xC0000023L)
#define STATUS_OBJECT_NAME_INVALID           ((NTSTATUS)0xC0000033L)
#define STATUS_OBJECT_NAME_NOT_FOUND         ((NTSTATUS)0xC0000034L)
#define STATUS_OBJECT_PATH_NOT_FOUND         ((NTSTATUS)0xC000003AL)
#define STATUS_INSUFFICIENT_RESOURCES        ((NTSTATUS)0xC000009AL)
#define STATUS_ILLEGAL_FUNCTION              ((NTSTATUS)0xC00000AFL)
#define STATUS_NOT_SUPPORTED                 ((NTSTATUS)0xC00000BBL)
#define STATUS_DATATYPE_MISALIGNMENT_ERROR   ((NTSTATUS)0xC00002C5L)
#define STATUS_AUTH_TAG_MISMATCH             ((NTSTATUS)0xC000A002L)

//NTSTATUS RtlStringCchPrintfW(
//  PWCHAR  pszDest,
//  SIZE_T cchDest,
//  PWCHAR pszFormat,
//  ...             
//);

//
// Pool Allocation routines (in pool.c)
//
typedef _Enum_is_bitflag_ enum _POOL_TYPE {
    NonPagedPool,
    NonPagedPoolExecute = NonPagedPool,
    PagedPool,
    NonPagedPoolMustSucceed = NonPagedPool + 2,
    DontUseThisType,
    NonPagedPoolCacheAligned = NonPagedPool + 4,
    PagedPoolCacheAligned,
    NonPagedPoolCacheAlignedMustS = NonPagedPool + 6,
    MaxPoolType,

    //
    // Define base types for NonPaged (versus Paged) pool, for use in cracking
    // the underlying pool type.
    //

    NonPagedPoolBase = 0,
    NonPagedPoolBaseMustSucceed = NonPagedPoolBase + 2,
    NonPagedPoolBaseCacheAligned = NonPagedPoolBase + 4,
    NonPagedPoolBaseCacheAlignedMustS = NonPagedPoolBase + 6,

    //
    // Note these per session types are carefully chosen so that the appropriate
    // masking still applies as well as MaxPoolType above.
    //

    NonPagedPoolSession = 32,
    PagedPoolSession = NonPagedPoolSession + 1,
    NonPagedPoolMustSucceedSession = PagedPoolSession + 1,
    DontUseThisTypeSession = NonPagedPoolMustSucceedSession + 1,
    NonPagedPoolCacheAlignedSession = DontUseThisTypeSession + 1,
    PagedPoolCacheAlignedSession = NonPagedPoolCacheAlignedSession + 1,
    NonPagedPoolCacheAlignedMustSSession = PagedPoolCacheAlignedSession + 1,

    NonPagedPoolNx = 512,
    NonPagedPoolNxCacheAligned = NonPagedPoolNx + 4,
    NonPagedPoolSessionNx = NonPagedPoolNx + 32,

} _Enum_is_bitflag_ POOL_TYPE;

NTSTATUS NtReadFile(
    _In_     HANDLE           FileHandle,
    _In_opt_ HANDLE           Event,
    _In_opt_ PIO_APC_ROUTINE  ApcRoutine,
    _In_opt_ PVOID            ApcContext,
    _Out_    PIO_STATUS_BLOCK IoStatusBlock,
    _Out_    PVOID            Buffer,
    _In_     ULONG            Length,
    _In_opt_ PLARGE_INTEGER   ByteOffset,
    _In_opt_ PULONG           Key
);

NTSTATUS NtWriteFile(
    _In_     HANDLE           FileHandle,
    _In_opt_ HANDLE           Event,
    _In_opt_ PIO_APC_ROUTINE  ApcRoutine,
    _In_opt_ PVOID            ApcContext,
    _Out_    PIO_STATUS_BLOCK IoStatusBlock,
    _Out_    PVOID            Buffer,
    _In_     ULONG            Length,
    _In_opt_ PLARGE_INTEGER   ByteOffset,
    _In_opt_ PULONG           Key
);



//const char* getStatusString(NTSTATUS status)
//{
//    if (status == STATUS_ACCESS_DENIED)
//        return "STATUS_ACCESS_DENIED";
//    else if (status == STATUS_INVALID_PARAMETER)
//        return "STATUS_INVALID_PARAMETER";
//    else if (status == STATUS_NO_SUCH_FILE)
//        return "STATUS_NO_SUCH_FILE";
//    else if (status == STATUS_INVALID_DEVICE_REQUEST)
//        return "STATUS_INVALID_DEVICE_REQUEST: The specified request is not a valid operation for the target device";
//    else if (status == STATUS_ILLEGAL_FUNCTION)
//        return "STATUS_ILLEGAL_FUNCTION: kernel driver is irritated";
//    else if (status == STATUS_INVALID_HANDLE)
//        return "STATUS_INVALID_HANDLE";
//    else if (status == STATUS_DATATYPE_MISALIGNMENT_ERROR)
//        return "STATUS_DATATYPE_MISALIGNMENT_ERROR: A data type misalignment error was detected in a load or store instruction";
//    else if (status == STATUS_NOT_SUPPORTED)
//        return "STATUS_NOT_SUPPORTED: The request is not supported";
//    else if (status == STATUS_OBJECT_NAME_INVALID)
//        return "STATUS_OBJECT_NAME_INVALID";
//    else if (status == STATUS_OBJECT_NAME_NOT_FOUND)
//        return "STATUS_OBJECT_NAME_NOT_FOUND";
//    else if (status == STATUS_OBJECT_PATH_NOT_FOUND)
//        return "STATUS_OBJECT_PATH_NOT_FOUND";
//
//    return "unknown";
//}

typedef struct _FILE_STANDARD_INFORMATION {
    LARGE_INTEGER AllocationSize;
    LARGE_INTEGER EndOfFile;
    ULONG NumberOfLinks;
    BOOLEAN DeletePending;
    BOOLEAN Directory;
} FILE_STANDARD_INFORMATION, *PFILE_STANDARD_INFORMATION;

#define FileStandardInformation (5)

NTSYSAPI
NTSTATUS
NTAPI
ZwQueryInformationFile(
    _In_ HANDLE FileHandle,
    _Out_ PIO_STATUS_BLOCK IoStatusBlock,
    _Out_writes_bytes_(Length) PVOID FileInformation,
    _In_ ULONG Length,
    _In_ FILE_INFORMATION_CLASS FileInformationClass
    );

#endif
