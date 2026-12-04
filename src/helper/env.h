#ifndef ENV_H
#define ENV_H

#include <stdint.h>



#if !defined(_LINUX)
#if defined(__linux__) || defined(__linux) || defined(linux)
    #define _LINUX
#endif
#endif

#if defined(_MSC_VER)
#define FINLINE static __forceinline
#else
#define FINLINE static inline __attribute__((always_inline))
#endif


//#if _WIN32 || _WIN64
//    #if _WIN64
//        #define _64BIT
//    #else
//        #define _32BIT
//    #endif
//#endif
//
//// Check GCC
//#if __GNUC__
//    #if __x86_64__ || __ppc64__
//        #define _64BIT
//    #else
//        #define _32BIT
//    #endif
//#endif

#if !defined(_32BIT) || defined(_64BIT)
#if UINTPTR_MAX == 0xffffffff
    #define _32BIT
#elif UINTPTR_MAX == 0xffffffffffffffff
    #define _64BIT
#else
    #define _0BIT
#endif
#endif

#endif