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
//#include <signal.h>

#include <inttypes.h>
#include <stdint.h>
#if defined(_LINUX)
#include <errno.h>
#endif
#include <string.h>

#include "helper/types.h"
#include "values.h"
#include "version.h"
#include "helper/args.h"

#include "helper/print.h"
#if defined(_WIN32)
#include "files/FilesW.h"
#include "crypto/windows/HasherCNG.h"
#elif defined(_LINUX)
#include "files/FilesL.h"
#include "crypto/linux/HasherOpenSSL.h"
#endif
#include "crypto/crypto.h"
#include "flags.h"
#include "FsHeader.h"


#define APP_NAME "FShare"


//#define DATA_STATE_NONE (0x0)
//#define DATA_STATE_KEY_HEADER (0x1)
//#define DATA_STATE_FILE_HEADER (0x2)
//#define DATA_STATE_FILE_DATA (0x3)

//#define KEY_HEADER_BUFFER_SIZE (0x100)
//#define BASE_NAME_MAX_SIZE (0x200)
//#define SUB_DIR_MAX_SIZE (0x200)


int parseParams(
    int argc, 
    char** argv, 
    uint16_t* flags, 
    char** ip, 
    char** port, 
    ADDRESS_FAMILY* family, 
    char** key_path, 
    uint32_t* block_size, 
    char** out_dir,
    int* start_i
);

int checkParams(
    int argc,
    char** argv,
    int start_i,
    uint16_t flags, 
    char* ip, 
    char* port, 
    ADDRESS_FAMILY family, 
    char* key_path,
    char* out_dir
);

void printUsage();

void printHelp();

int runClient(
    int argc,
    char** argv,
    int start_i,
    uint32_t block_size,
    SOCKET sock,
    PADDRINFOA addr_info,
    uint16_t flags,
    char* out_dir
);

int runServer(
    int argc, 
    char** argv,
    int start_i,
    SOCKET sock,
    PADDRINFOA addr_info,
    uint16_t flags
);


int __cdecl main(int argc, char* argv[])
{
    bool s = 0;
    
    uint16_t flags = 0;

    SOCKET sock = INVALID_SOCKET;
    
    ADDRESS_FAMILY family = AF_INET;
    struct addrinfo *addr_info = NULL;

    char *ip = NULL;
    char *port = NULL;
    
    char* key_path = NULL;
    char full_key_path[MAX_PATH];

    uint32_t block_size = STD_BLOCK_SIZE;
    
    char* out_dir = ".";

    int start_i = 1;

    printf("%s - %s\n\n", APP_NAME, APP_VERSION);
    printf("Compiled: %s -- %s\n\n", __DATE__, __TIME__);

    if ( isAskForHelp(argc, argv) )
    {
        printHelp();
        return 0;
    }

    if ( argc < start_i )
    {
        printUsage();
        return 0;
    }

    s = parseParams(argc, argv, &flags, &ip, &port, &family, &key_path, &block_size, &out_dir, &start_i);
    if ( s != 0 )
    {
        printUsage();
        return -1;
    }
    
    s = checkParams(argc, argv, start_i, flags, ip, port, family, key_path, out_dir);
    if ( s != 0 )
    {
        printUsage();
        return -1;
    }

    DPrint("ip: %s\n", ip);
    DPrint("port: %s\n", port);
    DPrint("family: %s\n", family==AF_INET?"AF_INET":(family==AF_INET6)?"AF_INET6":"NONE");
    DPrint("key_path: %s\n", key_path);
    DPrint("flags: 0x%x\n", flags);
    DPrint("start_i: 0x%x\n", start_i);


    memset(full_key_path, 0, MAX_PATH);
    if ( key_path != NULL )
    {
        s = (int)getFullPathName(key_path, MAX_PATH, full_key_path, NULL);
        if ( !s )
        {
            s = getLastError();
            EPrint(s, "Key file \"%s\" not found!", key_path);
            return s;
        }
        if ( !fileExists(full_key_path) )
        {
            s = -2;
            EPrint(s, "Key file \"%s\" not found!", key_path);
            return s;
        }
        s = c_init(full_key_path, (flags&FLAG_SERVER)?INIT_PRIV_KEY:INIT_PUB_KEY);
        if ( s != 0 )
        {
            s = -4;
            EPrint(s, "Init key failed.\n");
            goto clean;
        }
    }



    s = initConnection(&addr_info, family, ip, port, &sock, (flags&FLAG_SERVER)?AI_PASSIVE:0);
    if ( s != 0 )
    {
        EPrint(s, "initConnection failed.\n");
        goto clean;
    }

    if ( key_path != NULL )
        printf("mode: encrypted\n");
    else
        printf("mode: plain\n");

    if ( flags & FLAG_SERVER )
    {
        s = runServer(
            argc,
            argv,
            start_i,
            sock,
            addr_info,
            flags
        );
    }
    else if ( flags & FLAG_CLIENT )
    {
        s = runClient(
            argc,
            argv,
            start_i,
            block_size,
            sock,
            addr_info,
            flags,
            out_dir
        );
    }

clean:
    if ( addr_info != NULL )
        freeaddrinfo(addr_info);
    cleanUp(&sock);
    if ( flags&FLAG_ENCRYPTED )
        c_clean();

    return s;
}

static int parseIpFamily(const char* ip, ADDRESS_FAMILY* family)
{
    if ( strstr(ip, ".") != NULL )
        *family = AF_INET;
    else if ( strstr(ip, ":") != NULL )
        *family = AF_INET6;
    else
        return -1;
    return 0;
}

int parseParams(
    int argc, 
    char** argv, 
    uint16_t* flags, 
    char** ip, 
    char** port, 
    ADDRESS_FAMILY* family, 
    char** key_path, 
    uint32_t* block_size, 
    char** out_dir,
    int* start_i
)
{
    int s = 0;
    int i;
    char* arg = NULL;
    char* val1 = NULL;
    int ipv;
    char** paths = NULL;
    int paths_n = 0;
    int k;

    // non option args are collected and moved behind the options, 
    // so options may follow the paths
    paths = (char**)malloc(argc * sizeof(char*));
    if ( paths == NULL )
    {
        s = -1;
        EPrintP("Allocating path list failed! (0x%x)\n", s);
        return s;
    }
    
    for ( i = *start_i; i < argc; i++ )
    {
        arg = argv[i];

        if ( IS_1C_ARG(arg, 'c') )
        {
            *flags |= FLAG_CHECK_FILE_HASH;
        }
        else if ( IS_1C_ARG(arg, 'm') )
        {
            val1 = GET_ARG_VALUE(argc, argv, i, 1);
            BREAK_ON_NOT_A_VALUE(val1, s, "No mode given!");
            
            if ( val1[0] == 's' && val1[1] == 0 )
                *flags |= FLAG_SERVER;
            else if ( val1[0] == 'c' && val1[1] == 0 )
                *flags |= FLAG_CLIENT;

            i++;
        }
        else if ( isArgOfType(arg, "recv") )
        {
            *flags |= FLAG_SERVER;
        }
        else if ( isArgOfType(arg, "share") )
        {
            *flags |= FLAG_SERVER | FLAG_SHARE;
        }
        else if ( isArgOfType(arg, "send") )
        {
            *flags |= FLAG_CLIENT | FLAG_SEND;
        }
        else if ( isArgOfType(arg, "get") )
        {
            *flags |= FLAG_CLIENT | FLAG_GET;
        }
        else if ( isArgOfType(arg, "list") )
        {
            *flags |= FLAG_CLIENT | FLAG_LIST;
        }
        else if ( IS_1C_ARG(arg, 'a') )
        {
            val1 = GET_ARG_VALUE(argc, argv, i, 1);
            BREAK_ON_NOT_A_VALUE(val1, s, "No ip given!");

            *ip = val1;

            if ( parseIpFamily(*ip, family) != 0 )
            {
                s = -1;
                EPrintP("Invalid ip address \"%s\"! (0x%x)\n", *ip, s);
                break;
            }

            i++;
        }
        else if ( IS_1C_ARG(arg, 'p') )
        {
            val1 = GET_ARG_VALUE(argc, argv, i, 1);
            BREAK_ON_NOT_A_VALUE(val1, s, "No port given!");

            *port = val1;

            i++;
        }
        else if ( IS_1C_ARG(arg, 'o') )
        {
            val1 = GET_ARG_VALUE(argc, argv, i, 1);
            BREAK_ON_NOT_A_VALUE(val1, s, "No out dir given!");

            *out_dir = val1;

            i++;
        }
        else if ( IS_1C_ARG(arg, 'f') )
        {
            *flags |= FLAG_FLAT_COPY;
        }
        else if ( IS_1C_ARG(arg, 'k') )
        {
            val1 = GET_ARG_VALUE(argc, argv, i, 1);
            BREAK_ON_NOT_A_VALUE(val1, s, "No key file given!");

            *key_path = val1;
            *flags |= FLAG_ENCRYPTED | FLAG_CHECK_FILE_HASH;

            i++;
        }
        else if ( IS_1C_ARG(arg, 'r') )
        {
            *flags |= FLAG_RECURSIVE;
        }
        else if ( IS_1C_ARG(arg, 's') )
        {
            val1 = GET_ARG_VALUE(argc, argv, i, 1);
            BREAK_ON_NOT_A_VALUE(val1, s, "No block size given!");

            *block_size = strtoul(val1, NULL, 0);

            i++;
        }
        else if ( IS_1C_ARG(arg, 'v') )
        {
            val1 = GET_ARG_VALUE(argc, argv, i, 1);
            BREAK_ON_NOT_A_VALUE(val1, s, "No ip version given!");
            
            if ( *ip != NULL )
            {
                // the family is derived from the ip
                // skipping
                i++;
                continue;
            }

            ipv = (int)strtoul(val1, NULL, 0);
            if ( ipv == 4 )
            {
                *family = AF_INET;
            }
            else if ( ipv == 6 )
            {
                *family = AF_INET6;
            }

            i++;
        }
        else if ( arg[0] == LIN_PARAM_IDENTIFIER || arg[0] == PARAM_IDENTIFIER )
        {
            s = -1;
            EPrintP("Unknown option \"%s\"! (0x%x)\n", arg, s);
            break;
        }
        else
        {
            // a path, options may still follow
            paths[paths_n++] = arg;
        }
    }
    
    if ( s == 0 && i < argc )
    {
        // a branch stopped parsing without an error code
        s = -1;
        EPrintP("Invalid arg \"%s\"! (0x%x)\n", argv[i], s);
    }

    if ( s == 0 )
    {
        // paths go to argv[start_i..argc), the options are already consumed
        for ( k = 0; k < paths_n; k++ )
            argv[argc - paths_n + k] = paths[k];
        *start_i = argc - paths_n;
    }
    else
    {
        *start_i = i;
    }
    free(paths);

    // a list request may come without a path
    if ( *start_i >= argc && !(*flags & FLAG_LIST) ) 
        return -1;
    
    return s;
}

int checkParams(
    int argc,
    char** argv,
    int start_i,
    uint16_t flags,
    char* ip,
    char* port,
    ADDRESS_FAMILY family,
    char* key_path,
    char* out_dir
)
{
    int s = 0;

    DPrint("flags: 0x%x\n", flags);

    uint16_t f = flags & (FLAG_SERVER|FLAG_CLIENT);
    if ( !f || (f & (f - 1)) != 0 )
    {
        s = -1;
        EPrint(s, "No valid mode set. Either set server (recv|share) or client (send|get|list) mode!\n");
    }

    uint16_t op = flags & (FLAG_SEND|FLAG_GET|FLAG_LIST);
    if ( (flags & FLAG_CLIENT) && ( !op || (op & (op - 1)) != 0 ) )
    {
        s = -1;
        EPrint(s, "No valid client operation set. Either set send, get or list!\n");
    }

    if ( flags & FLAG_ENCRYPTED && key_path == NULL )
    {
        s = -1;
        EPrint(s, "A key is required for encryption!\n");
    }
    if ( flags & FLAG_CLIENT )
    {
        if ( ip == NULL )
        {
            s = -1;
            EPrintP("No ip set! Set it with %ca <ip>.\n", PARAM_IDENTIFIER);
        }
        if ( flags & FLAG_SEND )
        {
            if ( start_i >= argc 
                || ( !fileExists(argv[start_i]) && !dirExists(argv[start_i]) ) )
            {
                s = -1;
                EPrint(s, "No (valid) path set!\n");
            }
        }
        else if ( flags & FLAG_GET )
        {
            if ( start_i >= argc )
            {
                s = -1;
                EPrint(s, "No remote path set!\n");
            }
            if ( out_dir == NULL || !dirExists(out_dir) )
            {
                s = -1;
                EPrint(s, "No (valid) output dir set!\n");
            }
        }
    }
    if ( flags & FLAG_SERVER )
    {
        if ( start_i >= argc || !dirExists(argv[start_i]) )
        {
            s = -1;
            EPrintP("No (valid) shared dir set!\n");
        }
    }
    if ( port == NULL )
    {
        s = -1;
        EPrintP("No port set! Set it with %cp <port>.\n", PARAM_IDENTIFIER);
    }
    if ( family != AF_INET && family != AF_INET6 )
    {
        s = -1;
        EPrintP("Unknown ip version!\n");
    }
    if ( s != 0 )
    {
        EPrintNl();
    }

    return s;
}

void printVersion()
{
    printf("Version: %s\n", APP_VERSION);
    printf("Last changed: %s\n", APP_LAST_CHANGED);
}

void printUsage()
{
    printf("Usage: %s %crecv|%cshare|%csend|%cget|%clist [%ca <ip>] %cp <port> "
           "[%cv <version>] [%ck <path>] [%cc] [%cr] [%cf] [%co <dir>] [%cs <size>] [<path> ...]\n",
        APP_NAME, 
        PARAM_IDENTIFIER, PARAM_IDENTIFIER, PARAM_IDENTIFIER, PARAM_IDENTIFIER, PARAM_IDENTIFIER, 
        PARAM_IDENTIFIER, PARAM_IDENTIFIER, 
        PARAM_IDENTIFIER, PARAM_IDENTIFIER, PARAM_IDENTIFIER, PARAM_IDENTIFIER, PARAM_IDENTIFIER, 
        PARAM_IDENTIFIER, PARAM_IDENTIFIER);
}

void printHelp(void)
{
#ifdef _WIN32
    const char* key_type = "der";
#else
    const char* key_type = "pem";
#endif

    printVersion();
    printf("\n");
    printUsage();
    printf("\n");
    printf("\nOptions\n");
    printf(" - %crecv : Start a receiving server.\n", PARAM_IDENTIFIER);
    printf(" - %cshare : Start a server that receives files and also serves its dir.\n", PARAM_IDENTIFIER);
    printf(" - %csend : Send files to a server.\n", PARAM_IDENTIFIER);
    printf(" - %cget : Get one or more paths from a sharing server.\n", PARAM_IDENTIFIER);
    printf(" - %clist : List the files a sharing server offers.\n", PARAM_IDENTIFIER);
    printf(" - %ca : The ip of the server. Required for clients, "
           "optional for servers to restrict the listening address.\n", PARAM_IDENTIFIER);
    printf(" - %cp : The port of the server.\n", PARAM_IDENTIFIER);
    printf(" - %cv : IP version 4 (default) or 6. "
           "Only needed without %ca, a given ip already sets the version.\n", PARAM_IDENTIFIER, PARAM_IDENTIFIER);
    printf(" - %ck : Path to an SSL key.%s file to encrypt or decrypt data. "
           "The server has to use the private key, the client the public key.\n", 
           PARAM_IDENTIFIER, key_type);
    printf("\n");
    printf("Server only options:\n");
    printf(" - path : The existing base dir. Received files are stored in it, "
           "in %cshare mode it is also the shared dir.\n", PARAM_IDENTIFIER);
    printf(" - %cr : Share sub dirs as well. Only used in %cshare mode.\n", PARAM_IDENTIFIER, PARAM_IDENTIFIER);
    printf("\n");
    printf("Client only options:\n");
    printf(" - %cc : Check file hashes of transmitted files. Set by default, if transferred encrypted.\n", PARAM_IDENTIFIER);
    printf(" - %cr : Copy dirs recursively.\n", PARAM_IDENTIFIER);
    printf(" - %cf : Flatten copied dirs to base dir. "
           "Only used if %cr is set.\n",
           PARAM_IDENTIFIER, PARAM_IDENTIFIER);
    printf(" - %cs : Maximum size of encrypted chunk. "
           "Has to be greater than 0x1000 and less than 0xFFFFFFFF. "
           "Defaults to 0x%x.\n",
           PARAM_IDENTIFIER, STD_BLOCK_SIZE);
    printf(" - %co : Target directory for %cget. Defaults to the current dir.\n", PARAM_IDENTIFIER, PARAM_IDENTIFIER);
    printf(" - path : %csend: local files or dirs. %cget/%clist: paths relative to the shared dir, "
           "\".\" for the shared dir itself.\n", 
           PARAM_IDENTIFIER, PARAM_IDENTIFIER, PARAM_IDENTIFIER);
    printf("\n");
    printf("Options may be given in any order, also after the paths.\n");
    printf("\n");
    printf("Examples:\n");
    printf(" - server: %s %cshare %cp 1234 %ck keys%cpriv.%s %cr files%c\n", 
        APP_NAME, 
        PARAM_IDENTIFIER, 
        PARAM_IDENTIFIER, 
        PARAM_IDENTIFIER, PATH_SEPARATOR, key_type, 
        PARAM_IDENTIFIER, 
        PATH_SEPARATOR);
    printf(" - client: %s %ca 127.0.0.1 %cp 1234 %ck keys%cpub.%s %csend file1 file2\n", 
        APP_NAME, 
        PARAM_IDENTIFIER, 
        PARAM_IDENTIFIER, 
        PARAM_IDENTIFIER, PATH_SEPARATOR, key_type, 
        PARAM_IDENTIFIER);
    printf(" - client: %s %ca 127.0.0.1 %cp 1234 %ck keys%cpub.%s %clist %cr\n", 
        APP_NAME, 
        PARAM_IDENTIFIER, 
        PARAM_IDENTIFIER, 
        PARAM_IDENTIFIER, PATH_SEPARATOR, key_type, 
        PARAM_IDENTIFIER, PARAM_IDENTIFIER);
}
