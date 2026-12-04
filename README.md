# TCP Fileshare Client and Server
Cross Os (Linux/Windows) fileshare client and server with optional encryption.

Compiles and runs under
- Linux
- Windows (x86/x64)
- Android in Termux


## Version
2.0.0  
Last changed: 04.12.2026

## Contents

- [Version](#version)
- [Contents](#contents)
- [Requirements](#requirements)
  - [Linux](#linux)
  - [Windows](#windows)
- [Build](#build)
  - [Windows msbuild in normal or developer cmd](#windows-msbuild-in-normal-or-developer-cmd)
  - [Runtime Errors (Windows)](#runtime-errors-windows)
  - [Linux gcc](#linux-gcc)
  - [Linux gcc plain](#linux-gcc-plain)
- [Usage](#usage)
- [Examples:](#examples)
- [Sharing](#sharing)
- [Performance](#performance)
- [Encryption](#encryption)
- [Integrity](#integrity)
- [Create keys](#create-keys)
- [Questions, bugs, problems, issues](#questions-bugs-problems-issues)
- [COPYRIGHT, CREDITS & CONTACT](#copyright-credits-contact)



## Requirements

### Linux 
- gcc
- Openssl (dev) library (openssl-dev, libssl-dev or sth. like that)

### Windows
- msbuild 


## Build

### Windows msbuild in normal or developer cmd

```bash
$ winBuild.bat [/app] [/m <Release|Debug>] [/b <32|64>] [/rtl] [/pdb] [/bt <path>] [/pts <PlatformToolset>] [/h]
```

The PlatformToolset defaults to "v145" but may be changed with the `/pts` option.


### Runtime Errors (Windows)
If a "VCRUNTIMExxx.dll not found Error" occurs on the target system, statically including the runtime libraries is a solution.  
This is done by using the `/p:RunTimeLib=Debug|Release` (msbuild) or `/rtl` (winBuild.bat) flag.


### Linux gcc
```bash
$ ./linuxBuild.sh [-t app] [-d|-r] [-h]
```

### Linux gcc plain
```bash
$ mkdir build
$ gcc -o build/FShare -Wl,-z,relro,-z,now -D_FILE_OFFSET_BITS=64 -Wall -pedantic -Wextra -Ofast -Werror=return-type -Werror=overflow -Werror=format -Wno-multichar  -DERROR_PRINT src/fshare.c src/client.c src/server.c src/collections/*.c src/crypto/linux/*.c src/files/Files.c src/files/FilesL.c src/net/sock.c src/net/linSock.c src/FsHeader.c src/Share.c -L/usr/lib -lssl -lcrypto
```

`-L/usr/lib -lssl -lcrypto` may be placed behind -Ofast, if linking errors occur.
Placing it at the end seems to be the most reliable option.

Compiled on
- ArchLinux
- Debian

The openssl libs may not be located in `/usr/lib` but in `/usr/lib/x86_64-linux-gnu`, so `-L/usr/lib` has to be changed in that case.

Use `clang` instead of `gcc` in Termux on Android.


## Usage
```bash
Usage: FShare -recv|-share|-send|-get|-list [-a <ip>] -p <port> [-v <version>] [-k <path>] [-c] [-r] [-f] [-o <dir>] [-s <size>] [<path> ...]
```

Options may be given in any order, also after the paths.

**Options**
- -recv: Start a receiving server. Files may only be sent to it.
- -share: Start a server that receives files and also serves its directory.
- -send: Send files to a server.
- -get: Get one or more paths from a sharing server.
- -list: List what a sharing server offers.
- -a: The ip of the server.
      Required for clients.
      Optional for servers, where it restricts the address the server listens on.
- -p: The port of the server.
- -v: IP version 4 (default) or 6.
      Only needed without `-a`, a given ip already determines the version.
- -k: Path to an SSL key file to encrypt or decrypt data.
      The server has to use the private key, the client the public key.

**Server only options:**
- path: The existing base directory. Received files are stored in it,
        and in `-share` mode it is also the shared directory.
- -r : Share sub directories as well.
       Without it only files directly in the base directory can be listed or fetched.
       Only used in `-share` mode; it does not restrict incoming files.

**Client only options:**
- -c : Check file hashes of transmitted files. 
       Set by default, if transferred encrypted.
       In `-get` mode the server is asked to include the hashes.
- -r : Copy dirs recursively.
       In `-get`/`-list` mode it asks the server to descend into sub directories.
       The server caps this: 
       if it does not share sub dirs (`-r`), the result stays flat.
- -f : Flatten copied dirs to base dir. 
       Only used if /r is set.
- -o : Target directory for `-get`. Defaults to the current directory.
- -s : Maximum size of encrypted chunk. 
       Has to be greater than 0x1000 and less than 0xFFFFFFFF.
       Defaults to 0x100000.
       In `-get`/`-list` mode the serving side adopts this value.
- path : One or more paths.
         For `-send` local files or directories to be sent.
         For `-get` and `-list` paths relative to the shared directory of the server.
         `-list` may be called without a path to list the shared directory itself.
         Use an explicit `.` as path to `-get` the whole shared directory.

## Examples:
Run plain server with ipv4 listening on port 1234 and save files in "files/"
```bash
$ FShare -recv -p 1234 files/
```

Run encrypted server with ipv6 listening on port 1234 and save files in "files/"
```bash
$ FShare -recv -p 1234 -v 6 -k .ssl/priv.key files/
```

Run plain ipv4 client, sending files file1 and file2 and checking the hashes
```bash
$ FShare -send -a 127.0.0.1 -p 1234 -c file1 file2
```

Run encrypted ipv6 client, sending the directory "files" recursively
```bash
$ FShare -send -a ::1 -p 1234 -k .ssl/pub.key -r files
```

Obviously, if the server expects encrypted files (i.e. the `-k <path>` option is set), 
the client has to send encrypted files (i.e. set the `-k <path>` option).

Run a plain sharing server with ipv4 on port 1234, sharing "files/" and its sub dirs
```bash
$ FShare -share -p 1234 -r files/
```

List what it offers, including sub directories
```bash
$ FShare -list -a 127.0.0.1 -p 1234 -r
```

Get two files from it into "downloads/"
```bash
$ FShare -get -a 127.0.0.1 -p 1234 -o downloads/ report.pdf docs/notes.txt
```

Get a whole directory encrypted, recursively
```bash
$ FShare -get -a 127.0.0.1 -p 1234 -k .ssl/pub.key -r -o downloads/ docs
```


## Sharing
A `-share` server offers the base directory it was started with.
Requested paths are relative to it and are resolved before they are checked,
so symlinks and `..` cannot be used to leave it.
Without `-r` only files directly in the base directory are reachable,
with `-r` sub directories are part of the share as well.

A requested directory is served with the files directly in it,
  or with its whole tree if the client asks with `-r`.
The server's `-r` is the limit: 
  without it the client's `-r` is ignored
  and only the shared directory itself can be listed or fetched.

`-recv` stays a pure drop box.

There is no client authentication.
Anyone who can reach a `-share` server, and who has the public key if it runs encrypted,
can read the shared directory.

## Performance
Files are sent in chunks of 0x100000 byte blocks. 
The block size may be changed with the `-s` option in client mode.
The server will adopt this value.

If memory is low, this value may be decreased, at least down to 0x1000.

After each block, the client waits for an answer of the server, which slows down the process.
To speed up the transfer, the value may be increased (theoretically) up to 0xFFFFFFFF. 
The upper limit comes due to the MS BCrypt API limit, that expects a ULONG (32-bit uint) as the length value in en/decryption functions.


## Encryption
Encryption is done by RSA (OAEP padding) and AES256 in GCM mode.
An AES secret is randomly created for each file.
The AES secret is encrypted with the public RSA key and sent to the server.
Then the file header and data is sent over encrypted with the AES key.

When a client fetches files (`-get`/`-list`), the data flows the other way,
  but the client still creates the first AES secret and sends it RSA encrypted.
That secret stays the transaction key.
The server then creates a fresh AES secret for every file it sends and wraps it
  with the transaction key instead of RSA, because the client owns no private key.
Both sides switch back to the transaction key after each file,
  so every file still gets its own independent key.

Each of those key headers is bound to its position in the transaction
  by using the key index as GCM auth data,
  so a key header cannot be replayed or reordered.

The client has to use a public RSA (Windows: .der, Linux: .pem) key 
  to which the server owns the corresponding private (Windows: .der, Linux: .pem) key.
The communication partners have to know each other's keys beforehand 
  and obviously both of them have to provide a key or none of them.
There is no key exchange happening like e.g. in TLS.  

Currently, the private key has to be stored unencrypted as a file on the server system.  
On Windows it has to be in `.der` format, on Linux in `.pem` Format.


## Integrity
The file data itself is checked by its sha256 hash. 
Further integrity is provided by AES in GCM mode using auth data to also ensure block ordering.


## Create keys
```bash
$ openssl ...
```
There is a [createOpenSslCert.sh](scripts/createOpenSslCert.sh) for Linux and also for Windows: [createOpenSslCert.bat](https://github.com/fkie-cad/windowsScripts/blob/master/crypto/createOpensslCert.bat)


## Questions, bugs, problems, issues
Feel free to open an issue.



## COPYRIGHT, CREDITS & CONTACT
Published under [GNU GENERAL PUBLIC LICENSE](LICENSE).

