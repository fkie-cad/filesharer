# Change log

## v2.0.3 - 2026/12/17
- empty dirs now show the info of 0 entries to the client, don't just close the connection anymore.
- fixed freezing on files failed to open or transfer.
- added info protocol to inform about failed `-get` files
- added summary of successful and failed transfers to the end of a command
- sending notices about failed files, so both sides know about it
- fixed encrypted file header size bug 

## v2.0.2 - 2026/12/07
- Improved client custom error printing, added missing types.

## v2.0.1 - 2026/12/07
- Fixed answer expected size bug.
- Fixed race condition after end of message.

## v2.0.0 - 2026/12/04
- the address has its own options now.
  `-send <ip> <port>` becomes `-send -a <ip> -p <port>`, `-recv <port>` becomes `-recv -p <port>`.
- added -a on servers to restrict the listening address

## v1.7.0 - 2026/12/04
- options may be given in any order, also after the paths
- added -share server mode, serving its dir next to receiving
- added -get and -list client modes
- shared paths are restricted to the shared dir, sub dirs need -r
- added -o to set the -get target dir
- GCM auth data for key headers using the key index to bind their position in the transaction.
- removed the unused AES CBC functions

## v1.6.3 - 2026/10/19
- add file transfer time stop clocking

## v1.6.0 - 2026/08/15
- moved to AES GCM mode with AAD 
- refactoring