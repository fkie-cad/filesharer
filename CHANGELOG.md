# Change log

## v1.7.0 - 2026/12/04
- added -share server mode, serving its dir next to receiving
- added -get and -list client modes
- shared paths are restricted to the shared dir, sub dirs need -r
- added -o to set the -get target dir
- GCM auth data for key headers using the key index to bind their position in the transaction.

## v1.6.3 - 2026/10/19
- add file transfer time stop clocking

## v1.6.0 - 2026/08/15
- moved to AES GCM mode with AAD 
- refactoring