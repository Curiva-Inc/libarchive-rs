/* Shim: the in-tree blake2 files only need the platform header for string.h
 * and the __LA_LIBC_CC calling-convention macro. */
#include <string.h>
#include <stdlib.h>
#define __LA_LIBC_CC
