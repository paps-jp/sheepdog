/* psread.h - what in a PowerShell script runs, and what is only text (psread.c). */
#ifndef SD_PSREAD_H
#define SD_PSREAD_H
#include <stddef.h>

/* the stronger ones first */
enum { SD_PS_RUN, SD_PS_ARG, SD_PS_KEPT, SD_PS_WRITTEN, SD_PS_NOTE };
#define SD_PS_SKIP 0x80             /* with one of them: a letter that says nothing (G`et-Date, 'a'+'b') */
#define SD_PS_MAX  (1024 * 1024)    /* letters */

/* kind[n]: what each letter is. cut = 1: only the beginning of the script is here.
 * 0 = it could not be read to its end, and everything is SD_PS_RUN. */
int sd_ps_read(const wchar_t* s, size_t n, int cut, unsigned char* kind);
/* The letters up to that kind, the others as one space. The length; it always ends with a 0. */
size_t sd_ps_text(const wchar_t* s, size_t n, const unsigned char* kind, int upto, wchar_t* out, size_t cap);
#endif
