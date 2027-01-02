/* gate.h - what the part inside PowerShell (gate.c) and the monitoring service (gatekeep.c) say to each
 * other. One question a connection: SdGateAsk, the name, the text; the answer is one SdGateSay.
 *
 * A program keeps the part it began with until it ends, also over an update of sheepdog. So what is
 * written here is not changed: something new gets a new number in `magic`, and the service goes on
 * answering the old one. */
#ifndef SD_GATE_H
#define SD_GATE_H

#ifndef SD_GATE_PIPE                            /* a test has its own */
#define SD_GATE_PIPE    L"\\\\.\\pipe\\sheepdog-gate"
#endif
#define SD_GATE_ID      L"{8F3C2A51-6B0D-4E7A-9C44-5D1E0A7B2F36}"
#define SD_GATE_DLL     "sheepdog-gate-1.dll"       /* for programs of 64 bits */
#define SD_GATE_DLL32   "sheepdog-gate-1-x86.dll"   /* ...and of 32 */

#define SD_GATE_MAGIC   0x31474453u             /* "SDG1" */
#define SD_GATE_LETTERS (1024u * 1024)          /* of a text, so many are handed over at most */
#define SD_GATE_NAME    1024u                   /* ...and of a name; a longer one is left out */
#ifndef SD_GATE_WAIT_MS
#define SD_GATE_WAIT_MS 50                      /* the program waits no longer than this */
#endif

#define SD_GATE_FIRST   1u                      /* flags: the first question of this program */

typedef struct {                                /* all of them unsigned, 32 bits: the same for both kinds of program */
    unsigned magic;
    unsigned flags;
    unsigned missed;                            /* questions of this program since the last answer that got none */
    unsigned fell;                              /* ...and that ended in an exception */
    unsigned name, text;                        /* bytes that follow (UTF-16, no 0 at the end) */
    unsigned whole;                             /* bytes the text has in the program: more than `text` = cut */
    unsigned none;                              /* 0 */
} SdGateAsk;

enum { SD_GATE_GO = 0, SD_GATE_STOP = 1 };
typedef struct { unsigned magic, verdict; } SdGateSay;

#endif
