/* ask.c - what the person at the PC asks of the monitoring process, from the page of the PC.
 *
 * The tray (and with it the page) runs as the person who is signed in; the monitoring process
 * runs as SYSTEM. Two things on the page need the monitoring process: "do not let this program
 * start" (stops.c) and "put this file away" (vault.c). They are asked over a pipe.
 *
 * Whoever opens the pipe is somebody on this PC - the tray, or any other program of that person:
 * the pipe cannot tell, and does not try to. So it gives nobody more than they have. It asks
 * Windows who is at the other end (their token, to identify them - not to act as them), and:
 *   stop <place>    the list is that person's own and reaches only what they start themselves
 *   unstop <id>     only an entry of their own
 *   keep <place>    only a file they could have deleted themselves (asked of the file's and
 *                   its folder's access lists with their token)
 *   back <id>       only what they put away themselves
 *   list            only their own
 *   last            when a program of their list was last stopped at its start, and which
 *   want            which programs' pictures the monitoring process waits for (icons.c)
 *   icon <b64> <place>   a picture of one of those, taken by the tray as the person signed in;
 *                   kept only for a file that is wanted, and only in the form the tray makes
 * Windows' files, sheepdog's own and the rest of what vault.c and stops.c refuse stay refused.
 *
 * One request a connection, one line each way; the answer is "+..." (done), "-..." (not done,
 * and why) or, for `list`, one line of JSON. A client that says nothing is let go after two
 * seconds. Nothing of this goes to the management server; the log says what was asked and how
 * it ended, never which file. */
#define _CRT_SECURE_NO_WARNINGS
#include <windows.h>
#include <sddl.h>
#include "sheepdog.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef SD_ASK_PIPE
#define SD_ASK_PIPE "\\\\.\\pipe\\sheepdog-ask"
#endif
/* SYSTEM and administrators everything; the people signed in at this PC may connect, read and
 * write - not make an instance of the pipe (0x12008b = read data, write data, read attributes
 * and EA, read control, synchronize; GENERIC_WRITE would carry FILE_CREATE_PIPE_INSTANCE) */
#define SD_ASK_SDDL   "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x12008b;;;IU)"
#define SD_ASK_REQ    (SD_ICON_B64_MAX + SD_APP_PATHSZ + 64)     /* the longest: a picture handed over (icons.c) */
#define SD_ASK_ANSWER (384 * 1024)
#define SD_ASK_SAY_MS 2000

/* ---- one read or write with a deadline ---- */

static int io_wait(HANDLE h, OVERLAPPED* ov, BOOL started, DWORD ms, DWORD* done) {
    *done = 0;
    if (!started) {
        if (GetLastError() != ERROR_IO_PENDING) return 0;
        if (WaitForSingleObject(ov->hEvent, ms) != WAIT_OBJECT_0) { CancelIo(h); GetOverlappedResult(h, ov, done, TRUE); return 0; }
    }
    return GetOverlappedResult(h, ov, done, FALSE) != 0;
}

static int write_all(HANDLE h, HANDLE ev, const char* p, int len, DWORD ms) {
    while (len > 0) {
        OVERLAPPED ov;
        DWORD done = 0;
        memset(&ov, 0, sizeof ov);
        ov.hEvent = ev;
        ResetEvent(ev);
        if (!io_wait(h, &ov, WriteFile(h, p, (DWORD)len, NULL, &ov), ms, &done) || !done) return 0;
        p += done; len -= (int)done;
    }
    return 1;
}

/* a line (without its end); -1 = none came in time */
static int read_line(HANDLE h, HANDLE ev, char* out, int cap, DWORD ms) {
    ULONGLONG start = GetTickCount64();
    int len = 0;
    while (len < cap - 1) {
        OVERLAPPED ov;
        DWORD done = 0;
        ULONGLONG spent = GetTickCount64() - start;
        char* nl;
        if (spent >= ms) break;
        memset(&ov, 0, sizeof ov);
        ov.hEvent = ev;
        ResetEvent(ev);
        if (!io_wait(h, &ov, ReadFile(h, out + len, (DWORD)(cap - 1 - len), NULL, &ov), (DWORD)(ms - spent), &done) || !done) break;
        len += (int)done;
        out[len] = 0;
        nl = strchr(out, '\n');
        if (nl) { *nl = 0; return (int)(nl - out); }
    }
    out[len] = 0;
    return -1;
}

/* ---- the monitoring process ---- */

/* who is at the other end: their token (to ask Windows what they may do) and their SID */
static HANDLE client_token(HANDLE pipe, char* sid, int sidsz) {
    HANDLE tok = NULL;
    union { TOKEN_USER u; unsigned char b[128]; } tu;
    DWORD got = 0;
    char* s = NULL;
    sid[0] = 0;
    if (!ImpersonateNamedPipeClient(pipe)) return NULL;
    if (!OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &tok)) tok = NULL;
    RevertToSelf();
    if (!tok) return NULL;
    if (GetTokenInformation(tok, TokenUser, &tu, sizeof tu, &got) && ConvertSidToStringSidA(tu.u.User.Sid, &s)) {
        if ((int)strlen(s) < sidsz) strcpy(sid, s);
        LocalFree(s);
    }
    if (!sid[0]) { CloseHandle(tok); return NULL; }
    return tok;
}

/* The answer to one request, as one line. `out` holds SD_ASK_ANSWER bytes.
 * Which part of the agent answers which request is not written here: each part names its verbs
 * (SdModule.asks) and its piece of "list" (modules.c). */
static void ask_answer(const char* req, HANDLE token, const char* sid, char* out) {
    char why[200] = "";
    const SdAskVerb* v;
    SdAsk a;
    int rc = -1, len;
    if (strcmp(req, "list") == 0) {             /* everything that is this person's: one line of JSON */
        out[0] = '{';
        len = 1 + sd_modules_ask_list(sid, out + 1, SD_ASK_ANSWER - 1 - 8);
        strcpy(out + len, "}\n");
        return;
    }
    a.what = ""; a.token = token; a.sid = sid;
    v = sd_modules_ask(req, &a.what);
    if (v && v->how != SD_ASK_DO) {             /* the part writes the line; not written to the log: there may be a hundred in a minute */
        v->run(&a, out, SD_ASK_ANSWER);
        return;
    }
    if (v) rc = v->run(&a, why, sizeof why);
    else snprintf(why, sizeof why, "ask: bad request");
    {   /* what was asked and how it ended - not which file */
        char op[12];
        int i;
        for (i = 0; i < (int)sizeof op - 1 && req[i] && req[i] != ' '; i++) op[i] = req[i];
        op[i] = 0;
        sd_log("ask: %s from the page of the PC: %s", v ? op : "?", rc == 0 ? "done" : "not done");
    }
    snprintf(out, SD_ASK_ANSWER, "%c%s\n", rc == 0 ? '+' : '-', why);
}

static volatile LONG g_ask_stop;

static DWORD WINAPI ask_thread(LPVOID arg) {
    SECURITY_ATTRIBUTES sa;
    PSECURITY_DESCRIPTOR sd = NULL;
    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    char* req = (char*)malloc(SD_ASK_REQ);
    char* out = (char*)malloc(SD_ASK_ANSWER);
    HANDLE pipe;
    (void)arg;
    if (!ev || !req || !out || !ConvertStringSecurityDescriptorToSecurityDescriptorA(SD_ASK_SDDL, SDDL_REVISION_1, &sd, NULL)) {
        sd_log("ask: the page of the PC cannot ask for anything (err %lu)", GetLastError());
        return 0;
    }
    sa.nLength = sizeof sa; sa.lpSecurityDescriptor = sd; sa.bInheritHandle = FALSE;
    /* the first of its name, or none: a pipe somebody else made under this name is not joined */
    pipe = CreateNamedPipeA(SD_ASK_PIPE, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
                            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS, 1, 65536, SD_ASK_REQ, 0, &sa);
    LocalFree(sd);
    if (pipe == INVALID_HANDLE_VALUE) {
        sd_log("ask: the page of the PC cannot ask for anything (pipe, err %lu)", GetLastError());
        return 0;
    }
    while (!g_ask_stop) {
        OVERLAPPED ov;
        DWORD done;
        BOOL ok;
        memset(&ov, 0, sizeof ov);
        ov.hEvent = ev;
        ResetEvent(ev);
        ok = ConnectNamedPipe(pipe, &ov);
        if (!ok && GetLastError() == ERROR_IO_PENDING) {
            while (!g_ask_stop && WaitForSingleObject(ev, 500) != WAIT_OBJECT_0) { }
            if (g_ask_stop) { CancelIo(pipe); break; }
            ok = GetOverlappedResult(pipe, &ov, &done, FALSE);
        } else if (!ok && GetLastError() == ERROR_PIPE_CONNECTED) ok = TRUE;
        if (ok && read_line(pipe, ev, req, SD_ASK_REQ, SD_ASK_SAY_MS) > 0) {
            char sid[SD_SID_SZ];
            HANDLE tok = client_token(pipe, sid, sizeof sid);
            if (tok) {
                ask_answer(req, tok, sid, out);
                CloseHandle(tok);
            } else strcpy(out, "-ask: who is asking could not be told\n");
            if (write_all(pipe, ev, out, (int)strlen(out), 5000)) read_line(pipe, ev, req, 8, SD_ASK_SAY_MS);   /* until the other end has it and hangs up */
        }
        DisconnectNamedPipe(pipe);
    }
    CloseHandle(pipe);
    CloseHandle(ev);
    free(req); free(out);
    return 0;
}

void ask_start(void) {
    static volatile LONG started;
    HANDLE t;
    if (InterlockedCompareExchange(&started, 1, 0) != 0) return;
    t = CreateThread(NULL, 0, ask_thread, NULL, 0, NULL);
    if (t) CloseHandle(t);
}

/* tests: let the listening thread end (it closes the pipe) */
void ask_stop(void) { InterlockedExchange(&g_ask_stop, 1); }

/* ---- the tray ---- */

/* Ask the monitoring process. The answer (one line, without its end) is put into `out`; returns
 * its length, -1 = nobody answers (no monitoring process, an older one, or it is busy).
 * The other end learns who asks, and cannot act as them (identification only). */
int sd_ask(const char* request, char* out, int cap) {
    HANDLE h = INVALID_HANDLE_VALUE, ev;
    ULONG session = 1;
    int i, len = -1;
    size_t rl = strlen(request);
    char* line;
    if (cap < 2 || rl + 2 > SD_ASK_REQ) return -1;
    out[0] = 0;
    for (i = 0; i < 3 && h == INVALID_HANDLE_VALUE; i++) {
        h = CreateFileA(SD_ASK_PIPE, FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE, 0, NULL, OPEN_EXISTING,
                        SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION | FILE_FLAG_OVERLAPPED, NULL);
        if (h == INVALID_HANDLE_VALUE) {
            if (GetLastError() != ERROR_PIPE_BUSY) return -1;      /* no monitoring process, or an older one */
            WaitNamedPipeA(SD_ASK_PIPE, 1500);                      /* it is answering somebody else: three tries, then give up */
        }
    }
    if (h == INVALID_HANDLE_VALUE) return -1;
    /* the monitoring process is a service: a pipe of this name made by a program in somebody's
     * own session is not it */
    if (!GetNamedPipeServerSessionId(h, &session) || session != 0) { CloseHandle(h); return -1; }
    ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    line = (char*)malloc(rl + 2);
    if (ev && line) {
        memcpy(line, request, rl);
        line[rl] = '\n';
        if (write_all(h, ev, line, (int)rl + 1, 3000)) len = read_line(h, ev, out, cap, 30000);
    }
    free(line);
    if (ev) CloseHandle(ev);
    CloseHandle(h);
    return len;
}
