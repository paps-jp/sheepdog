#define _CRT_SECURE_NO_WARNINGS
#include "sheepdog.h"
#include <stdlib.h>

/* --- buffer JSON writer (bounded, always NUL-terminated) --- */
typedef struct { char* b; int cap; int len; } JBuf;

static void jputc(JBuf* j, char c) {
    if (j->len < j->cap - 1) { j->b[j->len++] = c; j->b[j->len] = 0; }
}
static void jputs(JBuf* j, const char* s) {
    while (*s) jputc(j, *s++);
}
/* length of the valid UTF-8 sequence at s (1-4), or 0. A value cut in the
 * middle of a character (event fields are cut at a byte count) or text in
 * another code page must not reach the server as broken UTF-8: it refuses the
 * whole request for that. */
static int utf8_len(const unsigned char* s) {
    unsigned c = s[0];
    if (c < 0x80) return 1;
    if (c >= 0xC2 && c <= 0xDF) return (s[1] & 0xC0) == 0x80 ? 2 : 0;
    if (c >= 0xE0 && c <= 0xEF) {
        if ((s[1] & 0xC0) != 0x80 || (s[2] & 0xC0) != 0x80) return 0;
        if (c == 0xE0 && s[1] < 0xA0) return 0;             /* overlong */
        if (c == 0xED && s[1] > 0x9F) return 0;             /* surrogates */
        return 3;
    }
    if (c >= 0xF0 && c <= 0xF4) {
        if ((s[1] & 0xC0) != 0x80 || (s[2] & 0xC0) != 0x80 || (s[3] & 0xC0) != 0x80) return 0;
        if (c == 0xF0 && s[1] < 0x90) return 0;
        if (c == 0xF4 && s[1] > 0x8F) return 0;
        return 4;
    }
    return 0;
}

/* Escaped text, stopping (at a character boundary) while `reserve` bytes are
 * still free, so the caller can always close the string and the object. */
static int jesc_r(JBuf* j, const char* s, int reserve) {
    if (!s) return 1;
    while (*s) {
        unsigned char c = (unsigned char)*s;
        int n;
        if (j->cap - j->len < reserve + 8) return 0;        /* 8 = the longest thing written per step */
        switch (c) {
            case '"':  jputs(j, "\\\""); s++; continue;
            case '\\': jputs(j, "\\\\"); s++; continue;
            case '\n': jputs(j, "\\n");  s++; continue;
            case '\r': jputs(j, "\\r");  s++; continue;
            case '\t': jputs(j, "\\t");  s++; continue;
        }
        if (c < 0x20) { char u[8]; snprintf(u, sizeof u, "\\u%04x", c); jputs(j, u); s++; continue; }
        n = utf8_len((const unsigned char*)s);              /* never reads past the NUL: a 0 byte is not a continuation */
        if (n == 0) { jputs(j, "\\ufffd"); s++; continue; }
        while (n--) jputc(j, *s++);
    }
    return 1;                                               /* all of it */
}
static void jesc(JBuf* j, const char* s) { jesc_r(j, s, 0); }

int sd_format_alert_json(char* buf, int bufsz, const SdRule* r, const SdEvent* e) {
    JBuf j = { buf, bufsz, 0 };
    int i;
    char n[16];
    buf[0] = 0;
    jputs(&j, "{\"time\":\"");     jesc(&j, e->time);
    jputs(&j, "\",\"host\":\"");   jesc(&j, e->host);
    jputs(&j, "\",\"rule_id\":\"");jesc(&j, r->id);
    jputs(&j, "\",\"title\":\"");  jesc(&j, r->title);
    jputs(&j, "\",\"level\":\"");  jesc(&j, r->level[0] ? r->level : "medium");
    if (r->author[0]) {             /* a rule that came from somewhere else: its author goes with every match */
        jputs(&j, "\",\"rule_author\":\""); jesc(&j, r->author);
    }
    jputs(&j, "\",\"category\":\"");jesc(&j, e->category);
    jputs(&j, "\",\"event_id\":"); snprintf(n, sizeof n, "%u", e->event_id); jputs(&j, n);
    if (r->priv) jputs(&j, ",\"private\":true");      /* the server must know it also of a rule it has not heard of */
    jputs(&j, ",\"fields\":{");
    /* An event with many long fields does not fit: the last value that fits is
     * cut and the rest is left out, but what comes out is always whole JSON. */
    for (i = 0; i < e->field_count; i++) {
        if (j.cap - j.len < 512) break;         /* no room for another name and a useful part of its value */
        if (i) jputc(&j, ',');
        jputc(&j, '"'); jesc_r(&j, e->fields[i].name, 64);
        {   /* a command the sensor handed over the beginning of: all of it, where it was read (who.c).
             * Room is kept for the fields after it - who started it, who signed what. */
            int cut = 0, k, rest = 64 + 512;        /* 512: what the loop wants free before it writes another field */
            const char* whole = sd_whole_of(e, i, &cut);
            if (whole) {
                for (k = i + 1; k < e->field_count; k++) rest += (int)strlen(e->fields[k].name) + 2 * (int)strlen(e->fields[k].value) + 8;
                if (rest > j.cap / 2) rest = j.cap / 2;
                jputs(&j, "\":\"");
                if (!jesc_r(&j, whole, rest)) cut = 1;
                jputs(&j, "\",\"CommandLineCut\":\""); jputs(&j, cut ? "true" : "false"); jputc(&j, '"');
                continue;
            }
        }
        jputs(&j, "\":\""); jesc_r(&j, e->fields[i].value, 16); jputc(&j, '"');
    }
    jputs(&j, "}}");
    return j.len;
}

/* The local copy of the alerts is for looking at on the PC itself; what the
 * server gets goes through the upload queue. It must not fill the disk of a PC
 * that runs for years (or that is in the middle of an attack): past this size
 * the file becomes <name>.old (one generation) and a new one starts. */
#ifndef SD_ALERTS_MAX_BYTES
#define SD_ALERTS_MAX_BYTES (8L * 1024 * 1024)
#endif

/* emits come from the sensor loop and from the self-monitor thread */
static CRITICAL_SECTION g_sink_cs;
static void sink_lock(void) {
    static volatile LONG state;        /* 0 = no, 1 = being made, 2 = ready */
    if (InterlockedCompareExchange(&state, 1, 0) == 0) {
        InitializeCriticalSection(&g_sink_cs);
        InterlockedExchange(&state, 2);
    }
    while (state != 2) Sleep(1);
    EnterCriticalSection(&g_sink_cs);
}

static long write_json(FILE* fp, const SdRule* r, const SdEvent* e) {
    char* buf = (char*)malloc(SD_ALERT_JSON_MAX);
    int len;
    if (!buf) return 0;
    len = sd_format_alert_json(buf, SD_ALERT_JSON_MAX - 2, r, e);
    buf[len] = '\n';
    buf[len + 1] = 0;
    fputs(buf, fp);
    free(buf);
    return (long)len + 1;
}

int sink_open(SdSink* s, const char* path, int to_console) {
    s->fp = NULL;
    s->to_console = to_console;
    s->path[0] = 0;
    s->bytes = 0;
    if (path && *path) {
        s->fp = fopen(path, "ab");
        if (!s->fp) { sd_log("sink: cannot open %s", path); return -1; }
        sd_copy(s->path, sizeof s->path, path);
        fseek(s->fp, 0, SEEK_END);
        s->bytes = ftell(s->fp);
    }
    return 0;
}

static void sink_rotate(SdSink* s) {
    char old[MAX_PATH + 8];
    snprintf(old, sizeof old, "%s.old", s->path);
    fclose(s->fp);
    if (!MoveFileExA(s->path, old, MOVEFILE_REPLACE_EXISTING))
        sd_log("sink: cannot move %s aside (err %lu); starting it over", s->path, GetLastError());
    /* "wb", not "ab": if the move failed the file is still the full one */
    s->fp = fopen(s->path, "wb");
    s->bytes = 0;
    if (!s->fp) sd_log("sink: cannot reopen %s; alerts are no longer written to it", s->path);
}

void sink_emit(SdSink* s, const SdRule* r, const SdEvent* e) {
    if (s->fp) {
        sink_lock();
        if (s->fp) {
            s->bytes += write_json(s->fp, r, e);
            fflush(s->fp);
            if (s->bytes > SD_ALERTS_MAX_BYTES && s->path[0]) sink_rotate(s);
        }
        LeaveCriticalSection(&g_sink_cs);
    }
    if (!r->priv) status_note_alert(r->level);   /* the tray learns of a high alert from status.json; a private one it is not to learn of */
    if (s->to_console) {
        const char* img = sd_event_get(e, "Image");
        if (!img) img = sd_event_get(e, "ImageLoaded");    /* a driver load has no process */
        const char* cl  = sd_event_get(e, "CommandLine");
        fprintf(stderr, "[ALERT][%s] %s | host=%s image=%s cmd=%s\n",
                r->level[0] ? r->level : "medium", r->title, e->host,
                img ? img : "-", cl ? cl : "-");
    }
}

void sink_close(SdSink* s) {
    if (s->fp) { fclose(s->fp); s->fp = NULL; }
}
