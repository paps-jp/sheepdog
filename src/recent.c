/* The newest detections, kept where the PC's own page can read them.
 *
 *   <folder of status.json>\recent.jsonl   one detection a line, oldest first,
 *                                          at most SD_RECENT_MAX lines
 *
 * data\alerts.jsonl is for SYSTEM and Administrators only, and the page runs as
 * the person at the PC. This file is the part of a detection that person is
 * shown: when, which rule (in plain words), which program, and the file, the
 * registry key or the other program it was about. Not the command line: those
 * carry passwords often enough, and every user of the PC can read this file.
 * The organisation's console has the whole event.
 *
 * Written by the monitoring process only (never by a rule replay), whole, through
 * a temporary file, so a reader sees the old list or the new one. */
#define _CRT_SECURE_NO_WARNINGS
#include "sheepdog.h"
#include <string.h>
#include <stdlib.h>

#define SD_RECENT_FILE_MAX (SD_RECENT_MAX * 4096)

void recent_path(char* out, int outsz) {
    char* slash;
    if (outsz <= 0) return;
    out[0] = 0;
    if (!g_status_path[0]) return;
    sd_copy(out, outsz, g_status_path);
    slash = strrchr(out, '\\');
    if (!slash || (int)(slash - out) + 14 >= outsz) { out[0] = 0; return; }
    strcpy(slash + 1, "recent.jsonl");
}

/* A path as the kernel names it, in the form people know:
 *   \Device\HarddiskVolume3\Users\a.exe -> C:\Users\a.exe
 *   \??\C:\x  -> C:\x        \SystemRoot\x -> C:\Windows\x
 * Anything else (already C:\..., a registry key, a network path) is left as it is. */
void sd_dos_path(const char* in, char* out, int outsz) {
    char drive[3] = "A:";
    char dev[512];
    if (outsz <= 0) return;
    out[0] = 0;
    if (!in) return;
    if (strncmp(in, "\\??\\", 4) == 0 && in[4] && in[5] == ':') { sd_copy(out, outsz, in + 4); return; }
    if (_strnicmp(in, "\\SystemRoot\\", 12) == 0) {
        char win[MAX_PATH];
        UINT n = GetWindowsDirectoryA(win, sizeof win);
        if (n > 0 && n < sizeof win) { snprintf(out, outsz, "%s\\%s", win, in + 12); return; }
    }
    if (_strnicmp(in, "\\Device\\", 8) == 0) {
        for (drive[0] = 'A'; drive[0] <= 'Z'; drive[0]++) {
            size_t n;
            if (!QueryDosDeviceA(drive, dev, sizeof dev)) continue;
            n = strlen(dev);
            if (n && _strnicmp(in, dev, n) == 0 && in[n] == '\\') { snprintf(out, outsz, "%s%s", drive, in + n); return; }
        }
    }
    sd_copy(out, outsz, in);
}

/* A registry key as the kernel names it, in the form people know:
 *   \REGISTRY\MACHINE\SOFTWARE\x -> HKLM\SOFTWARE\x      \REGISTRY\USER\S-1-5-21-..\x -> HKU\S-1-5-21-..\x */
static void reg_path(const char* in, char* out, int outsz) {
    if (_strnicmp(in, "\\REGISTRY\\MACHINE\\", 18) == 0)   snprintf(out, outsz, "HKLM\\%s", in + 18);
    else if (_strnicmp(in, "\\REGISTRY\\USER\\", 15) == 0) snprintf(out, outsz, "HKU\\%s", in + 15);
    else sd_copy(out, outsz, in);
}

static void put(FILE* f, const char* key, const char* val, int last) {
    char esc[900];
    sd_json_escape(esc, sizeof esc, val ? val : "");
    fprintf(f, "\"%s\":\"%s\"%s", key, esc, last ? "" : ",");
}

static char* read_whole(const char* path, long max) {
    FILE* f = fopen(path, "rb");
    char* buf;
    size_t n;
    if (!f) return NULL;
    buf = (char*)malloc((size_t)max + 1);
    if (!buf) { fclose(f); return NULL; }
    n = fread(buf, 1, (size_t)max, f);
    buf[n] = 0;
    fclose(f);
    return buf;
}

/* the program, what started it and what it was about, by kind of event */
static void names_of(const SdEvent* e, char* image, int isz, char* parent, int psz, char* target, int tsz) {
    const char* a = NULL;
    const char* p = NULL;
    const char* t = NULL;
    char key[400], reg[400];
    const char* c = e->category;
    if (strcmp(c, "process_access") == 0 || strcmp(c, "create_remote_thread") == 0) {
        a = sd_event_get(e, "SourceImage"); t = sd_event_get(e, "TargetImage");
    } else if (strcmp(c, "network_device") == 0) {
        t = sd_event_get(e, "Summary");         /* no program: the device, as one line */
    } else if (strcmp(c, "driver_load") == 0) {
        a = sd_event_get(e, "ImageLoaded");
    } else if (strcmp(c, "image_load") == 0) {
        a = sd_event_get(e, "Image"); t = sd_event_get(e, "ImageLoaded");
    } else if (strcmp(c, "registry_event") == 0) {
        const char* v = sd_event_get(e, "Details");
        a = sd_event_get(e, "Image");
        t = sd_event_get(e, "TargetObject");
        if (t) { reg_path(t, reg, sizeof reg); t = reg; }
        /* the kernel sensor gives the value's name apart from the key */
        if (t && v && v[0] && strlen(v) < 120 && !strchr(v, '\\')) { snprintf(key, sizeof key, "%.260s : %s", t, v); t = key; }
    } else {
        a = sd_event_get(e, "Image");
        p = sd_event_get(e, "ParentImage");
        t = sd_event_get(e, "TargetFilename");
        if (!t) t = sd_event_get(e, "ScriptPath");      /* (the place only: nothing of a script stands in this list) */
    }
    sd_dos_path(a, image, isz);
    sd_dos_path(p, parent, psz);
    sd_dos_path(t, target, tsz);
}

void recent_add_to(const char* path, const SdRule* r, const SdEvent* e, int act, long long now) {
    static volatile LONG cs_state;      /* 0 = no, 1 = being made, 2 = ready */
    static CRITICAL_SECTION cs;         /* the sensor loop and the self-check thread */
    char tmp[MAX_PATH + 8];
    char image[320], parent[320], target[400], num[32], by[4];
    char* old;
    const char* keep = "";
    FILE* f;
    int tries;

    if (r->priv) return;    /* for the console only: every user of this PC can read this list, and the notification is made of it */
    if (InterlockedCompareExchange(&cs_state, 1, 0) == 0) {
        InitializeCriticalSection(&cs);
        InterlockedExchange(&cs_state, 2);
    }
    while (cs_state != 2) Sleep(1);
    EnterCriticalSection(&cs);

    old = read_whole(path, SD_RECENT_FILE_MAX);
    if (old) {                          /* keep the newest SD_RECENT_MAX - 1 whole lines */
        int lines = 0;
        char* p = old + strlen(old);
        while (p > old && (p[-1] == '\n' || p[-1] == '\r')) *--p = 0;
        keep = old;
        while (p > old) {
            if (p[-1] == '\n' && ++lines >= SD_RECENT_MAX - 1) { keep = p; break; }
            p--;
        }
    }

    names_of(e, image, sizeof image, parent, sizeof parent, target, sizeof target);
    snprintf(tmp, sizeof tmp, "%s.tmp", path);
    f = fopen(tmp, "wb");
    if (f) {
        if (keep[0]) { fputs(keep, f); fputc('\n', f); }
        fputc('{', f);
        snprintf(num, sizeof num, "%lld", now);           put(f, "t", num, 0);
        snprintf(num, sizeof num, "%d", act);             put(f, "act", num, 0);
        put(f, "level", r->level[0] ? r->level : "medium", 0);
        put(f, "id", r->id, 0);
        if (e->time[0]) put(f, "ts", e->time, 0);
        put(f, "cat", e->category, 0);
        put(f, "ja", r->ja, 0);
        put(f, "title", r->title, 0);
        if (r->author[0]) put(f, "author", r->author, 0);
        purpose_mark(e, by);
        if (by[0]) put(f, "by", by, 0);
        put(f, "image", image, 0);
        put(f, "parent", parent, 0);
        put(f, "target", target, 1);
        fputs("}\n", f);
        fclose(f);
        /* a reader holds the file for well under a millisecond */
        for (tries = 0; tries < 8; tries++) {
            if (MoveFileExA(tmp, path, MOVEFILE_REPLACE_EXISTING)) break;
            Sleep(25);
        }
        if (tries == 8) sd_log("recent: replace %s failed (err %lu); the page misses this detection", path, GetLastError());
    } else {
        sd_log("recent: cannot write %s", tmp);
    }
    free(old);
    LeaveCriticalSection(&cs);
}

void recent_add(const SdRule* r, const SdEvent* e, int act) {
    char path[MAX_PATH];
    if (!status_monitoring()) return;   /* a rule replay (`sheepdog test`) is not a detection on this PC */
    recent_path(path, sizeof path);
    if (path[0]) recent_add_to(path, r, e, act, sd_unix_now());
}

/* ---- what became of them at the console ---- */

void sd_settled_path(char* out, int outsz) {
    char* slash;
    if (outsz <= 0) return;
    out[0] = 0;
    if (!g_status_path[0]) return;
    sd_copy(out, outsz, g_status_path);
    slash = strrchr(out, '\\');
    if (!slash || (int)(slash - out) + 14 >= outsz) { out[0] = 0; return; }
    strcpy(slash + 1, "settled.txt");
}

/* The same on both sides (server: app/attention.py): FNV-1a of "<time>|<rule id>" */
unsigned long long sd_settled_key(const char* ts, const char* id) {
    unsigned long long h = 1469598103934665603ULL;
    const unsigned char* c;
    for (c = (const unsigned char*)ts; *c; c++) { h ^= *c; h *= 1099511628211ULL; }
    h ^= '|'; h *= 1099511628211ULL;
    for (c = (const unsigned char*)id; *c; c++) { h ^= *c; h *= 1099511628211ULL; }
    return h;
}

void sd_settled_keep_to(const char* path, const char* text) {
    char tmp[MAX_PATH + 8];
    char* old;
    FILE* f;
    int tries, same;
    if (!path || !path[0]) return;
    if (!text || !text[0]) { DeleteFileA(path); return; }      /* nothing is settled (or nothing is said): no line is marked */
    old = read_whole(path, SD_SETTLED_MAX);
    same = old && strcmp(old, text) == 0;
    free(old);
    if (same) return;                                           /* most heartbeats: nothing new */
    snprintf(tmp, sizeof tmp, "%s.tmp", path);
    f = fopen(tmp, "wb");
    if (!f) return;
    fputs(text, f);
    fclose(f);
    for (tries = 0; tries < 8; tries++) {
        if (MoveFileExA(tmp, path, MOVEFILE_REPLACE_EXISTING)) return;
        Sleep(25);
    }
    DeleteFileA(tmp);
}

void sd_settled_keep(const char* text) {
    char path[MAX_PATH];
    sd_settled_path(path, sizeof path);
    sd_settled_keep_to(path, text);
}

/* ".<seconds, in hex>" at *p: 1 = read, and *p is behind it */
static int hex_time(const char** p, long long* t) {
    const char* c = *p;
    long long v = 0;
    int n;
    if (*c++ != '.') return 0;
    for (n = 0; n < 10; n++, c++) {
        if (*c >= '0' && *c <= '9') v = v * 16 + (*c - '0');
        else if (*c >= 'a' && *c <= 'f') v = v * 16 + (*c - 'a' + 10);
        else break;
    }
    if (n == 0 || n == 10) return 0;        /* none, or no time of ours */
    *t = v;
    *p = c;
    return 1;
}

void sd_settled_mark_from(const char* path, SdRecent* rc, int n) {
    char* data = (path && path[0]) ? read_whole(path, SD_SETTLED_MAX) : NULL;
    int i;
    for (i = 0; i < n; i++) { rc[i].res = 0; rc[i].got = rc[i].judged = 0; }
    if (!data) return;
    for (i = 0; i < n; i++) {
        char want[20];
        const char* p;
        if (!rc[i].ts[0]) continue;
        snprintf(want, sizeof want, "%016llx", sd_settled_key(rc[i].ts, rc[i].id));
        for (p = data; (p = strstr(p, want)) != NULL; p += 16) {
            /* a whole entry: one letter, these 16, the two times (or none), then a space or the end */
            long long got = 0, judged = 0;
            const char* q = p + 16;
            if (p == data || !SD_RES_IS(p[-1]) || (p - 1 != data && p[-2] != ' ')) continue;
            if (*q == '.' && (!hex_time(&q, &got) || !hex_time(&q, &judged))) continue;
            if (*q != ' ' && *q != 0) continue;
            rc[i].res = p[-1]; rc[i].got = got; rc[i].judged = judged;
            break;
        }
    }
    free(data);
}

void sd_settled_mark(SdRecent* rc, int n) {
    char path[MAX_PATH];
    sd_settled_path(path, sizeof path);
    sd_settled_mark_from(path, rc, n);
}

int recent_load(SdRecent* out, int max) {
    char path[MAX_PATH];
    recent_path(path, sizeof path);
    return path[0] ? recent_load_from(path, out, max) : 0;
}

/* Newest first. A line that is not one of ours (cut short, edited) is left out. */
int recent_load_from(const char* path, SdRecent* out, int max) {
    char num[32];
    char* data;
    char* p;
    int n = 0, i;
    if (max <= 0) return 0;
    data = read_whole(path, SD_RECENT_FILE_MAX);
    if (!data) return 0;
    for (p = data; *p && n < max; ) {
        char* nl = strchr(p, '\n');
        SdRecent* r = &out[n];
        if (nl) *nl = 0;
        memset(r, 0, sizeof *r);
        if (p[0] == '{' && sd_json_str(p, "t", num, sizeof num) && (r->t = _strtoi64(num, NULL, 10)) > 0
            && sd_json_str(p, "id", r->id, sizeof r->id)) {
            if (sd_json_str(p, "act", num, sizeof num)) r->act = atoi(num);
            sd_json_str(p, "level", r->level, sizeof r->level);
            sd_json_str(p, "ts", r->ts, sizeof r->ts);
            sd_json_str(p, "cat", r->category, sizeof r->category);
            sd_json_str(p, "ja", r->ja, sizeof r->ja);
            sd_json_str(p, "title", r->title, sizeof r->title);
            sd_json_str(p, "author", r->author, sizeof r->author);
            sd_json_str(p, "by", r->by, sizeof r->by);
            sd_json_str(p, "image", r->image, sizeof r->image);
            sd_json_str(p, "parent", r->parent, sizeof r->parent);
            sd_json_str(p, "target", r->target, sizeof r->target);
            n++;
        }
        if (!nl) break;
        p = nl + 1;
    }
    free(data);
    for (i = 0; i < n / 2; i++) {       /* the file is oldest first */
        SdRecent t = out[i];
        out[i] = out[n - 1 - i];
        out[n - 1 - i] = t;
    }
    return n;
}

/* ---- which detections the icon by the clock speaks about (the tray shows them, tray.c) ----
 *
 * Every detection is on the page, and the important ones turn the icon red. A notification is
 * for the moment: something was found just now, and the person at the PC may know what they
 * were doing. So it is said once. A tool that does the same thing all day (the same rule, by
 * the same program, started by the same program) is said the first time and then left alone
 * for as long as it keeps happening; what the file or the registry key was does not make it a
 * new thing. Not said here at all: the low ones (they are for the record), and what has a
 * notification of its own (a program the person or the contact does not let start, a device
 * that is new on the network).
 *
 * Of the "Check" kind, what the PC is mainly used for has a say (purpose.c): development - nothing
 * is said about what a development app started; administration - what an administrator's tool
 * did is one thing for each rule, whatever started the tool. The important ones are never touched.
 *
 * All of this is plain arithmetic on what recent.jsonl holds, so it is tested without a tray. */

void sd_popup_init(SdPopup* p) {
    memset(p, 0, sizeof *p);
    p->last_t = -1;
}

static int popup_rank(const SdRecent* r) {
    if (_stricmp(r->level, "critical") == 0) return 3;
    if (_stricmp(r->level, "high") == 0) return 2;
    if (_stricmp(r->level, "medium") == 0) return 1;
    return 0;
}

static int popup_is_test(const SdRecent* r) { return strcmp(r->id, SD_TEST_RULE_ID) == 0; }

/* 1 = a detection the icon speaks about */
static int popup_worth(const SdPopup* p, const SdRecent* r) {
    if (popup_is_test(r)) return 1;         /* the person pressed the button and is looking for it */
    if (strcmp(r->id, SD_STOP_RULE_ID) == 0 || strcmp(r->id, SD_STOP_ORG_RULE_ID) == 0) return 0;
    if (strcmp(r->category, "network_device") == 0) return 0;
    if (p->use == SD_USE_DEV && popup_rank(r) == 1 && strchr(r->by, 'd')) return 0;
    return popup_rank(r) > 0;
}

/* What makes two detections "the same thing": the rule, the program and what started it
 * (capitals folded). Never 0. */
unsigned long long sd_popup_key(const SdRecent* r) {
    unsigned long long h = 1469598103934665603ULL;      /* FNV-1a */
    const char* part[3];
    int i;
    part[0] = r->id; part[1] = r->image; part[2] = r->parent;
    for (i = 0; i < 3; i++) {
        const unsigned char* c;
        for (c = (const unsigned char*)part[i]; *c; c++) {
            h ^= (*c >= 'A' && *c <= 'Z') ? (unsigned char)(*c + 32) : *c;
            h *= 1099511628211ULL;
        }
        h ^= 0x1f; h *= 1099511628211ULL;               /* "ab"+"c" is not "a"+"bc" */
    }
    return h ? h : 1;
}

/* ...and for an administrator's tool on an administrator's PC: the rule alone */
static unsigned long long popup_rule_key(const SdRecent* r) {
    static SdRecent only;
    sd_copy(only.id, sizeof only.id, r->id);
    return sd_popup_key(&only);
}

static int popup_count_at(const SdRecent* rc, int n, long long t) {
    int i, c = 0;
    for (i = 0; i < n; i++) if (rc[i].t == t) c++;
    return c;
}

/* `rc` = the detections as they are now, newest first. 1 = there is something to say, and
 * `out` holds it; what was looked at is not looked at again. 0 = nothing new to say. -1 = there
 * is something new, but the last notification is too recent: ask again in a moment. Nothing is
 * said about what was already there when this is first called. */
int sd_popup_pick(SdPopup* p, const SdRecent* rc, int n, long long now, SdPopupSay* out) {
    int i, fresh = 0, same = 0, said = 0, best = -1, best_rank = -1;
    if (n < 0) n = 0;
    out->fresh = out->before = out->first = 0;
    out->before_id[0] = 0;
    /* the first look, or a list that is older than what was seen (the clock was set back, the
     * file was put back): take it as it stands */
    if (p->last_t < 0 || (n > 0 && rc[0].t + 600 < p->last_t) || (n == 0 && p->last_t > now + 600)) {
        p->last_t = n ? rc[0].t : 0;
        p->last_n = n ? popup_count_at(rc, n, p->last_t) : 0;
        out->first = 1;
        return 0;
    }
    /* how many at the front are new: the later ones, and those of the same second that were
     * not there before (within one second the list is still newest first) */
    for (i = 0; i < n && rc[i].t > p->last_t; i++) fresh++;
    same = popup_count_at(rc, n, p->last_t) - p->last_n;
    if (same < 0) same = 0;
    fresh += same;
    if (fresh == 0) return 0;
    if (p->said_at > 0 && now >= p->said_at && now - p->said_at < SD_POPUP_GAP) return -1;  /* they wait, together */
    out->fresh = fresh;

    for (i = fresh - 1; i >= 0; i--) {              /* the oldest of the new ones first */
        const SdRecent* r = &rc[i];
        unsigned long long key;
        long long keep;
        int k, slot = 0, known = 0;
        if (!popup_worth(p, r)) continue;
        if (!popup_is_test(r)) {
            key = p->use == SD_USE_ADMIN && popup_rank(r) == 1 && strchr(r->by, 'a') ? popup_rule_key(r) : sd_popup_key(r);
            keep = popup_rank(r) >= 2 ? SD_POPUP_KEEP_HIGH : SD_POPUP_KEEP;
            for (k = 0; k < SD_POPUP_SEEN; k++) {
                if (p->seen[k].key == key) { slot = k; known = now >= p->seen[k].at && now - p->seen[k].at < keep; break; }
                if (p->seen[k].at < p->seen[slot].at) slot = k;     /* else the oldest makes room (an empty one is oldest) */
            }
            p->seen[slot].key = key;
            p->seen[slot].at = now;                 /* it happened again: the quiet time starts over */
            p->dirty = 1;
            if (known) { out->before++; sd_copy(out->before_id, sizeof out->before_id, r->id); continue; }
        }
        said++;
        if (popup_rank(r) >= best_rank) { best_rank = popup_rank(r); best = i; }
    }
    p->last_t = rc[0].t;
    p->last_n = popup_count_at(rc, n, p->last_t);
    if (best < 0) return 0;
    out->r = rc[best];
    out->more = said - 1;
    out->important = best_rank >= 2;
    p->said_at = now;
    return 1;
}

/* `n` bytes of UTF-8 at most, ending at a whole character */
static void popup_cut(char* s, int n) {
    int len = (int)strlen(s);
    if (len <= n) return;
    while (n > 0 && ((unsigned char)s[n] & 0xC0) == 0x80) n--;
    s[n] = 0;
}

/* how many characters Windows counts in a text (UTF-16: one outside the first plane is two) */
static int popup_chars(const char* s) {
    int n = 0;
    for (; *s; s++) {
        unsigned char c = (unsigned char)*s;
        if ((c & 0xC0) != 0x80) n += c >= 0xF0 ? 2 : 1;
    }
    return n;
}
/* ...and the text shortened to `n` of them, an ellipsis in the place of what is left out */
static void popup_cut_chars(char* s, int size, int n) {
    int i = 0, seen = 0;
    if (popup_chars(s) <= n) return;
    for (; s[i]; i++) {
        unsigned char c = (unsigned char)s[i];
        if ((c & 0xC0) == 0x80) continue;
        if (seen + (c >= 0xF0 ? 2 : 1) > n - 1) break;
        seen += c >= 0xF0 ? 2 : 1;
    }
    if (i + 4 > size) return;
    memcpy(s + i, "\xE2\x80\xA6", 4);       /* "…" and the end */
}

/* The words of one notification: a title and two or three short sentences, in the person's
 * language (lang.c). `contact` = the name of the organisation's contact ("" = not known);
 * `delivering` = the records are reaching the console (status_delivering). Windows shows 63
 * and 255 characters at most: when it would be more, what was found is said shorter, so that
 * the last sentence - who has the record, what to do - is always there. */
void sd_popup_text(const SdPopupSay* s, const char* contact, int delivering, char* title, int tsz, char* text, int xsz) {
    char what[300], prog[64], name[64], more[96], tail[480];
    const SdRecent* r = &s->r;
    int local = contact && strcmp(contact, SD_CONTACT_LOCAL) == 0; /* no console either: it is all on this PC */
    int solo = local || (contact && strcmp(contact, SD_CONTACT_SOLO) == 0);   /* nobody to tell: the person looks at the console */
    int named = !solo && contact && contact[0];
    int script = r->act == SD_ACT_SCRIPT || r->act == SD_ACT_SCRIPT_ONLY, round, over;
    const char* did = r->act == SD_ACT_KILLED ? sd_t("This app was stopped.") : r->act == SD_ACT_SCRIPT ? sd_t("The app that was to run it was closed.") : "";
    const char* say;

    if (popup_is_test(r)) {
        sd_copy(title, tsz, sd_t("The test detection was recorded"));
        sd_copy(text, xsz, sd_t("Monitoring is working. A notice like this one also appears when suspicious activity is found."));
        return;
    }
    sd_rule_said(r->ja, r->title, solo, what, sizeof what);
    if (!what[0]) sd_copy(what, sizeof what, sd_t("There was activity that matches the detection definitions"));
    popup_cut(what, sd_lang() == SD_LANG_JA ? 150 : 240);
    sd_base_name(r->image, prog, sizeof prog);
    popup_cut(prog, 40);
    name[0] = 0;
    if (named) { sd_copy(name, sizeof name, contact); popup_cut(name, 60); }
    more[0] = 0;
    if (s->more > 0) snprintf(more, sizeof more, sd_t("There are %d more."), s->more);

    /* who has the record, and what to do: a whole sentence for each case (a language puts the name where it likes) */
    if (s->important) {
        sd_copy(title, tsz, script ? sd_t("A dangerous script was stopped before it ran") : sd_t("Suspicious activity was found"));
        if (local)
            say = sd_t("Recorded on this PC. Check \"Detection history\" in sheepdog.");
        else if (!delivering)
            say = solo  ? sd_t("The record has not reached the admin page yet. Check that this PC is connected to the internet.")
                : named ? sd_t("The record has not arrived yet. Please tell %s, your administrator.")
                        : sd_t("The record has not arrived yet. Please tell your administrator.");
        else
            say = solo  ? sd_t("The record was sent to the admin page. You can keep working.")
                : named ? sd_t("The record was sent to %s, your administrator. You can keep working.")
                        : sd_t("The record was sent to your administrator. You can keep working.");
    } else {
        sd_copy(title, tsz, sd_t("There was activity to check"));
        say = solo  ? sd_t("Recorded. If you do not recognize it, check \"Detection history\" in sheepdog.")
            : named ? sd_t("Recorded. If you do not recognize it, tell %s, your administrator.")
                    : sd_t("Recorded. If you do not recognize it, tell your administrator.");
    }
    if (named) snprintf(tail, sizeof tail, say, name);
    else sd_copy(tail, sizeof tail, say);

    for (round = 0; round < 2; round++) {
        snprintf(text, xsz, "%s%s%s%s%s%s%s%s%s%s", what, prog[0] ? " (" : "", prog, prog[0] ? ")" : "", sd_t(". "),
                 did, did[0] ? sd_t(" ") : "",
                 more, more[0] ? sd_t(" ") : "", tail);
        over = popup_chars(text) - 255;
        if (over <= 0) break;
        popup_cut_chars(what, sizeof what, popup_chars(what) - over > 8 ? popup_chars(what) - over : 8);
    }
}

/* What was said already, as bytes to keep (the tray keeps them for the person, tray.c): 16 for
 * each, the key and the time, lowest byte first. What is too old to matter is left out. */
int sd_popup_pack(const SdPopup* p, long long now, unsigned char* out, int cap) {
    int i, b, len = 0;
    for (i = 0; i < SD_POPUP_SEEN && len + 16 <= cap; i++) {
        unsigned long long v[2];
        if (!p->seen[i].key || p->seen[i].at <= 0 || p->seen[i].at > now || now - p->seen[i].at >= SD_POPUP_KEEP) continue;
        v[0] = p->seen[i].key; v[1] = (unsigned long long)p->seen[i].at;
        for (b = 0; b < 16; b++) out[len++] = (unsigned char)(v[b / 8] >> (8 * (b % 8)));
    }
    return len;
}

void sd_popup_unpack(SdPopup* p, const unsigned char* in, int len, long long now) {
    int i, b, n = 0;
    memset(p->seen, 0, sizeof p->seen);
    for (i = 0; i + 16 <= len && n < SD_POPUP_SEEN; i += 16) {
        unsigned long long v[2] = { 0, 0 };
        for (b = 0; b < 16; b++) v[b / 8] |= (unsigned long long)in[i + b] << (8 * (b % 8));
        /* whoever wrote it: a time that cannot be (later than now) would keep a thing quiet for ever */
        if (!v[0] || (long long)v[1] <= 0 || (long long)v[1] > now || now - (long long)v[1] >= SD_POPUP_KEEP) continue;
        p->seen[n].key = v[0];
        p->seen[n].at = (long long)v[1];
        n++;
    }
    p->dirty = 0;
}

/* ---- as a part (modules.c): the PC's own page lists the newest detections ---- */
const SdModule sd_mod_recent = { "recent", NULL, NULL, recent_add };
