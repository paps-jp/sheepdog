/* sheepdog - lightweight Windows EDR agent (C + raw Win32)
 *
 * Phase 1: Sysmon channel subscription -> normalize -> compact rule match -> alert.
 * No third-party dependencies. Static CRT. Single small exe.
 */
#ifndef SHEEPDOG_H
#define SHEEPDOG_H

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <stdio.h>

#define SD_VERSION "1.0.3.13"
#define SD_SERVICE_NAME "sheepdog"   /* the agent's Windows service */
#define SD_WIDE_(s) L##s
#define SD_WIDE(s)  SD_WIDE_(s)
#define SD_ALERT_JSON_MAX 131072  /* one detection as JSON: the whole command twice over (escaped), and the other fields */

/* ---- sizing ----
 * Kept modest so a single SdEvent (~85 KB) sits comfortably on the stack.
 * The rule set is larger (~7 MB of address space; only the rules in use are touched) and is
 * heap-allocated by the run modes. It is ONE block: the values of its rules are in its own
 * pool and its rules point into it, so it is freed with free() and never copied.
 */
#define SD_MAX_FIELDS  40
#define SD_MAX_NAME    64
#define SD_MAX_VALUE   2048   /* event field value */
#define SD_MAX_CONDS   8
#define SD_MAX_RULES   2048   /* our own rules and the ones made from Sigma (tools/sigma2sheepdog.py) */
#define SD_RULES_POOL  (2u * 1024 * 1024)   /* bytes for the values of all rules together */
#define SD_RULE_FIELDS 32     /* different field names the rules of one set may compare (more: the slow way) */
#define SD_RULE_CATS   32     /* different categories */
#define SD_MAX_RULEVAL 512    /* rule match value (Sigma match strings are short) */
#define SD_MAX_VALS    12     /* OR/AND values per condition */

/* ============================ event ============================ */
typedef struct {
    char name[SD_MAX_NAME];
    char value[SD_MAX_VALUE];
} SdField;

typedef struct {
    unsigned int       event_id;
    unsigned long long record_id;
    char category[32];   /* Sigma logsource.category */
    char host[128];
    char time[64];       /* ISO8601 from the event */
    SdField fields[SD_MAX_FIELDS];
    int     field_count;
} SdEvent;

const char* sd_event_get(const SdEvent* e, const char* name);
const char* sysmon_category(unsigned int event_id);

/* ============================ rules ============================ */
typedef enum {
    SD_OP_EQUALS,      /* default */
    SD_OP_CONTAINS,
    SD_OP_STARTSWITH,
    SD_OP_ENDSWITH
} SdOp;

typedef struct {
    char field[SD_MAX_NAME];
    SdOp op;
    const char* values[SD_MAX_VALS];   /* in the set's pool, in lower case (matching ignores case) */
    unsigned short vlen[SD_MAX_VALS];
    int  val_count;
    int  field_id;  /* which of the set's field names (SdRuleSet.fields); -1 = not on the list */
    int  val_all;   /* 1 = all values must match (AND); 0 = any (OR) */
    int  negate;    /* 1 = "matchnot": true when the field is absent or does not match */
} SdCond;

typedef struct {
    char   title[256];
    char   id[64];
    char   level[16];
    char   category[32];
    int    cat_id;          /* which of the set's categories; -1 = any, -2 = not on the list */
    SdCond conds[SD_MAX_CONDS];
    int    cond_count;      /* all conds are ANDed */
    /* response (user-mode decides; kernel executes). Empty = no response. */
    char   respond[16];              /* "kill"; "block" (ps_script: gatekeep.c) */
    char   respond_pid_field[SD_MAX_NAME];  /* which event field carries the pid (default "ProcessId") */
    char   ja[256];         /* what happened, in plain Japanese: shown on the PC's own page */
    char   author[192];     /* who wrote the rule, for a rule that came from somewhere else ("" = ours).
                             * Its licence asks that what a match produces names the author. */
    int    priv;            /* 1 = "private = yes": what it finds goes to the console only. Nothing at this PC
                             * says so - no notification, not the icon, not the page's lists. The alert carries
                             * "private": the server does not speak of it to this PC either. */
} SdRule;

typedef struct {
    SdRule rules[SD_MAX_RULES];
    int    rule_count;
    char   version[32];     /* "# rules-version: 2026.12.26.1" in the file; "" = not stated */
    char   fields[SD_RULE_FIELDS][SD_MAX_NAME];   /* the field names the rules compare */
    int    field_count;
    char   cats[SD_RULE_CATS][32];
    int    cat_count;
    unsigned pool_used;
    char   pool[SD_RULES_POOL];
} SdRuleSet;

int rules_load(const char* path, SdRuleSet* rs);       /* rule count, or -1 */
int rules_peek_version(const char* path, char* out, int outsz);   /* 1 = the file states its version */
extern char g_rules_version[32];                       /* of the rules the monitoring loop is using; "" = none stated */
int rule_matches(const SdRule* r, const SdEvent* e);   /* 1 = match */
/* The same answer, for one event against many rules of one set (the monitoring loop): the
 * event's fields are found and folded to lower case once, not once for each rule.
 * sd_match_begin names the event; then sd_match_rule for each rule of THAT set. One thread. */
void sd_match_begin(const SdRuleSet* rs, const SdEvent* e);
void sd_match_wide(const char* text);                  /* after sd_match_begin: the rules see this as the event's CommandLine (more of it than the event holds); NULL = the event's own */
void sd_match_text(const char* field, const char* lower);   /* after sd_match_begin: the rules see this, in lower case already, as that field of the event; NULL = the event's own */
int  sd_match_rule(const SdRule* r);

/* ============================ sink ============================ */
typedef struct {
    FILE* fp;         /* JSONL output (NULL = disabled) */
    int   to_console; /* echo a concise alert line to stderr */
    char  path[MAX_PATH];
    long  bytes;      /* size of the file so far: past the limit it becomes <path>.old */
} SdSink;

int  sink_open(SdSink* s, const char* path, int to_console);
void sink_emit(SdSink* s, const SdRule* r, const SdEvent* e);
void sink_close(SdSink* s);

/* format one alert as a JSON object (no trailing newline); returns length */
int  sd_format_alert_json(char* buf, int bufsz, const SdRule* r, const SdEvent* e);

/* ============================ remote (server) ============================ */
/* WinHTTP request. method = "GET"/"POST"/"PATCH". body may be NULL for GET.
 * returns 0 on network success (out_status = HTTP code), -1 on transport
 * failure. resp may be NULL. */
int  http_request_json(const char* method, const char* url, const char* bearer,
                       const char* body, long* out_status, char* resp, int resp_sz);
/* thin POST wrapper (legacy call sites). */
int  http_post_json(const char* url, const char* bearer, const char* body,
                    long* out_status, char* resp, int resp_sz);
void sd_join_url(char* out, int sz, const char* server, const char* path);

/* enrollment state: server URL + agent API key (DPAPI-encrypted, HKLM). */
int  state_save(const char* server, const char* key);
int  state_load(char* server, int slen, char* key, int klen);
int  state_load_server(char* out, int outsz);  /* server URL only (no DPAPI) */
/* A PC used without registering: its key is a number it made for itself, and says so at its
 * beginning. It is good for one thing, being told of a newer version (POST /api/v1/updates).
 * The mark is part of the key, not a setting beside it: the two cannot come apart. */
#define SD_LOCAL_KEY   "local-"
#define SD_LOCAL_TOKEN "local"      /* given in place of a registration code (setup --quiet --token local) */
int  sd_key_is_local(const char* key);
int  state_is_local(void);          /* 1 = this PC is used without registering (service and administrators only) */
int  state_get_dword(const char* name, unsigned long* out);            /* 0 = found */
long state_set_dword(const char* name, unsigned long v, int create);   /* 0 = stored, else the Windows error */

/* enroll with the console. 0 = ok; otherwise one of the SD_ENROLL_* codes. */
#define SD_ENROLL_ARGS     1   /* missing server/token */
#define SD_ENROLL_NET      2   /* could not reach the server */
#define SD_ENROLL_REJECTED 3   /* server refused the code (wrong / expired) */
#define SD_ENROLL_SAVE     4   /* could not store the key (not Administrator) */
#define SD_ENROLL_OTHER    5
int  agent_enroll(const char* server, const char* token);  /* `enroll` mode */

/* What the person agreed to in the setup window, sent along with the next agent_enroll().
 * terms: the version of the licence (src\terms); share: "help improve detection" 1 / 0, -1 = was not asked (not one
 * person's own PC). On one's own PC the Windows user name is not sent either. */
#define SD_TERMS_VER "2027-01-03"   /* the date in src\terms\*.txt */
#define SD_TERMS_RES 211            /* sheepdog.rc: + SD_LANG_* */
void enroll_consent(const char* terms, int share);

/* One's own PC, or the first one of a new organization, in the setup window: no code to type. The PC makes a secret and opens a page of the
 * console whose address holds only the secret's hash; the person registers there, and the PC then
 * enrolls with the secret (server/app/routes/start.py). */
#define SD_START_SECRET 32          /* hex digits */
#define SD_START_ID     64          /* SHA-256 of it, hex */
int  start_new(char secret[SD_START_SECRET + 1], char id[SD_START_ID + 1], char number[5]);  /* 0 = made; number: shown here and on the page */
int  start_url(char* out, int outsz, const char* server, const char* id, int org);           /* 0 = the page's address, fit for a command line; org = to register an organization */
int  start_ready(const char* server, const char* id);   /* 1 = taken, enroll now; 0 = not (yet); -1 = this server has no such page */
int  sd_server_is_safe(const char* server);             /* https, or this very PC (or --allow-http) */

/* background uploader: durable spool -> batched POST /api/v1/alerts + heartbeat */
extern int g_uploader_on;
extern int g_offline;
extern int g_uploader_quick_stop;
int  uploader_start(void);              /* 0 if remote configured & started */
void uploader_enqueue_json(const char* json_line);
int  upload_alert_json(char* buf, int bufsz, const SdRule* r, const SdEvent* e, int act);   /* sd_format_alert_json and, where something was done, "act" (SD_ACT_*) */
void uploader_stop(void);               /* final flush + join thread */
void uploader_flush_bounded(int max_ms); /* the removal: one last try to send what is queued, waits max_ms at most */

/* ============================ engine ============================ */
typedef struct {
    SdRuleSet*         rs;
    SdSink*            sink;
    unsigned long long seen;
    unsigned long long hits;
} SdEngine;

void engine_on_event(const SdEvent* e, void* ctx);  /* ctx = SdEngine* */
#define SD_INJECT_MAX 8                             /* so many such events wait at most */
int  engine_inject(const SdEvent* e);               /* an event found elsewhere in this process: judged with the sensor's next one. 1 = taken */
void engine_tell(const SdRule* r, SdEvent* e, int act);     /* found and answered elsewhere, from any thread: written down and sent at once */
int  engine_waiting(void);                          /* how many wait */
/* ...with a text longer than an event has room for: the rules see it as the event's ScriptBlockText, and
 * what is written down of it are the places that matched (sd_script_show). `text` is copied. */
int  engine_inject_text(const SdEvent* e, const char* text);

/* scriptlook.c: what the rules are shown of a script (scripts.c gets them), and what of it is written down */
#define SD_SCRIPT_CATEGORY "ps_script"
#define SD_SCRIPT_FIELD    "ScriptBlockText"
enum { SD_SCRIPT_NONE, SD_SCRIPT_TEXT, SD_SCRIPT_RUNS };
void  sd_script_rules(const SdRuleSet* rs);         /* these are the rules now */
int   sd_script_look(const wchar_t* s, size_t n, int cut, char** runs);     /* SD_SCRIPT_*; *runs: what runs of it, as UTF-8 in one line (free it) */
int   sd_script_stops(const wchar_t* s, size_t n, int cut, char* id);       /* 1 = a rule with "respond = block" is about it; id: 64 bytes */
int   sd_script_caught(const wchar_t* s, size_t n, int cut, SdRule* r, SdEvent* e);    /* the rule r->id stopped it: its words, and the places in the script it is about */
int   sd_gate_stopped(unsigned long pid, unsigned bytes, const void* text, size_t n);     /* 1 = this script was stopped by us a moment ago, and told of (gatekeep.c) */
void  sd_gate_end(void);                            /* gatekeep.c, the removal: PowerShell does not load our part any more */
char* sd_script_lower(const char* text);            /* to be freed */
void  sd_script_show(SdEvent* e, const SdRule* r, const char* runs, const char* lower);     /* e's ScriptBlockText becomes what may be written down */

/* hidden.c: characters that draw nothing, as a place to hide a program in */
#define SD_HID_RUN  32      /* so many in a row stand in no ordinary text */
#define SD_HID_MANY 128     /* ...and so many in all, spread out, are worth a word with something that runs text */
enum { SD_HID_VARIANT = 1, SD_HID_TAG = 2, SD_HID_FILL = 4, SD_HID_JOIN = 8, SD_HID_TURN = 16 };
typedef struct { unsigned all, row, kinds; } SdHidden;    /* how many, the longest row, SD_HID_* */
void sd_hidden_in(const char* text, size_t len, SdHidden* h);
const char* sd_hidden_word(const SdHidden* h);              /* "long" / "many" / "" */
int  sd_hidden_strip(const char* in, char* out, size_t outsz);   /* without them; 0 = there were none */
int  sd_dash_plain(char* text);                                  /* "-" for each longer dash, in place; 0 = there were none */
void sd_hidden_fields(SdEvent* e, const SdHidden* h);       /* says it in an event */

/* ============================ sysmon source ============================ */
typedef void (*SdEventCb)(const SdEvent* e, void* ctx);

int  sysmon_subscribe(SdEventCb cb, void* ctx, HANDLE* out_sub);
void sysmon_unsubscribe(HANDLE sub);

/* rendered Sysmon event XML (UTF-8) -> normalized event. 1 = ok */
int  sysmon_xml_to_event(const char* xml, const char* fallback_host, SdEvent* e);

/* ============================ util ============================ */
void sd_copy(char* dst, int dstsz, const char* src);
int  sd_striequals(const char* a, const char* b);
int  sd_stristr(const char* hay, const char* needle);
int  sd_stristarts(const char* hay, const char* pre);
int  sd_striends(const char* hay, const char* suf);
void sd_now_iso8601(char* out, int out_sz);
long long sd_unix_now(void);
/* "key":"value" out of a flat JSON object (simple backslash escapes). 1 = found */
int  sd_json_str(const char* json, const char* key, char* out, int outsz);   /* a key of the top-level object; see util.c */
void sd_computer_name(char* out, int outsz);                                 /* this PC's name, as UTF-8 */

/* which machine this is, for the server's list (device.c): two hashes, either may be "" */
#define SD_DEVICE_ID_LEN 32
void sd_device_ids(char hw[SD_DEVICE_ID_LEN + 1], char os_id[SD_DEVICE_ID_LEN + 1]);
int  device_uuid_in_smbios(const unsigned char* table, unsigned len, unsigned char uuid[16]);
/* escape a UTF-8 string for use inside a JSON string literal */
void sd_json_escape(char* out, int outsz, const char* in);
/* text from somewhere else (a file's own description, a certificate) as clean UTF-8: whole characters
 * only, no control characters, cut to fit */
void sd_clean_utf8(const char* in, char* out, int outsz);
void sd_log(const char* fmt, ...);
void sd_log_to(const char* path);   /* also append log lines to this file */
const char* sd_log_path(void);      /* that file, "" = none */
char* sd_file_tail(const char* path, long maxbytes);   /* the end of a file as a string (free it), NULL = cannot read */
/* The person at the PC asks, on the PC's own page, for diagnostic information to be sent: the tray
 * signals this event, the monitoring process (which holds the PC's key) sends. Signed-in users may
 * signal it and nothing else (0x100002 = EVENT_MODIFY_STATE | SYNCHRONIZE); what a signal can cause
 * is one sending of this program's own state to its own server, at most every 20 seconds. */
#ifndef SD_DIAG_EVENT_NAME      /* a test uses a name of its own: the one below is taken where sheepdog runs */
#define SD_DIAG_EVENT_NAME "Global\\sheepdog-diag"
#endif
#define SD_DIAG_EVENT_SDDL "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x100002;;;AU)"
/* One person's own PC (the console says so: "solo"): that person does not go to the console, so
 * the PC's own page has a button "all of it is dealt with". The tray signals this event, the
 * monitoring process asks the server, and the server does it only for an organization of one
 * person (app/routes/api.py, /dealt). Nothing is deleted by it, here or there: what was found is
 * marked as looked at, and the page says for a day that this was done from this PC. */
#ifndef SD_DEALT_EVENT_NAME
#define SD_DEALT_EVENT_NAME "Global\\sheepdog-dealt"
#endif

/* ============================ run modes ============================ */
extern char g_rules_path[MAX_PATH];
extern char g_out_path[MAX_PATH];
extern char g_spool_path[MAX_PATH];  /* offline upload queue */
extern char g_status_path[MAX_PATH]; /* endpoint status shared with the tray */
extern char g_channel[256];   /* event log channel to subscribe (default: Sysmon Operational) */

int  run_console(const char* rules_path, const char* out_path);
int  run_kernel(const char* rules_path, const char* out_path);  /* source = kernel driver */
int  response_kill(unsigned long pid);                          /* kernel-mediated kill */
int  response_isolate(int on);                                  /* host isolation (src/isolate.c); 0 or negative, as isolate_set */
void response_legacy_isolate_off(void);                         /* lift an isolation an older driver still holds */
/* Host isolation is done by the agent service itself, with filters of the
 * Windows Filtering Platform (no driver). The service owns the filters: they
 * exist only while it runs, and it puts them back after a restart. */
void isolate_start(void);                                       /* the service: take ownership, re-apply the record */
void isolate_stop(void);                                        /* the service is stopping: the filters go with it */
int  isolate_set(int on);                                       /* 0, or a negative number: see isolate_error_code */
int  isolate_wanted(void);                                      /* 1 = the record says "isolate", in place or not */
int  isolate_applied(void);                                     /* 1 = this process holds the filters now */
unsigned long isolate_error_code(int rc);                       /* the Windows error behind a negative isolate_set / response_isolate */
int  run_test(const char* rules_path, const char* xml_path, const char* out_path);
int  run_tray(void);   /* system tray helper (runs in the user session) */
extern int g_tray_welcome;   /* 1 = started by the setup that has just registered this PC (tray.c) */
/* trayicon.c - the shield by the clock */
HICON   sd_trayicon_make(int size, int warn);       /* the icon: protected (check) / needs a look (!) */
HBITMAP sd_trayicon_bitmap(int size, int warn);     /* the same as a menu's picture (to DeleteObject), or NULL */
/* traymenu.c - the icon's menu (a right click), and notifications off for a while */
#define SD_QUIET_S    (4 * 3600)    /* "off" lasts this long, then they come back by themselves */
#define SD_MENU_OPEN  1
#define SD_MENU_QUIET 2
/* ---- lang.c: the words of the windows, the menu and the notifications, in three languages ---- */
#define SD_LANG_EN 0
#define SD_LANG_JA 1
#define SD_LANG_KO 2
#define SD_LANG_COUNT 3
int  sd_lang(void);                                     /* SD_LANG_*: what the person picked on the page, else the language of Windows */
void sd_lang_set(int lang);                             /* (the tests say which; -1 = look it up again) */
int  sd_lang_chosen(void);                              /* what was picked on the page; -1 = nothing */
int  sd_lang_choose(const char* code);                  /* the page's choice: "en" "ja" "ko" "auto"; 0 = kept, -1 = not one of those */
int  sd_lang_of(const char* code);                      /* "ja" -> SD_LANG_JA; -1 = not one of ours */
const char* sd_lang_code(int lang);                     /* SD_LANG_JA -> "ja" */
int  sd_lang_from_os(unsigned langid);                  /* a Windows language id -> SD_LANG_* */
int  sd_lang_words(int wide);                           /* how many sentences the table holds */
const wchar_t* sd_tw(const wchar_t* en);                /* a sentence written in English, in the person's language */
const char*    sd_t(const char* en);                    /* ...as UTF-8 (the notification of a detection) */
void sd_rule_said(const char* ja, const char* title, int solo, char* out, int n);   /* what a rule found, in the person's language */

long long sd_quiet_left(long long until, long long now);            /* seconds they stay off; 0 = they are on */
long long sd_quiet_read(void);                                      /* until when, as the person left it (HKCU); 0 = on */
void sd_quiet_write(long long until);                               /* 0 = on again */
void sd_traymenu_hhmm(long long unix_t, wchar_t* out, int n);       /* "18:30", this PC's time */
void sd_traymenu_status(int kind, int auth_rejected, wchar_t* out, int n);       /* the state in the page's own words */
void sd_traymenu_quiet(long long quiet_until, wchar_t* out, int n);              /* the item that turns them off / on */
int  sd_traymenu_show(HWND owner, int kind, int auth_rejected, long long quiet_until);   /* SD_MENU_*, 0 = nothing chosen */
int  tray_exe_gone(const char* path);   /* 1 = the tray's own exe was removed (uninstalled from another session) */
int  run_setup(const char* server, int launched);   /* registration window (asks for the code) */
int  run_setup_quiet(const char* server, const char* code);   /* same, no window */

/* ---- endpoint status (status.c) ---- */
void status_setv(const char* key, ...);        /* key, value, ..., NULL */
int  status_get(const char* key, char* out, int outsz);
void status_mark_running(const char* sensor);  /* "kernel" | "sysmon" | "none" */
void status_note_alert(const char* level);     /* called by the alert sink */

typedef enum {
    SD_ST_OK = 0,        /* protected, nothing to do */
    SD_ST_ATTENTION,     /* something suspicious that nobody has dealt with yet (status_attention) */
    SD_ST_ISOLATED,      /* cut off from the network */
    SD_ST_NOT_ENROLLED,
    SD_ST_STOPPED        /* no monitoring process is running */
} SdClientKind;

typedef struct {
    SdClientKind kind;
    char contact_name[400];
    char contact_phone[200];
    int  auth_rejected;      /* the server refuses this PC's key (removed from the console) */
    int  pending;            /* alerts are waiting in the upload queue */
    char server[512];        /* "" when not enrolled */
    long long server_ok;     /* unix time of the last successful heartbeat, 0 = never */
    long long last_high_at;  /* unix time of the last high/critical alert, 0 = never */
    /* what the console says about this PC (the heartbeat's answer): whether an important notice
     * of it is still open there. The warning stays up for as long: see status_attention */
    int  open_known;         /* the server has said (0 = it does not say: an older one, or none asked yet) */
    int  open_important;     /* ...that one is open */
    long long open_at;       /* ..."none is open" covers what this PC found up to this unix time */
    int  solo;               /* one person's own PC (the console says so): no contact, the person looks at the console */
    int  local;              /* used without registering: what is found stays here, and there is no console (solo is set too) */
    char rules_ok[40];       /* the issue of the rules the server last called the newest one, "" = it did not */
    int  ai_invite;          /* ...and that person could have the AI read what is found, but does not (the page says so) */
    char sensor[16];         /* "kernel" | "sysmon" | "none" | "" */
    char drv_ver[24];        /* the driver's own version ("1.1.0.0"), "" = it does not say */
    long long drv_dropped;   /* events the driver had to drop since it was loaded, -1 = not known */
    long long check_at;      /* unix time of the last self-check (a made-up program the driver must report), 0 = none yet */
    int  check_bad;          /* that self-check did not see what it should have */
    char notice[500];        /* a message from the contact to everyone at a PC (heartbeat), "" = none */
    long long notice_at;     /* unix time it was put up, 0 = none */
    long long diag_at;       /* unix time diagnostic information was last sent (or could not be), 0 = never asked */
    int  diag_failed;        /* that last one did not reach the server */
    long long dealt_at;      /* unix time "all of it is dealt with" was last asked of the server from this PC's page, 0 = never */
    int  dealt_n;            /* how many notices that marked, -1 = the server did not do it */
    int  share;              /* SD_SHARE_*: whether support may look at what was found here (share.c) */
    long long share_at;      /* unix time that was last asked for on this PC's page, 0 = never */
    int  share_bad;          /* ...and the server did not take it */
    int  purpose;            /* what this PC is mainly used for (purpose.c): 1 work, 2 development, 3 administration, 0 = nobody says */
    int  purpose_ask;        /* the person is to be asked, once */
    int  purpose_wish;       /* what the person asked the administrators for, 0 = nothing */
    long long purpose_at;    /* unix time it was last chosen on this PC's page, 0 = never */
    int  purpose_bad;        /* ...and the server did not take it */
    int  purpose_held;       /* an administrator chose what holds: the person here can only ask for another */
} SdClientState;
#define SD_SHARE_UNSAID 0    /* the server does not say (an older one, or it has no such thing) */
#define SD_SHARE_NO     1
#define SD_SHARE_YES    2
#define SD_SHARE_ASK    3    /* one person's own PC, and that person has not been asked yet */
int  share_to_ask(const SdClientState* st);      /* 1 = the page is to ask this person (share.c) */
#define SD_USE_WORK  1
#define SD_USE_DEV   2
#define SD_USE_ADMIN 3
int  purpose_to_ask(const SdClientState* st);    /* 1 = the page is to ask this person (purpose.c) */
const char* purpose_dev_app(void);               /* the name of a development app on this PC, "" = none seen */

void status_client_state(SdClientState* out);
/* given to sd_popup_text as the contact's name when there is no contact: one person's own PC */
#define SD_CONTACT_SOLO "@"
#define SD_CONTACT_LOCAL "@@"        /* used without registering: there is no admin page either */
/* 1 = the warning 「不審な動きを見つけました」 is to be up. What ends it is an answer at the
 * console, not time: it is up while the console holds an important notice of this PC that is
 * still open, and for anything found here that the console's "none is open" does not cover
 * yet (found after it, or not there yet). Only a server that does not say leaves the old rule:
 * for 24 hours after the last one. */
int  status_attention(const SdClientState* st, long long now);
/* 1 = enrolled, the server answered a heartbeat in the last few minutes, its
 * key is accepted and nothing is stuck in the upload queue, i.e. an alert
 * raised now reaches the console. UI text must not claim delivery otherwise. */
int  status_delivering(const SdClientState* st);
/* ---- what the monitoring process is doing right now (live.c) ---- */
#define SD_LIVE_MINUTES 30
enum { SD_LG_PROCESS, SD_LG_TAMPER, SD_LG_SETTING, SD_LG_FILE, SD_LG_LOAD, SD_LG_NET, SD_LG_OTHER, SD_LG_COUNT };
#define SD_LIVE_FEED    100                  /* the newest checked events, for the page's log */
#define SD_LIVE_NAMESZ  48
typedef struct {
    long long t;                             /* unix time (of the newest, when count > 1) */
    unsigned int count;                      /* the same thing this many times in a row */
    unsigned char group;                     /* SD_LG_* */
    unsigned char hit;                       /* a rule matched */
    unsigned char pad[2];
    char who[SD_LIVE_NAMESZ];                /* the program that did it: file name only, no folder */
    char what[SD_LIVE_NAMESZ];               /* the other program / the loaded file, when there is one */
} SdLiveItem;
typedef struct {
    unsigned int magic, size;
    long long started_at;                    /* unix time the counting began */
    long long last_event_at;                 /* unix time of the newest event, 0 = none yet */
    unsigned long long seen;                 /* events run against the rules */
    unsigned long long group[SD_LG_COUNT];   /* the same, by kind */
    unsigned int rules;                      /* rules in use */
    unsigned int minute;                     /* unix minute of the newest slot of per_min */
    unsigned int per_min[SD_LIVE_MINUTES];   /* ring: events in each of the last minutes */
    unsigned int feed_n;                     /* items ever written; the newest is feed[(feed_n - 1) % SD_LIVE_FEED] */
    unsigned int pad;
    SdLiveItem feed[SD_LIVE_FEED];
} SdLive;
int  sd_live_group(const char* category);                       /* Sigma category -> SD_LG_* */
void sd_live_note(SdLive* l, int group, long long now);
unsigned int sd_live_minute(const SdLive* l, long long now, int ago);
void sd_live_feed(SdLive* l, int group, int hit, const char* who, const char* what, long long now);
const SdLiveItem* sd_live_item(const SdLive* l, int back);      /* 0 = the newest; NULL = no such item */
void sd_base_name(const char* path, char* out, int outsz);      /* file name of a path, cut at a whole character */
void live_open(void);                                           /* the monitoring process: make the shared block */
void live_event(const SdEvent* e, int rules, int hit);          /* ...and note one checked event */
int  live_read(SdLive* out);                                    /* the page: 1 = counts are there */

/* ---- the newest detections, kept for the PC's own page (recent.c) ---- */
#define SD_RECENT_MAX 100
#define SD_ACT_NONE   0     /* recorded (and sent to the console) */
#define SD_ACT_KILLED 1     /* the rule asked for the program to be ended, and it was */
#define SD_ACT_KILL_FAILED 2
#define SD_ACT_SCRIPT 3     /* a script was kept from running, and the program that was to run it was ended (gatekeep.c) */
#define SD_ACT_SCRIPT_ONLY 4    /* ...the script was, the program goes on */
#define SD_ACT_STOPPED(a) ((a) == SD_ACT_KILLED || (a) == SD_ACT_SCRIPT || (a) == SD_ACT_SCRIPT_ONLY)
#define SD_TEST_RULE_ID "sheepdog_test_detection"   /* the rule the "test detection" button of the page sets off */
#define SD_TEST_MARK    "SHEEPDOG-TEST-DETECTION"   /* ...by starting a program with this on its command line */
typedef struct {
    long long t;
    int  act;
    char level[16], id[64], category[32];
    char ja[256], title[256];
    char author[192];       /* of the rule, when it came from somewhere else ("" = ours) */
    char image[320];        /* the program (for a driver load: the driver) */
    char parent[320];       /* what started it, when known */
    char target[400];       /* the file, the registry key or the other program */
    char ts[40];            /* the event's own time, as the console has it ("" = written by an older version) */
    char by[4];             /* "d" = started by a development app, "a" = a tool of an administrator (purpose_mark), "" = neither */
    char res;               /* what became of it at the console (sd_settled_mark): 0 = nothing known, else a small letter */
    long long got, judged;  /* ...when it arrived there, and when it was judged (0 = not said, not yet) */
} SdRecent;
/* What became of them: the console's answer to the heartbeat names the detections of this PC as they
 * stand there: arrived, being read by the AI, waiting for a person, settled - and by whose word. The
 * PC's own list shows it, so that a line does not say "Check" for ever after somebody has. Kept beside
 * status.json as the console sent it: "<letter><16 hex digits of sd_settled_key>.<arrived>.<judged> ...",
 * the times in seconds, in hex, 0 = not yet (a console of before 1.0.2.29 sends the settled ones
 * alone, without the times). The letter says how and by whom, and is the page's to read (ui/view.js,
 * stepsOf; the console: app/attention.py, way). A letter this version does not know is passed on. */
#define SD_RES_IS(c)   ((c) >= 'a' && (c) <= 'z')
#define SD_SETTLED_MAX 4096
unsigned long long sd_settled_key(const char* ts, const char* id);
void sd_settled_path(char* out, int outsz);
void sd_settled_keep(const char* text);                         /* the monitoring process: the console's answer; NULL = it says nothing (an older console) */
void sd_settled_keep_to(const char* path, const char* text);
void sd_settled_mark(SdRecent* rc, int n);                      /* the page: sets .res of each */
void sd_settled_mark_from(const char* path, SdRecent* rc, int n);
void recent_add(const SdRule* r, const SdEvent* e, int act);    /* the monitoring process */
int  recent_load(SdRecent* out, int max);                       /* the page: newest first; the count */
void recent_add_to(const char* path, const SdRule* r, const SdEvent* e, int act, long long now);
int  recent_load_from(const char* path, SdRecent* out, int max);
void recent_path(char* out, int outsz);                         /* <folder of status.json>\recent.jsonl */

/* ...and which of them the icon by the clock speaks about (recent.c; the tray shows it, tray.c).
 * A detection is said once: the same rule by the same program started by the same program is
 * not said again while it keeps happening (SD_POPUP_KEEP after it was last seen; an important
 * one after SD_POPUP_KEEP_HIGH, so that a second attack the next day is not passed over). */
#define SD_POPUP_SEEN      256
#define SD_POPUP_KEEP      (30LL * 24 * 3600)
#define SD_POPUP_KEEP_HIGH (24LL * 3600)
#define SD_POPUP_GAP       20       /* seconds between two notifications: what comes meanwhile is said together */
typedef struct { unsigned long long key; long long at; } SdPopupSeen;
typedef struct {
    int use;                            /* what the PC is mainly used for (SD_USE_*): the tray sets it before it asks */
    SdPopupSeen seen[SD_POPUP_SEEN];    /* what was said already, and when it last happened */
    long long last_t;                   /* the newest detection looked at; -1 = none yet */
    int       last_n;                   /* ...and how many of that very second */
    long long said_at;
    int       dirty;                    /* seen[] has changed since it was last kept (sd_popup_pack) */
} SdPopup;
typedef struct {
    SdRecent r;         /* the one that is said: the gravest of the new ones, the newest of those */
    int more;           /* how many other new ones there are beside it */
    int important;      /* 1 = high or critical */
    /* whatever sd_popup_pick answers, for the tray's own log: what it looked at this time */
    int fresh;          /* new detections */
    int before;         /* ...of them, said before and so not said again */
    char before_id[64]; /*    the rule of the newest of those */
    int first;          /* 1 = the first look: what was there already is not spoken about */
} SdPopupSay;
void purpose_mark(const SdEvent* e, char out[4]);               /* SdRecent.by, of a detection (purpose.c) */
void sd_popup_init(SdPopup* p);
unsigned long long sd_popup_key(const SdRecent* r);
int  sd_popup_pick(SdPopup* p, const SdRecent* rc, int n, long long now, SdPopupSay* out);     /* rc: newest first; 1 = say `out`, -1 = ask again soon */
void sd_popup_text(const SdPopupSay* s, const char* contact, int delivering,
                   char* title, int tsz, char* text, int xsz);                              /* UTF-8 */
int  sd_popup_pack(const SdPopup* p, long long now, unsigned char* out, int cap);             /* what is worth keeping; bytes */
void sd_popup_unpack(SdPopup* p, const unsigned char* in, int len, long long now);
void sd_dos_path(const char* in, char* out, int outsz);         /* \Device\HarddiskVolume3\x -> C:\x */
int  status_monitoring(void);                                   /* 1 = this process is a monitoring process with a sensor */

/* ---- what Windows itself does to protect the PC, and risky settings (posture.c) ---- */
#define SD_POSTURE_WU_DAYS 40       /* no update of Windows for longer than this deserves a look */
typedef struct {
    long long at;        /* unix time it was looked at */
    int av, fw;          /* antivirus, firewall: 1 = fine, 0 = off or out of date, -1 = not known */
    int wu_days;         /* days since an update of Windows was last installed, -1 = not known */
    int reboot;          /* an installed update waits for a restart */
    int enc;             /* the disk Windows is on: 1 = encrypted, 0 = not, 2 = encrypted but not protected now, -1 = not known */
    int rdp, smb1, uac_off, autologon, wdigest;    /* 1 = the risky setting is on */
} SdPosture;
enum { SD_PF_AV, SD_PF_FW, SD_PF_WU, SD_PF_REBOOT, SD_PF_ENC, SD_PF_RDP, SD_PF_SMB1, SD_PF_UAC, SD_PF_AUTOLOGON, SD_PF_WDIGEST, SD_PF_COUNT };
void posture_start(void);                                       /* the monitoring process: look now and every half hour */
void posture_collect(SdPosture* p);                             /* ...one look (COM must be ready on the thread) */
int  posture_findings(const SdPosture* p, unsigned char on[SD_PF_COUNT]);   /* how many points deserve a look (on may be NULL) */
int  posture_load(SdPosture* p);                                /* the page: 1 = there is an answer */
int  posture_save_to(const char* path, const SdPosture* p);
int  posture_load_from(const char* path, SdPosture* p);
void posture_path(char* out, int outsz);                        /* <folder of status.json>\posture.json */

/* ---- which programs are running, who made them, when each was first seen (apps.c) ---- */
#define SD_APPS_MAX     512      /* rows the page is given */
#define SD_APP_PATHSZ   400
#define SD_APP_NAMESZ   96
#define SD_APP_ORGSZ    128
#define SD_APP_NEW_DAYS 7        /* "first seen" is worth a mark for this long */
#define SD_APP_BY       3        /* programs remembered as having started one */
#define SD_SIG_UNKNOWN  0        /* the file could not be read */
#define SD_SIG_NONE     1        /* it carries no signature */
#define SD_SIG_OK       2        /* a signature Windows accepts: `org` made it */
#define SD_SIG_BAD      3        /* a signature Windows does not accept (broken, or from nobody it knows) */
#define SD_APPK_OTHER   0
#define SD_APPK_MS      1        /* signed by Microsoft */
#define SD_APPK_WINDOWS 2        /* ...as a part of Windows itself */
#define SD_APPK_STORE   3        /* somebody else's, come as a package (the Store's way): the package is what is signed */
typedef struct {
    long long first;             /* unix time sheepdog first saw this program on this PC, 0 = not recorded */
    long long started;           /* when the one that has been running longest started, 0 = none is running */
    unsigned int n;              /* how many are running now */
    unsigned char sig, kind;     /* SD_SIG_*, SD_APPK_* */
    unsigned char base;          /* 1 = it was there when the record began: `first` is that day, not the program's */
    unsigned char pad;
    unsigned short by[SD_APP_BY]; /* the programs that started it, the one noticed last first: a row of this list + 1, 0 = none */
    unsigned short pad2;
    char path[SD_APP_PATHSZ];    /* UTF-8 */
    char name[SD_APP_NAMESZ];    /* what the file calls itself (FileDescription), "" = nothing */
    char org[SD_APP_ORGSZ];      /* who signed it, "" unless sig is SD_SIG_OK */
} SdApp;
typedef struct {
    unsigned int magic, size;
    volatile LONG seq;           /* odd while the list is being written */
    unsigned int n;              /* rows in use */
    unsigned int cut;            /* rows that did not fit */
    unsigned int pad;
    long long at;                /* unix time the list was made */
    long long since;             /* unix time the record of "first seen" began on this PC */
    SdApp app[SD_APPS_MAX];
} SdApps;
void apps_start(void);                                          /* the monitoring process: look now and every few seconds */
void apps_saw(const char* image, const char* parent);           /* ...and note a program that was just started, and by which (any thread) */
int  apps_read(SdApps* out);                                    /* the page: 1 = the list is there */
/* a block of memory the signed-in users may read (live.c): the monitoring process makes it, the page reads it */
void* sd_shared_make(const char* name, unsigned size);          /* NULL = it could not be made (said in the log) */
int   sd_shared_read(const char* name, void* out, unsigned size);   /* 1 = copied */

int  localui_start(void);  /* login-free local status page on 127.0.0.1; >0 = its port, -1 = no port could be had */
int  localui_port(void);   /* the port it answers on, 0 = it is not answering */
void localui_stop(void);
/* what the organisation's console is told while somebody has this PC's page open there: what =
 * "state" or "net" (upload.c, the "view" command). free() the result; NULL = nothing to say */
char* localui_view_json(const char* what, int* len);
int  service_install(void);                /* register for the exe's own folder (dev) */
int  service_install_at(const char* dir);  /* register for an installed copy */
int  service_stop_wait(int timeout_ms);   /* 0 = no agent process is left */
int  kernel_sensor_ensure(void);           /* 1 = kernel sensor device available */
void run_kernel_stop(void);
const char* status_sensor(char* out, int outsz);

/* ---- install / uninstall (install.c) ---- */
#define SD_INSTALL_COPY     10   /* could not copy the program files */
#define SD_INSTALL_SERVICE  11   /* could not register the service */
#define SD_INSTALL_INSECURE 14   /* the server address is not https (and not this PC); nothing was changed */
#define SD_INSTALL_PACKAGE  13   /* files missing beside the exe; nothing was changed */
#define SD_INSTALL_NOTADMIN 12
#define SD_INSTALL_REBOOT   15   /* an earlier removal waits for a restart; nothing was changed */
#define SD_INST_DRIVER  0x1      /* out flags: kernel sensor installed and loaded */
#define SD_INST_RUNNING 0x2      /* out flags: the service reached RUNNING */
#define SD_INST_ENROLLED 0x4     /* out flags: the code was accepted in this call (set on failure too) */
typedef void (*SdProgressFn)(void* ctx, const wchar_t* msg);
int  sd_install_dir(char* out, int outsz);           /* %ProgramFiles%\sheepdog */
int  sd_registration_refused_in(const char* dir);    /* 1 = the copy in dir says the server refuses this PC's key */
int  sd_registration_refused(void);                  /* the same, for the installed copy */
int  sd_is_elevated(void);
/* enroll (when code is non-empty), copy files, install the driver, register and
 * start the service. 0 = ok; SD_ENROLL_* / SD_INSTALL_* otherwise. */
int  install_all(const char* server, const char* code, SdProgressFn cb, void* ctx, int* out_flags);
extern int g_allow_http;                          /* --allow-http: lab use only */
int  sd_package_server(char* out, int outsz);     /* address from server.txt beside the exe; 1 if present */
int  sd_package_code(char* out, int outsz);       /* registration code from enroll.txt beside the exe (a personal setup link); 1 if present */
int  uninstall_all(int* reboot);
int  sd_same_dir(const char* a, const char* b);   /* the same folder, however each was spelled */
void sd_make_data_dir(const char* dst_dir);   /* <dir>\data for SYSTEM and Administrators only (created or closed again) */
int  start_tray_installed(void);              /* the installed copy's icon, as the signed-in user; 1 = started */
int  run_uninstall(int quiet, int confirmed);
int  service_start_wait(int timeout_ms);   /* 0 = service reached RUNNING */
int  sd_sibling_exe(const char* name, char* out, int outsz);  /* 1 = exists beside this exe */
int  service_uninstall(void);
int  service_run(void);
unsigned long svc_retry_ms(unsigned long long up_ms);   /* wait before the sensor is tried again, this long after the start */

/* ---- who signed a file, and what version it says it is (verify.c) ---- */
typedef struct { char org[200]; char serial[100]; char country[8]; } SdSigner;
int  sd_file_sha256(const char* path, char hex[65]);                       /* 0 = ok */
int  sd_file_signer(const char* path, SdSigner* out, unsigned long* err);  /* 0 = a signature Windows accepts; who signed */
int  sd_same_signer(const SdSigner* a, const SdSigner* b);                 /* 1 = the same organisation */
int  sd_file_version(const char* path, unsigned v[4], char* orig, int origsz);   /* 0 = ok: ProductVersion, OriginalFilename */
/* ---- the devices on the network this PC is on, and when each was first seen (netdev.c) ---- */
#define SD_NETDEV_MAX     256      /* rows the page is given */
#define SD_NETDEV_NAMESZ  64
#define SD_NETDEV_VENDSZ  64
#define SD_NETDEV_KINDSZ  32       /* what kind of device, in Windows' own words ("Cameras", "Storage.Network") */
#define SD_NETDEV_MODELSZ 48
#define SD_NETDEV_URLSZ   128      /* the device's own page of settings */
#define SD_NETDEV_NEW_DAYS 7       /* "first seen" is worth a mark for this long */
#define SD_NETDEV_LEARN_SECS 3600  /* a network looked at for the first time: what is there in this time is what belongs there */
#define SD_ND_ROUTER 1             /* SdNetDev.flags: the way out of the network */
#define SD_ND_SELF   2             /* this PC */
#define SD_ND_BASE   4             /* there while the network was being learned: nothing to tell */
#define SD_ND_HERE   8             /* answered in the last look */
#define SD_RES_OUI   205           /* the exe's table of makers (rules\oui.bin), there only when the build had the file */
#define SD_NS_NONE    0            /* SdNetDevs.state: not looked yet */
#define SD_NS_OK      1
#define SD_NS_NO_NET  2            /* no network with a way out (not connected, or only a virtual one) */
#define SD_NS_PUBLIC  3            /* a network Windows holds for a public one: other people's devices are not asked */
typedef struct {
    unsigned char mac[6];
    unsigned char flags;           /* SD_ND_* */
    unsigned char cover;           /* which rules about unknown devices would block it (netpolicy_cover) */
    unsigned int  ip;              /* IPv4, as on the wire */
    long long first, last;         /* unix time: first seen, last seen */
    char name[SD_NETDEV_NAMESZ];   /* what it calls itself, "" = nothing found (UTF-8) */
    char vendor[SD_NETDEV_VENDSZ]; /* who made it, from the first half of its hardware address, "" = not known */
    char kind[SD_NETDEV_KINDSZ];   /* what the device says it is, as Windows heard it (UPnP, WS-Discovery), "" = it says nothing */
    char model[SD_NETDEV_MODELSZ]; /* ...and its model */
    char url[SD_NETDEV_URLSZ];     /* ...and its page of settings: only ever a web address on the device's own IP address */
} SdNetDev;
typedef struct {
    volatile LONG seq;             /* odd while the writer is at it */
    unsigned int magic, size;
    int state;                     /* SD_NS_* */
    unsigned int n;
    unsigned int gw;               /* the way out, IPv4 */
    long long at;                  /* the last look */
    long long since;               /* this network was first looked at */
    long long new_at;              /* the newest device that was told of, 0 = none yet */
    int new_blocked;               /* ...1 = the rule about unknown devices blocks it */
    char new_text[160];            /* ...as one line, for the notification */
    SdNetDev dev[SD_NETDEV_MAX];
} SdNetDevs;
void cred_start(void);                                          /* credwatch.c: which program reads the browsers' saved passwords */
void cred_read(const char* image, unsigned long pid, const char* object, long long now_ms);   /* one reading, as Windows recorded it */
void cred_tick(long long now_ms);                               /* now and then: what stayed small is told */
void sd_scripts_end(void);                                              /* the removal: the trace session ends (scripts.c) */
void cred_undo(void);                                           /* the removal: the audit entries come off again */
void netdev_start(void);                                        /* the monitoring process: look now and then */

/* ============================ the record of the last days (journal.c) ============================
 * What the sensor saw, written down on this PC and kept for a few days. Nothing of it leaves
 * the PC until the organisation's contact asks for a part of it at the console. */
#ifndef SD_JOURNAL_DAYS
#define SD_JOURNAL_DAYS 7
#endif
typedef struct {
    int scanned;            /* lines of that time looked at */
    int matched;            /* ...that had the words */
    int sent;               /* ...that are in the answer (the newest, when not all fit) */
    int cut;                /* 1 = not all that matched are in the answer */
    long long oldest;       /* unix time the record begins at; 0 = it is empty */
} SdJournalFound;
void  journal_start(void);                                      /* the monitoring process: keep the record from now on */
void  journal_event(const SdEvent* e, int matched);             /* the sensor's thread: one event, after the rules saw it */
char* journal_query(long long from, long long to, const char* needle, int max_events, int max_bytes,
                    SdJournalFound* info);                      /* a JSON array, to free(); NULL = no record is kept here */

/* ============================ files put away (vault.c) ============================
 * A program file taken from its place and kept, in a form that cannot run, until the
 * organisation's contact has it put back or deleted. `why` gets one line for the console. */
int  vault_put(const char* path, char* id, char* why, int whysz);      /* id: 17 bytes. 0 = put away */
int  vault_back(const char* id, char* why, int whysz);                 /* 0 = back where it was */
int  vault_drop(const char* id, char* why, int whysz);                 /* 0 = deleted for good */
int  vault_command(const char* args, char* why, int whysz);            /* "put <place>" | "back <id>" | "drop <id>" */
/* ...and for the person at the PC, who asks from the page (ask.c): only a file they could have
 * deleted themselves, and back only what they put away themselves */
#define SD_SID_SZ 72
int  vault_put_for(const char* path, void* token, const char* by_sid, char* id, char* why, int whysz);
int vault_back_for(const char* id, void* token, const char* by, char* why, int whysz);
int  vault_json_for(const char* sid, char* out, int cap);
const char* vault_untouchable(const char* path);                       /* why not, or NULL */

/* ============== programs that are not to start (stops.c) ==============
 * A person's own list, made from the page of the PC: a program on it is stopped the moment that
 * person starts it. It reaches no further than the person does: programs somebody else starts,
 * services, and programs started "as administrator" are left alone. Kept in <data>\stops.tsv. */
#define SD_STOPS_MAX 200
#define SD_STOPS_ORG_ROOM 50                                           /* of them, kept free for the contact's entries */
#define SD_STOP_RULE_ID "user_stop"                                    /* what the page's list of detections calls it */
#define SD_STOP_ORG_RULE_ID "org_stop"                                 /* ...when the entry is the organisation's contact's */
#define SD_STOP_ALL "S-1-1-0"                                          /* in the place of a person's SID: the contact's entry, it holds for everybody */
void stops_start(void);                                                /* the monitoring process: read the list */
void stops_saw(const SdEvent* e);
int stops_end_own(const char* sid, const wchar_t* wpath);   /* vault.c: the programs this person runs from a file, ended */                                      /* ...a program was started (the sensor's thread) */
int  stops_add(const char* sid, const char* path, char* why, int whysz);       /* 0 = on the list; running ones are stopped */
int  stops_remove(const char* sid, const char* id, char* why, int whysz);
int  stops_json_for(const char* sid, char* out, int cap);              /* this person's list, as JSON; its length */
long long stops_last_for(const char* sid, char* name, int namesz, int* org);   /* when one was last stopped, and which; *org = it was the contact's */
int  stops_json_org(const char* viewer_sid, char* out, int cap);       /* the contact's list, as this person may see it */
int  apps_by_json(const SdApps* ap, const SdApp* a, unsigned long long (*key)(const char* path), int (*show)(const char* path, void* arg), void* arg, char* out, int outsz);   /* ,"y":[...]: what started it */
int  apps_fixed(const SdApp* a);                                       /* 1 = nothing is to be done to it: Windows' own, sheepdog's, the page's browser */
char* apps_json_all(int* rows, long long* since);                      /* the console asked: every row, as a JSON list; free() it */

/* ============== devices this PC is not to talk with (netblock.c) ==============
 * A device of the PC's network, named by its hardware address: no connection to it and none
 * from it, at whichever addresses it has (Windows' own filters, held by the monitoring process:
 * they are gone when it stops). This PC's own adapters, the way out of the network, the name
 * servers and the servers that hand out addresses are never filtered. Kept in <data>\netblock.tsv. */
#define SD_NB_MAX   164                                                /* entries */
#define SD_NB_OWN   24                                                 /* of them, made by the people of this PC */
#define SD_NB_ORG   40                                                 /* ...the contact's */
#define SD_NB_AUTO  100                                                /* ...and the ones the rule about unknown devices blocks (netpolicy.c) */
#define SD_NB_ADDRS 6                                                  /* addresses filtered for one device */
#define SD_NB_JSON_MAX (96 * 1024)                                     /* the list as JSON never needs more */
void netblock_start(void);                                             /* the monitoring process: read the list, hold the filters */
void netblock_begin(const char* file);                                 /* tests: the list lives in this file */
int  netblock_add(const char* sid, const char* mac, char* why, int whysz);     /* a person of this PC; 0 = on the list */
int  netblock_remove(const char* by, const char* id, char* why, int whysz);    /* its maker, or the contact (SD_STOP_ALL) a person's */
int  netblock_sync_org(const char* macs);                              /* the contact's list as the server has it; entries that came or went */
int  netblock_sync_auto(const unsigned char (*macs)[6], int n);        /* what the rule about unknown devices blocks now: all of it; entries that came or went */
void netblock_needed(const unsigned char (*macs)[6], int n, unsigned char* out);   /* out[i] = 1: this PC needs that device, it is never filtered */
int  netblock_json_for(const char* viewer, char* out, int cap);        /* the entries as this one may see them (SD_STOP_ALL = for the server: the contact's, and the rule's while it is the contact's); its length */

/* ---- what to do about devices nobody has vouched for, and the ones somebody did (netpolicy.c) ---- */
#define SD_NP_OWN   100                                                /* devices the people of this PC allowed */
#define SD_NP_ORG   200                                                /* ...and the contact */
#define SD_NP_JSON_MAX (48 * 1024)
unsigned char netpolicy_cover(int base, int known, int asked);         /* which rules would block a device like this (a bit each) */
int  netpolicy_blocks(const unsigned char* mac, unsigned char cover);  /* 1 = the rule in force blocks it */
int  netpolicy_by_org(void);                                           /* 1 = the rule in force is the organisation's */
void netpolicy_apply(const SdNetDevs* nd);                             /* hold the devices against the rule; NULL = read them */
void netpolicy_begin(const char* file);                                /* tests: the choice lives in this file */
int  netpolicy_allow(const char* mac, char* why, int whysz);           /* a person of this PC; 0 = done */
int  netpolicy_unallow(const char* mac, char* why, int whysz);
int  netpolicy_choose(const char* rule, char* why, int whysz);
int  netpolicy_sync(const char* rule, const char* macs);               /* the organisation's word; 1 = something changed */
int  netpolicy_json(int contact, char* out, int cap);                  /* what holds; its length */

/* ============== what the person at the PC asks of the monitoring process (ask.c) ==============
 * The tray runs as the person, the monitoring process as SYSTEM: the page's two buttons ("do not
 * let it start", "put it away") go over a pipe. Whoever is at the other end is asked for nothing
 * but who they are, and gets done only what they could have done themselves. */
void ask_start(void);                                                  /* the monitoring process: listen */
void ask_stop(void);
void stops_begin(const char* file);                                    /* tests: the list lives in this file */
int  sd_ask(const char* request, char* out, int cap);                  /* the tray: ask; the answer's length, -1 = nobody answers */
/* autoruns.c - what starts by itself on this PC (Run values, Startup folders, scheduled tasks,
 * services; not Windows' own), and switching one entry off or on again the way Windows does. */
char* autoruns_json(int* n);                                           /* a JSON array, to free(); NULL = out of memory */
int  autoruns_switch(const char* id, int on, char* why, int whysz);    /* 0 = done */
typedef struct {
    const char* kind;            /* run / once / startup / task / service */
    char program[SD_APP_PATHSZ];
    char name[400];              /* of the entry; a service's display name after it */
    char org[SD_APP_ORGSZ];      /* who signed the program */
    int  sig, org_kind;          /* SD_SIG_*, SD_APPK_* */
    int  enabled;                /* 0 = it was switched off */
    char command[2100];          /* what is started, as it is written there */
} SdStartItem;
int  autoruns_each(void (*fn)(const SdStartItem* it, void* arg), void* arg);   /* ...for a part of this process (progseen.c); how many */
int  netdev_read(SdNetDevs* out);                               /* the page: 1 = a monitoring process is there */
int  sd_oui_lookup(const unsigned char* tab, unsigned len, const unsigned char* mac, char* out, int outsz);   /* 1 = found */

/* For showing, not for trusting (apps.c): who made a file as far as this PC can tell by itself, without
 * asking the network. Also takes the signature Windows keeps for its own files in a catalog. */
typedef struct { void* cat[2]; int tried; } SdTrust;           /* kept between calls by one thread; zero it first */
int  sd_file_trust(SdTrust* t, const wchar_t* path, char* org, int orgsz, int* kind);   /* SD_SIG_*; kind = SD_APPK_* */
void sd_trust_close(SdTrust* t);
/* who.c - the programs a detection names, and who made them: added before it is written down and sent */
extern volatile LONG g_who_live;                                       /* 1 = the events are of this PC, now (run_kernel) */
void sd_who_enrich(SdEvent* e);
int  sd_who_image(unsigned long pid, char* out, int outsz);     /* the place of the program a running process was started from; 0 = it cannot be told */
/* ...and the whole command of the process a detection is about, where the sensor handed over only its beginning
 * (the driver: SD_STR_MAX letters). Only for a detection, read while the process still runs, at most SD_WHOLE_MAX
 * bytes: Windows itself takes no command longer than 32,767 letters. On the thread the detections are made on. */
#define SD_WHOLE_MAX 32768
#define SD_WHOLE_FROM 511                                              /* an event's command this long may be a beginning only (sheepdog_sensor.h SD_STR_MAX - 1) */
int  sd_whole_read(const SdEvent* e);                                 /* 1 = more of this event's command is held than the event has */
const char* sd_whole_text(const SdEvent* e);                          /* what is held for `e`, for the rules to look at; NULL = nothing */
void sd_whole_show(const SdEvent* e);                                 /* what is held goes out with `e` (the event, or a copy of it); NULL = with nothing any more */
const char* sd_whole_of(const SdEvent* e, int field, int* cut);       /* the longer text of that field of `e`, or NULL; *cut = 1: it did not fit either */
int  sd_who_place(const char* image, const char* windir, char* out, int outsz);   /* "\\??\\C:\\.." / "\\SystemRoot\\.." as "C:\\.."; 0 = not a place on a disk */
void sd_who_word(int sig, int kind, const char* org, char* out, int outsz);
void sd_who_signer(const char* place, char* out, int outsz);
/* ksource.c - what started process `pid`, off the sensor's own table (also for one that has ended): its number
 * and its program's place. 0 = it cannot be told, or is not to be believed (a claimed parent, a number given out again). */
int  sd_proc_parent(unsigned long pid, unsigned long* ppid, char* image, int imagesz);

/* icons.c - the programs' pictures for the organisation's contact: wanted by the monitoring process, taken by a tray */
#define SD_ICON_B64_MAX 24000                                          /* an .ico of 64 dots a side, as base64 */
void icons_start(void);                                                /* the monitoring process */
int  icons_take(const char* path, char* out, int cap);                 /* 1 = there ("" = the file has none); 0 = wanted from now on */
int  icons_wanted(char* out, int cap);
int  icons_put(const char* path, const char* b64);
void icons_reset(void);
void icons_feed_start(void);                                           /* the tray */
int  icons_feed_once(void);
unsigned long long sd_icon_key(const char* path);

/* capuse.c - which programs use the camera or the microphone, as Windows says while they do; screens.c - which capture the screen */
#define SD_USED_CAMERA 1
#define SD_USED_MIC    2
#define SD_USED_SCREEN 4
int  capuse_of(const char* path, long long now, long long* at);        /* what this program used in the last 30 days (SD_USED_*), and when last */
void capuse_feed_start(void);                                          /* the tray */
int  capuse_on(void);                                                  /* is it looked at on this PC (after the part has started) */
void capuse_saw(const char* path, int kind, long long now);            /* this program uses it now */
void sd_screens_end(void);                                             /* the removal: the trace session ends (screens.c) */
int  sd_base64(const unsigned char* in, int len, char* out, int cap);
int  sd_icon_b64_ok(const char* s);

/* fileicon.c - the picture Windows shows for a file, as an .ico (to free(); NULL = none). For the tray's page. */
unsigned char* sd_file_icon(const char* path_utf8, int* len);
void sd_file_description(const wchar_t* path, char* out, int outsz);       /* UTF-8, "" = none */
void sd_file_names(const wchar_t* path, char* product, int psz, char* names, int nsz);   /* all it says of itself, " | " between; product = company and product alone */
int  sd_version_parse(const char* s, unsigned v[4]);                       /* "1.0.2" -> 1,0,2,0; 1 = ok */
int  sd_version_cmp(const unsigned a[4], const unsigned b[4]);            /* <0, 0, >0 */

/* ---- keeping itself and its rules up to date (update.c) ---- */
typedef struct {
    char version[32];       /* what the server offers */
    char sha256[65];
    unsigned long size;
} SdOffer;
#define SD_UPD_OK          0
#define SD_UPD_NOT_NEWER   1    /* the offer is not newer than what is here */
#define SD_UPD_HASH        2    /* the file is not the one the server described */
#define SD_UPD_SIGNATURE   3    /* no signature Windows accepts */
#define SD_UPD_PUBLISHER   4    /* signed by somebody else than this program */
#define SD_UPD_VERSION     5    /* the signed file says another version, or is another kind of file */
#define SD_UPD_CONTENT     6    /* a rules pack with no usable rules in it */
#define SD_UPD_DOWNLOAD    7
#define SD_UPD_INSTALL     8    /* the installer ran and this is still the old version */
#define SD_UPD_UNSIGNED    9    /* this build is not signed: it never updates itself */
const char* sd_upd_word(int why);                                           /* the word the server is told */
int  update_check_installer(const char* path, const SdOffer* o, const SdSigner* own, const char* my_version);
int  update_check_rules(const char* pack, const SdOffer* o, const SdSigner* own, const char* my_rules_version,
                        const char* out_rules_path);                         /* SD_UPD_OK: the rules are written to out_rules_path */
int  update_checkfile(const char* path);                                    /* `sheepdog checkfile`: prints; 0 = would be taken */
void update_start(void);                                                    /* the service, once, before the first heartbeat */
void update_on_heartbeat(const char* resp, const char* server, const char* key);
const char* update_error_word(void);                                        /* "" or what went wrong last, for the heartbeat */
int  http_download(const char* url, const char* bearer, const char* path, unsigned long max_bytes, long* out_status);
int  sd_rules_keep_installed(const char* packaged, const char* installed);   /* install.c */
typedef struct { unsigned long volume, index_high, index_low; } SdFileId;    /* which file on the disk, whatever its name */
int  sd_file_id(const char* path, SdFileId* out);                            /* tray.c: 1 = ok */
int  tray_exe_replaced(const char* path, const SdFileId* started_as);        /* tray.c: 1 = another file is at that path now */

/* pagewin.c: the window the page is shown in (Microsoft Edge's app window) */
#define SD_PAGE_W 1000   /* the size the page opens at; smaller when the screen is */
#define SD_PAGE_H 720
#define SD_PAGE_W_WIDE    1160  /* ...and a little wider on a large screen */
#define SD_PAGE_WIDE_FROM 1600  /* "large": the screen's free part is at least this wide (in the units this process sees) */
#define SD_PAGE_W_LARGE   1530  /* ...and on a very large one (2560 across and more, not scaled up) wider and higher: */
#define SD_PAGE_H_LARGE   840   /*    the home page then shows its tiles without scrolling */
#define SD_PAGE_LARGE_FROM   2400   /* "very large": the free part is at least this wide ... */
#define SD_PAGE_LARGE_FROM_H 1000   /* ... and this high */
HWND sd_pagewin_find(const wchar_t* edge);                           /* the page's window, or NULL */
void sd_pagewin_front(HWND w);                                       /* in front, out of the taskbar */
void sd_pagewin_rect(const RECT* work, int w, int h, RECT* out);     /* where it goes on a screen's free part */
void sd_pagewin_size(const RECT* work, int* w, int* h);              /* the page's size for that screen: one of two */
void sd_pagewin_size_at(POINT at, int* w, int* h);                   /* ...for the screen `at` is on */
void sd_pagewin_place(HWND w, POINT at);                             /* the page's size, mid-screen where `at` is */
void sd_pagewin_watch(const wchar_t* edge, POINT at);                /* give the window its size as soon as it is made (before it is shown) */
void sd_pagewin_unwatch(void);
int  sd_pagewin_placed(HWND w);                                      /* 1: it has its size from the watch */
void run_kernel_reload(void);                                               /* read the rules file again (new rules arrived) */

/* ============================ the parts of the agent (modules.c) ============================
 * The agent is a small core and a list of parts. The core is what carries things: the sensor's
 * events and the rules (detect.c), the management server's commands and its answer to the
 * heartbeat (upload.c), what the page of the PC asks for (ask.c), and the start of the
 * monitoring (status.c). A part - the record of the last days, the list of running programs,
 * programs that are not to start, files put away, ... - says in one SdModule what it wants to
 * hear of, and modules.c lists the parts. The core never names a part: it goes through the list.
 * So a new part is a new file and one line in modules.c.
 *
 * Every hook may be NULL. They run in the monitoring process, except where a part's own file
 * says otherwise. */
typedef struct {                /* what came of an event before the parts hear of it */
    int rules;                  /* how many rules it was held against */
    int matched;                /* 1 = at least one of them matched */
    int shown;                  /* 1 = ...and at least one of those may be spoken of at this PC (SdRule.priv) */
    int inside;                 /* 1 = found by a part of this process (engine_inject), not seen by the sensor */
} SdJudged;

typedef struct {                /* one kind of command of the management server */
    const char* kind;           /* "kill", "apps", ... as the server names it */
    int (*run)(const char* id, const char* args, char* detail, int dsz);   /* 0 = done; `detail` is what the server is told */
    int log_args;               /* 1 = what it was asked with may stand in the log (no words looked for, no names of files) */
} SdCommandKind;

#define SD_ASK_DO   0           /* "<verb> <what>": `out` gets why (one line), 0 = done; written to the log (the verb, never the what) */
#define SD_ASK_SAY  1           /* "<verb>": the part writes the whole line of the answer; asked often, not written to the log */
#define SD_ASK_TAKE 2           /* "<verb> <what>": as SD_ASK_SAY */
typedef struct {                /* who asks, from the page of the PC */
    const char* what;           /* the request after its verb ("" for SD_ASK_SAY) */
    void*       token;          /* their token: to see who they are and what they may do, never to act as them */
    const char* sid;
} SdAsk;
typedef struct {
    const char* verb;
    int how;                    /* SD_ASK_* */
    int (*run)(const SdAsk* a, char* out, int cap);
} SdAskVerb;

typedef struct SdModule {
    const char* name;
    void (*start)(void);                                            /* the monitoring begins */
    void (*on_event)(const SdEvent* e, const SdJudged* j);          /* every event, after the rules saw it (the sensor's thread) */
    void (*on_alert)(const SdRule* r, const SdEvent* e, int act);   /* a rule matched and it is to be written down (act: SD_ACT_*) */
    void (*on_heartbeat)(const char* answer, const char* server, const char* key);   /* the server answered a heartbeat */
    const SdCommandKind* commands;                                  /* ends with a kind of NULL */
    const SdAskVerb* asks;                                          /* ends with a verb of NULL */
    int  (*ask_list)(const char* sid, char* out, int cap);          /* its piece of the answer to "list": "key":value[,...]; the length */
    void (*stop)(void);                                             /* the service is stopping: what would stay in Windows without it is put right (a second or so) */
    void (*on_rules)(const SdRuleSet* rs);                          /* these are the rules from now on (the sensor's thread): what is wanted of them is copied */
} SdModule;      /* (many parts fill it in by order: new hooks go at the end) */

const SdModule* const* sd_modules(int* n);                          /* the list, in the order the hooks are called */
void sd_modules_start(void);
void sd_modules_stop(void);
void sd_modules_rules(const SdRuleSet* rs);
void sd_modules_event(const SdEvent* e, const SdJudged* j);
void sd_modules_alert(const SdRule* r, const SdEvent* e, int act);
void sd_modules_heartbeat(const char* answer, const char* server, const char* key);
const SdCommandKind* sd_modules_command(const char* kind);          /* who answers this kind of command, or NULL */
const SdAskVerb* sd_modules_ask(const char* request, const char** what);   /* who answers this request, or NULL */
int  sd_modules_ask_list(const char* sid, char* out, int cap);      /* every part's piece, with commas between; the length */
/* a part's answer to a command, sent to the server as that command's data (upload.c).
 * 0 = it was sent and *status is what the server said (200 = it has it) */
int  uploader_command_data(const char* id, const char* body, long* status);
int  response_pid_running(unsigned long pid);                       /* 1 = a process with this id is running now */
void response_kill_text(int rc, int still_running, char* out, size_t out_sz);   /* how a kill ended, for the server */

#endif /* SHEEPDOG_H */
