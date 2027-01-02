/* modules.c - the parts of the agent, and the only place that names them all.
 *
 * What a part is, and what the hooks mean, is in sheepdog.h (SdModule). The order of this list
 * is the order the hooks are called in, and three things lean on it:
 *   - an event goes to the counts of the page first, then into the record of the last days,
 *     then to the list of programs, then to "is this one not to start" (live, journal, apps, stops)
 *   - a detection is queued for the server before it is put on the PC's own list (upload, recent)
 *   - the answer to the page's "list" names a person's programs before the files put away
 *     (stops, vault): ui\view.js and localui.c read it that way
 * A new part goes at the end unless it has a reason to be earlier. */
#define _CRT_SECURE_NO_WARNINGS
#include "sheepdog.h"
#include <string.h>

extern const SdModule sd_mod_upload, sd_mod_live, sd_mod_posture, sd_mod_journal, sd_mod_apps, sd_mod_netdev,
                      sd_mod_stops, sd_mod_icons, sd_mod_vault, sd_mod_autoruns, sd_mod_response, sd_mod_recent,
                      sd_mod_update, sd_mod_page, sd_mod_netblock, sd_mod_netpolicy, sd_mod_credwatch, sd_mod_capuse, sd_mod_screens, sd_mod_progseen, sd_mod_share, sd_mod_purpose, sd_mod_hidden, sd_mod_scripts, sd_mod_gate, sd_mod_manyfiles;

static const SdModule* const MODULES[] = {
    &sd_mod_upload,     /* detections go to the management server */
    &sd_mod_live,       /* the counts and the last lines the page of the PC shows */
    &sd_mod_posture,    /* what Windows itself does to protect the PC */
    &sd_mod_journal,    /* the record of the last days, on this PC only */
    &sd_mod_apps,       /* which programs are running, and who made them */
    &sd_mod_netdev,     /* which devices are on the network the PC is on */
    &sd_mod_stops,      /* programs that are not to start */
    &sd_mod_icons,      /* the programs' pictures, for the contact's page */
    &sd_mod_vault,      /* files put away */
    &sd_mod_autoruns,   /* what starts by itself */
    &sd_mod_response,   /* a program ended, the PC cut off from the network: on the contact's word */
    &sd_mod_recent,     /* the PC's own list of the newest detections */
    &sd_mod_update,     /* a newer sheepdog, newer rules */
    &sd_mod_page,       /* what the contact's page is told while it is open */
    &sd_mod_netblock,   /* devices of the network this PC is not to talk with */
    &sd_mod_netpolicy,  /* ...and what to do about the ones nobody has vouched for */
    &sd_mod_credwatch,  /* which program reads the browsers' saved passwords */
    &sd_mod_capuse,     /* which program uses the camera or the microphone */
    &sd_mod_screens,    /* ...and which captures the screen (after capuse: it asks whether that is looked at) */
    &sd_mod_progseen,   /* every program, once, with who signed it and what it calls itself */
    &sd_mod_share,      /* whether support may look at what was found here */
    &sd_mod_purpose,    /* what this PC is mainly used for */
    &sd_mod_hidden,     /* text that cannot be seen, in files that run */
    &sd_mod_scripts,    /* the scripts Windows shows the antivirus just before they run */
    &sd_mod_gate,       /* ...and the answer to them, while the program waits */
    &sd_mod_manyfiles,  /* many documents renamed or replaced by one program */
};
#define N_MODULES ((int)(sizeof MODULES / sizeof MODULES[0]))

const SdModule* const* sd_modules(int* n) { if (n) *n = N_MODULES; return MODULES; }

void sd_modules_start(void) {
    int i;
    for (i = 0; i < N_MODULES; i++) if (MODULES[i]->start) MODULES[i]->start();
}

void sd_modules_stop(void) {
    int i;
    for (i = 0; i < N_MODULES; i++) if (MODULES[i]->stop) MODULES[i]->stop();
}

void sd_modules_rules(const SdRuleSet* rs) {
    int i;
    for (i = 0; i < N_MODULES; i++) if (MODULES[i]->on_rules) MODULES[i]->on_rules(rs);
}

void sd_modules_event(const SdEvent* e, const SdJudged* j) {
    int i;
    for (i = 0; i < N_MODULES; i++) if (MODULES[i]->on_event) MODULES[i]->on_event(e, j);
}

void sd_modules_alert(const SdRule* r, const SdEvent* e, int act) {
    int i;
    for (i = 0; i < N_MODULES; i++) if (MODULES[i]->on_alert) MODULES[i]->on_alert(r, e, act);
}

void sd_modules_heartbeat(const char* answer, const char* server, const char* key) {
    int i;
    for (i = 0; i < N_MODULES; i++) if (MODULES[i]->on_heartbeat) MODULES[i]->on_heartbeat(answer, server, key);
}

const SdCommandKind* sd_modules_command(const char* kind) {
    int i;
    for (i = 0; i < N_MODULES; i++) {
        const SdCommandKind* c = MODULES[i]->commands;
        for (; c && c->kind; c++) if (_stricmp(c->kind, kind) == 0) return c;
    }
    return NULL;
}

/* "stop C:\x\y.exe" is the verb "stop" with that place; "list" a verb that stands alone. A verb
 * that wants something is not answered without it, and one that stands alone not with it. */
const SdAskVerb* sd_modules_ask(const char* request, const char** what) {
    int i;
    for (i = 0; i < N_MODULES; i++) {
        const SdAskVerb* v = MODULES[i]->asks;
        for (; v && v->verb; v++) {
            size_t n = strlen(v->verb);
            if (strncmp(request, v->verb, n) != 0) continue;
            if (v->how == SD_ASK_SAY) { if (request[n] == 0) { *what = request + n; return v; } }
            else if (request[n] == ' ') { *what = request + n + 1; return v; }
        }
    }
    return NULL;
}

int sd_modules_ask_list(const char* sid, char* out, int cap) {
    int i, len = 0;
    out[0] = 0;
    for (i = 0; i < N_MODULES; i++) {
        if (!MODULES[i]->ask_list || cap - len < 8) continue;
        if (len) out[len++] = ',';
        len += MODULES[i]->ask_list(sid, out + len, cap - len);
    }
    out[len] = 0;
    return len;
}
