/* Compact rule loader.
 *
 * Format (ini-like). One [rule] block = AND of its match lines. OR = separate blocks.
 *
 *   [rule]
 *   title    = Encoded PowerShell
 *   id       = proc_powershell_encoded
 *   level    = high
 *   category = process_creation
 *   match    = Image|endswith \powershell.exe
 *   match    = CommandLine|contains -enc
 *
 * match line: "<Field>[|contains|startswith|endswith] <value...>"
 * default op = equals; all matching is case-insensitive (ASCII fold).
 */
#define _CRT_SECURE_NO_WARNINGS
#include "sheepdog.h"
#include <string.h>

char g_rules_version[32];   /* set by the monitoring loop when it has loaded its rules */

static SdOp parse_op(const char* mod) {
    if (_stricmp(mod, "contains") == 0)   return SD_OP_CONTAINS;
    if (_stricmp(mod, "startswith") == 0) return SD_OP_STARTSWITH;
    if (_stricmp(mod, "endswith") == 0)   return SD_OP_ENDSWITH;
    return SD_OP_EQUALS;
}

/* strip one layer of surrounding double-quotes (lets a value keep leading/
 * trailing spaces, e.g.  match = CommandLine|contains " group ") */
static char* unquote(char* v) {
    size_t n = strlen(v);
    if (n >= 2 && v[0] == '"' && v[n - 1] == '"') { v[n - 1] = 0; return v + 1; }
    return v;
}

/* append an OR/AND value to a condition; returns 0 if full (the condition, or the set's pool).
 * The value is kept in lower case: matching ignores case (ASCII), and the monitoring loop
 * compares against the event's value folded the same way. */
static int cond_add_value(SdRuleSet* rs, SdCond* c, const char* v, int all) {
    size_t n = strlen(v), i;
    char* d;
    if (c->val_count >= SD_MAX_VALS) return 0;
    if (n >= SD_MAX_RULEVAL || rs->pool_used + n + 1 > sizeof rs->pool) return 0;
    d = rs->pool + rs->pool_used;
    for (i = 0; i < n; i++) d[i] = (v[i] >= 'A' && v[i] <= 'Z') ? (char)(v[i] + 32) : v[i];
    d[n] = 0;
    rs->pool_used += (unsigned)n + 1;
    c->values[c->val_count] = d;
    c->vlen[c->val_count] = (unsigned short)n;
    c->val_count++;
    if (all) c->val_all = 1;
    return 1;
}

/* The number of a name on a short list of the set (field names, categories), added when new.
 * -1 = the list is full: the rule still works, by the slow way. */
static int name_id(char* list, int width, int max, int* count, const char* name) {
    int i;
    for (i = 0; i < *count; i++) if (_stricmp(list + (size_t)i * width, name) == 0) return i;
    if (*count >= max || strlen(name) >= (size_t)width) return -1;
    sd_copy(list + (size_t)(*count) * width, width, name);
    return (*count)++;
}

/* A rule that cannot be read exactly as written is left out, never loaded in
 * part: a rule that lost a condition, or whose value was cut short, matches
 * more than its author meant - and a rule may carry "respond = kill".
 * `cur` is always the last rule of the set, so leaving it out is one step back. */
static int rule_close(SdRuleSet* rs, SdRule* cur, int bad, int positive, int start_line) {
    if (!cur) return 0;
    if (!bad && !cur->id[0]) { sd_log("rules: the rule that starts on line %d has no id", start_line); bad = 1; }
    if (!bad && cur->priv && cur->respond[0]) {     /* a program that is ended is seen to be, at this PC */
        sd_log("rules: '%s' is private and must not end a program (line %d)", cur->id, start_line); bad = 1;
    }
    if (!bad && !positive)   { sd_log("rules: '%s' has no match line (line %d)", cur->id, start_line); bad = 1; }
    if (!bad) {
        cur->cat_id = !cur->category[0] ? -1
                    : name_id(rs->cats[0], (int)sizeof rs->cats[0], SD_RULE_CATS, &rs->cat_count, cur->category);
        if (cur->category[0] && cur->cat_id < 0) cur->cat_id = -2;
        return 0;
    }
    sd_log("rules: left out the rule '%s' (starts on line %d)",
           cur->id[0] ? cur->id : cur->title[0] ? cur->title : "?", start_line);
    rs->rule_count--;
    return 1;
}

/* The "# rules-version:" of a rules file, without reading its rules. 1 = it says one. */
int rules_peek_version(const char* path, char* out, int outsz) {
    FILE* f = fopen(path, "rb");
    char line[512];
    int n = 0, found = 0;
    if (outsz > 0) out[0] = 0;
    if (!f) return 0;
    while (!found && n++ < 40 && fgets(line, sizeof line, f)) {
        char* s = line;
        size_t L;
        if (n == 1 && (unsigned char)s[0] == 0xEF && (unsigned char)s[1] == 0xBB && (unsigned char)s[2] == 0xBF) s += 3;
        while (*s == ' ' || *s == '\t') s++;
        if (_strnicmp(s, "# rules-version:", 16) != 0) continue;
        s += 16;
        while (*s == ' ' || *s == '\t') s++;
        L = strlen(s);
        while (L > 0 && (s[L-1] == '\r' || s[L-1] == '\n' || s[L-1] == ' ' || s[L-1] == '\t')) s[--L] = 0;
        sd_copy(out, outsz, s);
        found = 1;
    }
    fclose(f);
    return found;
}

/* Returns the number of rules in use, or -1 when the file cannot be opened or
 * holds no usable rule: an agent with nothing to look for must not report
 * itself as running. */
int rules_load(const char* path, SdRuleSet* rs) {
    FILE* f;
    char line[4096];
    SdRule* cur = NULL;
    SdCond* curcond = NULL;
    int ln = 0, start = 0, bad = 0, positive = 0, left_out = 0, full = 0, skip = 0;
    rs->rule_count = 0;
    rs->version[0] = 0;
    rs->field_count = 0;
    rs->cat_count = 0;
    rs->pool_used = 0;

    f = fopen(path, "rb");
    if (!f) { sd_log("rules: cannot open %s", path); return -1; }

    while (fgets(line, sizeof line, f)) {
        char* s = line;
        char* eq;
        char* key;
        char* val;
        char* ke;
        size_t L;

        ln++;
        L = strlen(s);
        if (L == sizeof line - 1 && s[L-1] != '\n' && !feof(f)) {
            /* longer than the buffer: the rest would be read as a line of its own */
            int ch;
            while ((ch = fgetc(f)) != EOF && ch != '\n') { }
            sd_log("rules: line %d is too long", ln);
            bad = 1;
            continue;
        }
        if (ln == 1 && (unsigned char)s[0] == 0xEF && (unsigned char)s[1] == 0xBB && (unsigned char)s[2] == 0xBF)
            s += 3;   /* an editor's byte-order mark would hide the first [rule] */
        while (*s == ' ' || *s == '\t') s++;
        L = strlen(s);
        while (L > 0 && (s[L-1] == '\n' || s[L-1] == '\r' || s[L-1] == ' ' || s[L-1] == '\t')) s[--L] = 0;
        if (_strnicmp(s, "# rules-version:", 16) == 0) {       /* which issue of the rules this file is */
            const char* v = s + 16;
            while (*v == ' ' || *v == '\t') v++;
            sd_copy(rs->version, sizeof rs->version, v);
            continue;
        }
        if (*s == 0 || *s == '#' || *s == ';') continue;

        if (*s == '[') {
            left_out += rule_close(rs, cur, bad, positive, start);
            if (_stricmp(s, "[rule]") != 0) {
                /* "[rules]", "[rule" ...: the rule before it ends here, and the lines
                 * up to the next [rule] are not a rule */
                sd_log("rules: line %d: '%s' is not [rule]; the lines up to the next [rule] are not in use", ln, s);
                cur = NULL; curcond = NULL; bad = 0; positive = 0; skip = 1;
                left_out++;
                continue;
            }
            skip = 0;
            cur = NULL; curcond = NULL; bad = 0; positive = 0; start = ln;
            if (rs->rule_count >= SD_MAX_RULES) {
                if (!full) sd_log("rules: too many (max %d); the rules from line %d on are not in use", SD_MAX_RULES, ln);
                full = 1;
                left_out++;
                continue;
            }
            cur = &rs->rules[rs->rule_count++];
            memset(cur, 0, sizeof *cur);
            continue;
        }
        if (full || skip) continue;
        if (!cur) { sd_log("rules: line %d is not inside a rule", ln); continue; }

        eq = strchr(s, '=');
        if (!eq) { sd_log("rules: line %d has no '='", ln); bad = 1; continue; }
        *eq = 0;
        key = s;
        val = eq + 1;
        while (*val == ' ' || *val == '\t') val++;
        ke = key + strlen(key);
        while (ke > key && (ke[-1] == ' ' || ke[-1] == '\t')) *--ke = 0;

        if      (_stricmp(key, "title") == 0)    sd_copy(cur->title, sizeof cur->title, val);
        else if (_stricmp(key, "id") == 0) {
            if (strlen(val) >= sizeof cur->id) { sd_log("rules: line %d: the id is too long", ln); bad = 1; }
            sd_copy(cur->id, sizeof cur->id, val);
        }
        else if (_stricmp(key, "level") == 0)    sd_copy(cur->level, sizeof cur->level, val);
        else if (_stricmp(key, "category") == 0) sd_copy(cur->category, sizeof cur->category, val);
        else if (_stricmp(key, "respond") == 0)  sd_copy(cur->respond, sizeof cur->respond, val);
        else if (_stricmp(key, "respond_pid_field") == 0)
            sd_copy(cur->respond_pid_field, sizeof cur->respond_pid_field, val);
        else if (_stricmp(key, "ja") == 0)       sd_copy(cur->ja, sizeof cur->ja, val);   /* for the PC's own page */
        else if (_stricmp(key, "do") == 0) {
            /* what the organisation's contact should do: the console reads it, the agent does not */
        }
        else if (_stricmp(key, "private") == 0) {
            /* anything but a plain yes is not guessed at: a rule that was meant to be private must not speak */
            if (_stricmp(val, "yes") != 0) { sd_log("rules: line %d: 'private' is 'yes' or not there", ln); bad = 1; }
            else cur->priv = 1;
        }
        else if (_stricmp(key, "author") == 0)   sd_copy(cur->author, sizeof cur->author, val);  /* goes out with a match */
        else if (_stricmp(key, "source") == 0 || _stricmp(key, "license") == 0) {
            /* where a rule from somewhere else came from and under which licence: they stay in
             * the file with the rule, and the console lists them; the agent does not use them */
        }
        else if (_stricmp(key, "match") == 0 || _stricmp(key, "matchnot") == 0) {
            int negate = _stricmp(key, "matchnot") == 0;
            char* sp;
            char* fieldspec;
            char* value;
            char* bar;
            SdOp op = SD_OP_EQUALS;
            SdCond* c;
            curcond = NULL;
            if (cur->cond_count >= SD_MAX_CONDS) { sd_log("rules: line %d: too many conditions (max %d)", ln, SD_MAX_CONDS); bad = 1; continue; }
            sp = strchr(val, ' ');
            if (!sp) { sd_log("rules: line %d: bad match line (no value): %s", ln, val); bad = 1; continue; }
            *sp = 0;
            fieldspec = val;
            value = sp + 1;
            while (*value == ' ') value++;
            bar = strchr(fieldspec, '|');
            if (bar) {
                *bar = 0;
                op = parse_op(bar + 1);
                if (op == SD_OP_EQUALS && _stricmp(bar + 1, "equals") != 0) {
                    sd_log("rules: line %d: unknown way to compare '%s'", ln, bar + 1);
                    bad = 1;
                    continue;
                }
            }
            value = unquote(value);
            c = &cur->conds[cur->cond_count++];
            if (!fieldspec[0] || strlen(fieldspec) >= sizeof c->field || !value[0] || strlen(value) >= SD_MAX_RULEVAL) {
                sd_log("rules: line %d: the field or the value is empty or too long", ln);
                bad = 1;
            }
            sd_copy(c->field, sizeof c->field, fieldspec);
            c->op = op;
            c->val_count = 0;
            c->val_all = 0;
            c->negate = negate;
            c->field_id = name_id(rs->fields[0], (int)sizeof rs->fields[0], SD_RULE_FIELDS, &rs->field_count, fieldspec);
            if (!bad && !cond_add_value(rs, c, value, 0)) {
                sd_log("rules: line %d: no room left for the values of the rules (%u bytes)", ln, (unsigned)sizeof rs->pool);
                bad = 1;
            }
            curcond = c;
            if (!negate) positive = 1;
        }
        /* 'or ='/'and =' add values to the preceding match's condition */
        else if (_stricmp(key, "or") == 0 || _stricmp(key, "and") == 0) {
            char* value = unquote(val);
            if (!curcond) { sd_log("rules: line %d: '%s' with no match above it", ln, key); bad = 1; continue; }
            if (!value[0] || strlen(value) >= SD_MAX_RULEVAL) {
                sd_log("rules: line %d: the value is empty or too long", ln);
                bad = 1;
                continue;
            }
            if (!cond_add_value(rs, curcond, value, _stricmp(key, "and") == 0)) {
                sd_log("rules: line %d: too many values in one condition (max %d), or no room left for values", ln, SD_MAX_VALS);
                bad = 1;
            }
        }
        else { sd_log("rules: line %d: unknown key '%s'", ln, key); bad = 1; }
    }
    if (ferror(f)) {
        /* read only in part: what was read is not the rule set that was shipped */
        sd_log("rules: reading %s failed after line %d", path, ln);
        fclose(f);
        rs->rule_count = 0;
        return -1;
    }
    fclose(f);
    left_out += rule_close(rs, cur, bad, positive, start);
    if (left_out) sd_log("rules: %d rule(s) in %s are not in use (see the lines above)", left_out, path);
    if (rs->rule_count == 0) { sd_log("rules: no usable rule in %s", path); return -1; }
    return rs->rule_count;
}
