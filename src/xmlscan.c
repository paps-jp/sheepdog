/* Minimal, allocation-light scanner for rendered Sysmon event XML (UTF-8).
 * Not a general XML parser: it targets the fixed Sysmon schema shape:
 *   <Event><System>...<EventID>N</EventID>...<TimeCreated SystemTime='..'/>
 *     <EventRecordID>..</EventRecordID>...<Computer>..</Computer></System>
 *     <EventData><Data Name='X'>value</Data>...</EventData></Event>
 */
#define _CRT_SECURE_NO_WARNINGS
#include "sheepdog.h"
#include <string.h>
#include <stdlib.h>

/* copy [src,src+len) into out, decoding the common XML entities. */
static void xml_unescape(const char* src, int len, char* out, int outsz) {
    int i = 0, o = 0;
    while (i < len && o < outsz - 1) {
        if (src[i] == '&') {
            if (len - i >= 4 && strncmp(src + i, "&lt;", 4) == 0)   { out[o++] = '<'; i += 4; continue; }
            if (len - i >= 4 && strncmp(src + i, "&gt;", 4) == 0)   { out[o++] = '>'; i += 4; continue; }
            if (len - i >= 5 && strncmp(src + i, "&amp;", 5) == 0)  { out[o++] = '&'; i += 5; continue; }
            if (len - i >= 6 && strncmp(src + i, "&quot;", 6) == 0) { out[o++] = '"'; i += 6; continue; }
            if (len - i >= 6 && strncmp(src + i, "&apos;", 6) == 0) { out[o++] = '\''; i += 6; continue; }
        }
        out[o++] = src[i++];
    }
    out[o] = 0;
}

/* text content of the first <TAG ...>text</TAG>. 1 = found. */
static int extract_elem_text(const char* xml, const char* tag, char* out, int outsz) {
    char open[64];
    const char* p;
    const char* end;
    int len;
    snprintf(open, sizeof open, "<%s", tag);
    p = strstr(xml, open);
    if (!p) return 0;
    p = strchr(p, '>');
    if (!p) return 0;
    if (p > xml && *(p - 1) == '/') { out[0] = 0; return 1; } /* self-closing */
    p++;
    end = strchr(p, '<');
    if (!end) return 0;
    len = (int)(end - p);
    xml_unescape(p, len, out, outsz);
    return 1;
}

/* attribute value of <TAG ... ATTR='value' ...>. 1 = found. */
static int extract_attr(const char* xml, const char* tag, const char* attr, char* out, int outsz) {
    char open[64], pat[64];
    const char* p;
    const char* tagend;
    const char* a;
    const char* e;
    char q;
    int len;
    snprintf(open, sizeof open, "<%s", tag);
    p = strstr(xml, open);
    if (!p) return 0;
    tagend = strchr(p, '>');
    if (!tagend) return 0;
    snprintf(pat, sizeof pat, "%s=", attr);
    a = strstr(p, pat);
    if (!a || a > tagend) return 0;
    a += strlen(pat);
    q = *a;
    if (q != '\'' && q != '"') return 0;
    a++;
    e = strchr(a, q);
    if (!e) return 0;
    len = (int)(e - a);
    if (len >= outsz) len = outsz - 1;
    memcpy(out, a, len);
    out[len] = 0;
    return 1;
}

int sysmon_xml_to_event(const char* xml, const char* fallback_host, SdEvent* e) {
    char buf[64];
    const char* p;
    memset(e, 0, sizeof *e);

    if (!extract_elem_text(xml, "EventID", buf, sizeof buf)) return 0;
    e->event_id = (unsigned int)strtoul(buf, NULL, 10);

    if (extract_elem_text(xml, "EventRecordID", buf, sizeof buf))
        e->record_id = _strtoui64(buf, NULL, 10);

    extract_attr(xml, "TimeCreated", "SystemTime", e->time, sizeof e->time);

    if (!extract_elem_text(xml, "Computer", e->host, sizeof e->host) || e->host[0] == 0)
        sd_copy(e->host, sizeof e->host, fallback_host ? fallback_host : "unknown");

    sd_copy(e->category, sizeof e->category, sysmon_category(e->event_id));

    /* iterate <Data Name='X'>value</Data> */
    p = xml;
    while ((p = strstr(p, "<Data")) != NULL) {
        const char* tagend = strchr(p, '>');
        const char* n;
        const char* v;
        const char* ve;
        char name[SD_MAX_NAME];
        name[0] = 0;
        if (!tagend) break;

        n = strstr(p, "Name=");
        if (n && n < tagend) {
            char q;
            n += 5;
            q = *n;
            if (q == '\'' || q == '"') {
                const char* ne;
                n++;
                ne = strchr(n, q);
                if (ne) {
                    int l = (int)(ne - n);
                    if (l >= SD_MAX_NAME) l = SD_MAX_NAME - 1;
                    memcpy(name, n, l);
                    name[l] = 0;
                }
            }
        }

        if (*(tagend - 1) == '/') { p = tagend + 1; continue; } /* <Data .../> empty */

        v = tagend + 1;
        ve = strstr(v, "</Data>");
        if (!ve) break;

        if (name[0] && e->field_count < SD_MAX_FIELDS) {
            SdField* f = &e->fields[e->field_count++];
            sd_copy(f->name, sizeof f->name, name);
            xml_unescape(v, (int)(ve - v), f->value, sizeof f->value);
        }
        p = ve + 7; /* strlen("</Data>") */
    }
    return 1;
}
