/* Native Sysmon channel subscription via the Windows Event Log API.
 * No subprocess, no polling: EvtSubscribe delivers future events to a callback.
 */
#define _CRT_SECURE_NO_WARNINGS
#include "sheepdog.h"
#include <winevt.h>
#include <stdlib.h>

#pragma comment(lib, "wevtapi.lib")

static SdEventCb g_cb;
static void*     g_ctx;
static char      g_host[128];

static void get_hostname(char* out, int n) {
    sd_computer_name(out, n);
}

static DWORD WINAPI on_event(EVT_SUBSCRIBE_NOTIFY_ACTION action, PVOID ctx, EVT_HANDLE hEvent) {
    WCHAR  stackbuf[8192];
    WCHAR* buf = stackbuf;
    DWORD  bufsz = (DWORD)sizeof(stackbuf);
    DWORD  used = 0, props = 0;
    char*  u8;
    int    need;
    SdEvent ev;
    (void)ctx;

    if (action != EvtSubscribeActionDeliver) return ERROR_SUCCESS;

    if (!EvtRender(NULL, hEvent, EvtRenderEventXml, bufsz, buf, &used, &props)) {
        if (GetLastError() == ERROR_INSUFFICIENT_BUFFER) {
            buf = (WCHAR*)malloc(used);
            if (!buf) return ERROR_SUCCESS;
            bufsz = used;
            if (!EvtRender(NULL, hEvent, EvtRenderEventXml, bufsz, buf, &used, &props)) {
                free(buf);
                return ERROR_SUCCESS;
            }
        } else {
            return ERROR_SUCCESS;
        }
    }

    need = WideCharToMultiByte(CP_UTF8, 0, buf, -1, NULL, 0, NULL, NULL);
    if (need > 0) {
        u8 = (char*)malloc(need);
        if (u8) {
            WideCharToMultiByte(CP_UTF8, 0, buf, -1, u8, need, NULL, NULL);
            if (sysmon_xml_to_event(u8, g_host, &ev) && g_cb) g_cb(&ev, g_ctx);
            free(u8);
        }
    }
    if (buf != stackbuf) free(buf);
    return ERROR_SUCCESS;
}

int sysmon_subscribe(SdEventCb cb, void* ctx, HANDLE* out_sub) {
    EVT_HANDLE h;
    WCHAR channelw[256];
    g_cb = cb;
    g_ctx = ctx;
    get_hostname(g_host, sizeof g_host);

    if (!MultiByteToWideChar(CP_UTF8, 0, g_channel, -1, channelw, 256)) {
        sd_log("bad channel name: %s", g_channel);
        return -1;
    }

    h = EvtSubscribe(NULL, NULL,
                     channelw,
                     L"*", NULL, NULL,
                     (EVT_SUBSCRIBE_CALLBACK)on_event,
                     EvtSubscribeToFutureEvents);
    if (!h) {
        sd_log("EvtSubscribe('%s') failed: %lu (channel present? admin rights for Security?)",
               g_channel, GetLastError());
        return -1;
    }
    sd_log("subscribed to channel: %s", g_channel);
    *out_sub = (HANDLE)h;
    return 0;
}

void sysmon_unsubscribe(HANDLE sub) {
    if (sub) EvtClose((EVT_HANDLE)sub);
}
