"""Host-side check of the pure logic in driver.c (no driver is loaded, no device is opened).

It copies a few functions out of driver.c VERBATIM (the event ring, the registry-place
list and its validation, the configuration validation), wraps them in user-mode
stand-ins for the kernel primitives, and writes one C file. build-driver.bat hostcheck
compiles and runs it.

    python host-check.py build\\host\\harness.c

What this does NOT cover: anything that needs the kernel (callbacks, IRQL, the real locks,
the IOCTL dispatch). That is what vm-isolation-test.ps1 is for, in a virtual machine.
"""
import io, os, re, sys

here = os.path.dirname(os.path.abspath(__file__))
src = io.open(os.path.join(here, 'driver.c'), encoding='utf-8').read()

def func(name):
    m = re.search(r'^(?:_IRQL_requires_max_\(\w+\)\n)?static [^\n;]*\b' + re.escape(name) + r'\([^;{]*\{\n', src, re.M)
    if not m:
        sys.exit('host-check: function not found in driver.c: ' + name)
    return src[m.start():src.index('\n}\n', m.end()) + 3]

def block(start, endtok):
    i = src.index(start)
    return src[i:src.index(endtok, i) + len(endtok)]

FUNCS = ['sd_event_push', 'sd_event_pop', 'sd_ring_set_capacity', 'sd_wistr', 'sd_regkeys_defaults',
         'sd_regkeys_match', 'sd_regkeys_set', 'sd_fill_config', 'sd_config_set']
parts = [block('static const WCHAR* const SD_PERSIST_KEYS[] = {', '};\n')] + [func(n) for n in FUNCS]

PRE = r'''/* host-side check of pure logic taken verbatim from driver/driver.c. No device access. */
#define _CRT_SECURE_NO_WARNINGS
#define WIN32_NO_STATUS
#include <windows.h>
#undef WIN32_NO_STATUS
#include <winternl.h>
#include <ntstatus.h>
#include <winioctl.h>
#include <stdio.h>
#include <stdlib.h>
#include "../../../src/sheepdog_sensor.h"
typedef const UNICODE_STRING* PCUSTR_;
typedef int KIRQL; typedef int EX_PUSH_LOCK; typedef int LOOKASIDE_LIST_EX;
#undef _IRQL_requires_max_
#define _IRQL_requires_max_(x)
#define KeAcquireSpinLock(l,i) (*(i)=0)
#define KeReleaseSpinLock(l,i) ((void)(i))
#define FltAcquirePushLockShared(l) (g_shared++)
#define FltAcquirePushLockExclusive(l) (g_excl++)
#define FltReleasePushLock(l) (g_rel++)
static long g_allocs=0,g_frees=0; static int g_shared=0,g_excl=0,g_rel=0;
#define ExFreeToLookasideListEx(p,e) (g_frees++, free(e))
static KSPIN_LOCK g_lock; static SD_KEVENT* g_ring[SD_RING_MAX]; static ULONG g_cap=SD_RING_DEFAULT;
static ULONG g_head=0,g_tail=0,g_count=0; static volatile LONG g_dropped=0; static LOOKASIDE_LIST_EX g_ev_pool;
static volatile LONG g_event_mask=(LONG)SD_EV_MASK_DEFAULT, g_access_mask=(LONG)SD_ACCESS_MASK_DEFAULT, g_cfg_generation=0;
static volatile LONG g_cfg_flags=0; static BOOLEAN g_cb_image=TRUE;
static EX_PUSH_LOCK g_regkeys_lock; static ULONG g_regkeys_count=0; static WCHAR g_regkeys[SD_REG_KEYS_MAX][SD_REG_KEY_CHARS];
'''
POST = r'''
static int fails=0, checks=0;
#define CHECK(c) do{ checks++; if(!(c)){ fails++; printf("FAIL line %d: %s\n", __LINE__, #c);} }while(0)
static SD_KEVENT* mk(ULONG id){ SD_KEVENT* e=(SD_KEVENT*)calloc(1,sizeof *e); g_allocs++; e->pid=id; return e; }
static BOOLEAN m(const WCHAR* path){ UNICODE_STRING u; u.Buffer=(PWSTR)path; u.Length=(USHORT)(wcslen(path)*2); u.MaximumLength=u.Length; return sd_regkeys_match(&u); }
int main(void){
    ULONG i; SD_KEVENT* e; SD_CONFIG c; SD_REG_KEYS* rk=(SD_REG_KEYS*)calloc(1,sizeof *rk); LONG gen;
    /* --- registry list --- */
    sd_regkeys_defaults();
    CHECK(g_regkeys_count==16);
    CHECK(m(L"\\REGISTRY\\MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run"));
    CHECK(m(L"\\registry\\user\\S-1-5-21\\software\\microsoft\\windows\\currentversion\\RUN"));
    CHECK(m(L"\\REGISTRY\\MACHINE\\SYSTEM\\CurrentControlSet\\Services\\foo"));
    CHECK(!m(L"\\REGISTRY\\MACHINE\\SYSTEM\\ControlSet001\\Services\\foo"));   /* known gap, notes 9-4 */
    CHECK(!m(L"\\REGISTRY\\MACHINE\\SOFTWARE\\Vendor\\App"));
    CHECK(!m(L""));
    gen=g_cfg_generation;
    rk->size=sizeof *rk; rk->count=2; wcscpy(rk->key[0],L"\\Software\\SheepdogTest"); wcscpy(rk->key[1],L"\\ControlSet001\\Services\\");
    CHECK(sd_regkeys_set(rk,sizeof *rk)==STATUS_SUCCESS); CHECK(g_cfg_generation==gen+1); CHECK(g_regkeys_count==2);
    CHECK(m(L"\\REGISTRY\\USER\\S-1\\SOFTWARE\\sheepdogtest")); CHECK(m(L"\\REGISTRY\\MACHINE\\SYSTEM\\ControlSet001\\Services\\foo"));
    CHECK(!m(L"\\REGISTRY\\MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run"));
    /* truncated input: header + exactly 2 entries */
    rk->size=16+2*256; CHECK(sd_regkeys_set(rk,16+2*256)==STATUS_SUCCESS);
    /* malformed: nothing may change */
    gen=g_cfg_generation;
    rk->size=sizeof *rk; rk->count=0;  CHECK(sd_regkeys_set(rk,sizeof *rk)==STATUS_INVALID_PARAMETER);
    rk->count=65;                      CHECK(sd_regkeys_set(rk,sizeof *rk)==STATUS_INVALID_PARAMETER);
    rk->count=0xFFFFFFFF;              CHECK(sd_regkeys_set(rk,sizeof *rk)==STATUS_INVALID_PARAMETER);
    rk->count=2; rk->size=8;           CHECK(sd_regkeys_set(rk,sizeof *rk)==STATUS_INVALID_PARAMETER);
    rk->size=sizeof *rk;               CHECK(sd_regkeys_set(rk,8)==STATUS_INVALID_PARAMETER);
    rk->size=sizeof *rk;               CHECK(sd_regkeys_set(rk,16+256)==STATUS_INVALID_PARAMETER);   /* size > inlen */
    rk->size=16+256;                   CHECK(sd_regkeys_set(rk,16+256)==STATUS_INVALID_PARAMETER);   /* room for 1, count 2 */
    rk->size=0xFFFFFFFF;               CHECK(sd_regkeys_set(rk,sizeof *rk)==STATUS_INVALID_PARAMETER);
    rk->size=sizeof *rk; rk->key[1][0]=0; CHECK(sd_regkeys_set(rk,sizeof *rk)==STATUS_INVALID_PARAMETER);   /* empty entry */
    for(i=0;i<128;i++) rk->key[1][i]=L'x'; CHECK(sd_regkeys_set(rk,sizeof *rk)==STATUS_INVALID_PARAMETER);   /* no NUL */
    CHECK(g_cfg_generation==gen); CHECK(g_regkeys_count==2); CHECK(m(L"\\x\\Software\\SheepdogTest")); CHECK(m(L"\\ControlSet001\\Services\\"));
    rk->key[1][127]=0; CHECK(sd_regkeys_set(rk,sizeof *rk)==STATUS_SUCCESS);   /* longest entry: 127 chars */
    CHECK(wcslen(g_regkeys[1])==127);
    rk->count=64; for(i=0;i<64;i++) swprintf(rk->key[i],128,L"\\k%lu\\",i);
    CHECK(sd_regkeys_set(rk,sizeof *rk)==STATUS_SUCCESS); CHECK(g_regkeys_count==64); CHECK(m(L"\\a\\K63\\b")); CHECK(!m(L"\\a\\k64\\b"));
    CHECK(g_shared+g_excl==g_rel);   /* every acquire released */
    /* --- config --- */
    gen=g_cfg_generation;
    sd_fill_config(&c); CHECK(c.size==32 && c.event_mask==0x7F && c.access_mask==0x7A && c.ring_capacity==256 && c.flags==0);
    c.event_mask=0x100;  CHECK(sd_config_set(&c)==STATUS_NOT_SUPPORTED);            /* a kind this driver does not know */
    c.event_mask=0x7F; c.flags=2; CHECK(sd_config_set(&c)==STATUS_NOT_SUPPORTED);   /* a flag it does not know */
    c.flags=3;                    CHECK(sd_config_set(&c)==STATUS_NOT_SUPPORTED);   /* a known one does not carry an unknown one */
    /* image loads (kind 8): refused when Windows did not take the registration at load */
    g_cb_image=FALSE; c.flags=0; c.event_mask=0xFF; CHECK(sd_config_set(&c)==STATUS_NOT_SUPPORTED);
    g_cb_image=TRUE; c.event_mask=0x7F; c.flags=0; CHECK(sd_config_set(&c)==STATUS_SUCCESS); gen=g_cfg_generation;
    c.flags=0; c.ring_capacity=255;  CHECK(sd_config_set(&c)==STATUS_INVALID_PARAMETER);
    c.ring_capacity=8193;            CHECK(sd_config_set(&c)==STATUS_INVALID_PARAMETER);
    c.ring_capacity=0;               CHECK(sd_config_set(&c)==STATUS_INVALID_PARAMETER);
    CHECK(g_cfg_generation==gen && g_event_mask==0x7F && g_access_mask==0x7A && g_cap==256 && g_cfg_flags==0);
    /* image loads on, then narrowed to drivers, read back, then off again */
    c.ring_capacity=256; c.event_mask=0xFF; c.flags=0; CHECK(sd_config_set(&c)==STATUS_SUCCESS);
    CHECK((g_event_mask & (LONG)SD_EV_BIT(SD_EV_IMAGE_LOAD)) && g_cfg_flags==0);
    c.flags=SD_CFG_F_IMAGE_KERNEL_ONLY; CHECK(sd_config_set(&c)==STATUS_SUCCESS); CHECK(g_cfg_flags==1);
    { SD_CONFIG r; sd_fill_config(&r); CHECK(r.event_mask==0xFF && r.flags==1); }
    c.event_mask=0x7F; c.flags=0; CHECK(sd_config_set(&c)==STATUS_SUCCESS); CHECK(g_event_mask==0x7F && g_cfg_flags==0);
    gen=g_cfg_generation;
    c.event_mask=0x5F; c.access_mask=0x10; c.ring_capacity=8192; CHECK(sd_config_set(&c)==STATUS_SUCCESS);
    CHECK(g_cfg_generation==gen+1 && g_event_mask==0x5F && g_access_mask==0x10 && g_cap==8192);
    CHECK(!(g_event_mask & (LONG)SD_EV_BIT(SD_EV_FILE_CREATE)) && (g_event_mask & (LONG)SD_EV_BIT(SD_EV_FILE_RENAME)));
    c.event_mask=0; c.access_mask=0xFFFFFFFF; c.ring_capacity=256; CHECK(sd_config_set(&c)==STATUS_SUCCESS); CHECK(g_event_mask==0 && g_cap==256);
    /* --- ring: default capacity, drop-oldest --- */
    for(i=0;i<300;i++) sd_event_push(mk(i));
    CHECK(g_count==256); CHECK(g_dropped==44);
    e=sd_event_pop(); CHECK(e && e->pid==44); free(e); g_frees++;
    for(i=45;i<300;i++){ e=sd_event_pop(); CHECK(e && e->pid==i); free(e); g_frees++; }
    CHECK(sd_event_pop()==NULL); CHECK(g_count==0);
    /* grow, fill past the array end (indices wrap at SD_RING_MAX), shrink */
    sd_ring_set_capacity(8192); g_dropped=0;
    for(i=0;i<9000;i++) sd_event_push(mk(i));
    CHECK(g_count==8192); CHECK(g_dropped==808);
    sd_ring_set_capacity(256);
    CHECK(g_count==256); CHECK(g_dropped==808+7936);
    e=sd_event_pop(); CHECK(e && e->pid==9000-256); free(e); g_frees++;   /* the newest 256 stayed */
    for(i=0;i<50000;i++){ sd_event_push(mk(100000+i)); if(i%3==0){ e=sd_event_pop(); if(e){ free(e); g_frees++; } } }
    CHECK(g_count<=256);
    { ULONG last=0; int ordered=1; while((e=sd_event_pop())!=NULL){ if(e->pid<last) ordered=0; last=e->pid; free(e); g_frees++; } CHECK(ordered); CHECK(last==100000+49999); }
    CHECK(g_count==0); CHECK(g_allocs==g_frees);
    for(i=0;i<SD_RING_MAX;i++) if(g_ring[i]) break; CHECK(i==SD_RING_MAX);   /* no stale pointer left */
    sd_ring_set_capacity(300); for(i=0;i<300;i++) sd_event_push(mk(i)); sd_ring_set_capacity(300); CHECK(g_count==300);
    while((e=sd_event_pop())!=NULL){ free(e); g_frees++; } CHECK(g_allocs==g_frees);
    printf("host check: %d checks, %d failed (allocs %ld, frees %ld)\n", checks, fails, g_allocs, g_frees);
    return fails?1:0;
}
'''

out = sys.argv[1] if len(sys.argv) > 1 else os.path.join(here, 'build', 'host', 'harness.c')
os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)
io.open(out, 'w', encoding='utf-8', newline='\n').write(PRE + '\n'.join(parts) + POST)
print('host-check: wrote %s (%d pieces from driver.c)' % (out, len(parts)))
