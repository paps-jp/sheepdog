/* sheepdog-sensor.sys — minimal kernel collector + one privileged response.
 *
 * Philosophy (BSOD-avoidance): the kernel does the LEAST possible. It only
 *   1) registers process/thread/image/object/registry/file callbacks,
 *   2) copies a few bounded fields into fixed-size events on a bounded ring,
 *   3) hands events to user-mode on request (METHOD_BUFFERED IOCTL — the kernel
 *      never dereferences a user pointer),
 *   4) executes one response user-mode decided on: kill a process,
 *   5) lets user-mode tune WHAT the callbacks above report (which kinds, which
 *      access rights, which registry places, how many events are held). That
 *      narrows or widens the reporting; it adds no power to act on the system.
 * ALL parsing, rule matching and decisions happen in the user-mode agent. No
 * pended IRPs / cancel routines (a classic BSOD source): user-mode polls; on
 * backpressure the ring drops the oldest event and counts it.
 *
 * Network isolation is NOT done here (it was, in the 1.0.x builds). The agent
 * installs the same WFP filters from user mode; keeping them out of the driver
 * means a change to the isolation never needs a new driver signature.
 *
 * The contract with user-mode is src/sheepdog_sensor.h.
 *
 * Requires /integritycheck at link time (PsSetCreateProcessNotifyRoutineEx).
 * Dev/test only under test-signing on a VM — never load an unsigned build on a
 * working machine.
 */
#include <ntifs.h>   /* superset: Ps* notify + ObRegisterCallbacks + PsProcessType */
#include <fltKernel.h>
#include <wdmsec.h>  /* IoCreateDeviceSecure */
#include <intrin.h>  /* _InterlockedIncrement etc. — needed for ARM64 intrinsic expansion */
#include <initguid.h>
#include "../src/sheepdog_sensor.h"
#include "version.h"

/* device class of the control device (only used as the key under which an
 * administrator could override its security descriptor) */
DEFINE_GUID(SD_DEVICE_CLASS_GUID,
    0x2c1eabc7, 0x11d1, 0x4d7e, 0x8f, 0x1c, 0x6a, 0x8b, 0x2c, 0x1a, 0x77, 0x03);

#define SD_TAG   'nsDS'   /* pool tag "SDsn" */

/* process access rights (Win32 winnt.h values; some absent from kernel headers) */
#ifndef PROCESS_TERMINATE
#define PROCESS_TERMINATE     0x0001
#endif
#ifndef PROCESS_CREATE_THREAD
#define PROCESS_CREATE_THREAD 0x0002
#endif
#ifndef PROCESS_VM_OPERATION
#define PROCESS_VM_OPERATION  0x0008
#endif
#ifndef PROCESS_VM_READ
#define PROCESS_VM_READ       0x0010
#endif
#ifndef PROCESS_VM_WRITE
#define PROCESS_VM_WRITE      0x0020
#endif
#ifndef PROCESS_DUP_HANDLE
#define PROCESS_DUP_HANDLE    0x0040
#endif
#ifndef PROCESS_QUERY_LIMITED_INFORMATION
#define PROCESS_QUERY_LIMITED_INFORMATION 0x1000
#endif

/* exported by ntoskrnl, not declared in the WDK headers */
NTSYSAPI NTSTATUS NTAPI ZwQueryInformationProcess(
    _In_ HANDLE ProcessHandle, _In_ PROCESSINFOCLASS ProcessInformationClass,
    _Out_writes_bytes_(ProcessInformationLength) PVOID ProcessInformation,
    _In_ ULONG ProcessInformationLength, _Out_opt_ PULONG ReturnLength);

/* dangerous cross-process rights we report by default (VM read/write, thread
 * inject, dup). The header carries the same value for the agent. */
#define SD_DANGER_MASK (PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION | \
                        PROCESS_CREATE_THREAD | PROCESS_DUP_HANDLE)
C_ASSERT(SD_DANGER_MASK == SD_ACCESS_MASK_DEFAULT);

static PDEVICE_OBJECT g_device = NULL;
static UNICODE_STRING g_symlink;
static BOOLEAN        g_symlink_created = FALSE;
static EX_RUNDOWN_REF g_rundown;            /* held by every IOCTL in flight */
static volatile LONG  g_open_handles = 0;   /* handles open on the control device */
static volatile LONG  g_unloading = 0;      /* 1 = refuse new opens */
static BOOLEAN        g_torn_down = FALSE;

/* event ring: pointers to events from a non-paged lookaside list. The spin lock
 * only ever covers pointer moves, never a 2 KB copy and never pageable memory. */
static KSPIN_LOCK        g_lock;
static SD_KEVENT*        g_ring[SD_RING_MAX];   /* indices wrap at SD_RING_MAX ...   */
static ULONG             g_cap = SD_RING_DEFAULT; /* ... but at most g_cap are held   */
static ULONG             g_head = 0, g_tail = 0, g_count = 0;
static volatile LONG     g_dropped = 0;
static LOOKASIDE_LIST_EX g_ev_pool;
static BOOLEAN           g_ev_pool_ready = FALSE;

static BOOLEAN        g_cb_proc = FALSE, g_cb_thread = FALSE, g_cb_image = FALSE;
static PVOID          g_ob_handle = NULL;   /* ObRegisterCallbacks handle */
static LARGE_INTEGER  g_cm_cookie = { 0 };  /* registry callback cookie */
static BOOLEAN        g_cm_registered = FALSE;
static PFLT_FILTER    g_flt = NULL;         /* minifilter handle */

/* what to report (SD_IOCTL_SET_CONFIG). Read by the callbacks without a lock:
 * each is one word, and a callback that sees the old value for a moment is fine. */
static volatile LONG  g_event_mask  = (LONG)SD_EV_MASK_DEFAULT;
static volatile LONG  g_access_mask = (LONG)SD_ACCESS_MASK_DEFAULT;
static volatile LONG  g_cfg_flags   = 0;    /* SD_CFG_F_* */
static volatile LONG  g_cfg_generation = 0;

/* registry places whose value writes are reported (SD_IOCTL_SET_REG_KEYS).
 * Readers (the registry callback, at PASSIVE_LEVEL) take the lock shared, the
 * IOCTL that replaces the list takes it exclusive. A push lock, not a spin lock:
 * the key path being compared may be pageable. */
static EX_PUSH_LOCK   g_regkeys_lock;
static BOOLEAN        g_regkeys_lock_ready = FALSE;
static ULONG          g_regkeys_count = 0;
static WCHAR          g_regkeys[SD_REG_KEYS_MAX][SD_REG_KEY_CHARS];

#define sd_wants(kind) ((g_event_mask & (LONG)SD_EV_BIT(kind)) != 0)

DRIVER_INITIALIZE DriverEntry;
static DRIVER_UNLOAD  SdUnload;
static EX_CALLBACK_FUNCTION SdRegNotify;
_Dispatch_type_(IRP_MJ_CREATE) _Dispatch_type_(IRP_MJ_CLEANUP) _Dispatch_type_(IRP_MJ_CLOSE)
static DRIVER_DISPATCH SdCreateClose;
_Dispatch_type_(IRP_MJ_DEVICE_CONTROL)
static DRIVER_DISPATCH SdIoctl;

/* ------------------------------------------------------------------------
 *  Event ring
 * ------------------------------------------------------------------------ */
static void sd_copy_ustr(_Out_writes_(SD_STR_MAX) wchar_t* dst, _In_opt_ PCUNICODE_STRING s) {
    USHORT n;
    if (!s || !s->Buffer) { dst[0] = 0; return; }
    n = (USHORT)(s->Length / sizeof(WCHAR));
    if (n > SD_STR_MAX - 1) n = SD_STR_MAX - 1;
    RtlCopyMemory(dst, s->Buffer, (SIZE_T)n * sizeof(WCHAR));
    dst[n] = 0;
}

/* a zeroed event with kind and time set, or NULL (counted as dropped).
 * Zeroing matters: the whole structure is later copied to user mode. */
_IRQL_requires_max_(DISPATCH_LEVEL)
static SD_KEVENT* sd_event_new(ULONG kind) {
    SD_KEVENT* e = (SD_KEVENT*)ExAllocateFromLookasideListEx(&g_ev_pool);
    if (!e) { InterlockedIncrement(&g_dropped); return NULL; }
    RtlZeroMemory(e, sizeof *e);
    e->kind = kind;
    KeQuerySystemTime((PLARGE_INTEGER)&e->time100ns);
    return e;
}

/* enqueue; drop-oldest on a full ring (never block a callback). Takes ownership. */
_IRQL_requires_max_(DISPATCH_LEVEL)
static void sd_event_push(_In_ SD_KEVENT* e) {
    SD_KEVENT* victim = NULL;
    KIRQL irql;
    KeAcquireSpinLock(&g_lock, &irql);
    if (g_count >= g_cap) {   /* g_cap <= SD_RING_MAX, so the slot at g_head is free below */
        victim = g_ring[g_tail];
        g_ring[g_tail] = NULL;
        g_tail = (g_tail + 1) % SD_RING_MAX;
        g_count--;
        InterlockedIncrement(&g_dropped);
    }
    g_ring[g_head] = e;
    g_head = (g_head + 1) % SD_RING_MAX;
    g_count++;
    KeReleaseSpinLock(&g_lock, irql);
    if (victim) ExFreeToLookasideListEx(&g_ev_pool, victim);
}

/* dequeue the oldest event (caller frees it), or NULL */
_IRQL_requires_max_(DISPATCH_LEVEL)
static SD_KEVENT* sd_event_pop(void) {
    SD_KEVENT* e = NULL;
    KIRQL irql;
    KeAcquireSpinLock(&g_lock, &irql);
    if (g_count > 0) {
        e = g_ring[g_tail];
        g_ring[g_tail] = NULL;
        g_tail = (g_tail + 1) % SD_RING_MAX;
        g_count--;
    }
    KeReleaseSpinLock(&g_lock, irql);
    return e;
}

/* change how many events are held. Shrinking drops the oldest ones (counted),
 * one at a time so that the spin lock is never held for long. */
_IRQL_requires_max_(DISPATCH_LEVEL)
static void sd_ring_set_capacity(ULONG cap) {
    KIRQL irql;
    KeAcquireSpinLock(&g_lock, &irql);
    g_cap = cap;
    KeReleaseSpinLock(&g_lock, irql);
    for (;;) {
        SD_KEVENT* victim = NULL;
        KeAcquireSpinLock(&g_lock, &irql);
        if (g_count > g_cap) {
            victim = g_ring[g_tail];
            g_ring[g_tail] = NULL;
            g_tail = (g_tail + 1) % SD_RING_MAX;
            g_count--;
        }
        KeReleaseSpinLock(&g_lock, irql);
        if (!victim) break;
        InterlockedIncrement(&g_dropped);
        ExFreeToLookasideListEx(&g_ev_pool, victim);
    }
}

/* ------------------------------------------------------------------------
 *  Process / thread / object callbacks (report-only)
 * ------------------------------------------------------------------------ */
static void SdProcNotify(PEPROCESS Process, HANDLE ProcessId, PPS_CREATE_NOTIFY_INFO CreateInfo) {
    SD_KEVENT* e;
    ULONG kind = CreateInfo ? SD_EV_PROCESS_CREATE : SD_EV_PROCESS_EXIT;
    UNREFERENCED_PARAMETER(Process);
    if (!sd_wants(kind)) return;
    e = sd_event_new(kind);
    if (!e) return;
    e->pid = (ULONG)(ULONG_PTR)ProcessId;
    if (CreateInfo) {
        e->ppid = (ULONG)(ULONG_PTR)CreateInfo->ParentProcessId;
        /* the process whose thread made the call. ParentProcessId is whatever
         * the caller named as the parent (PROC_THREAD_ATTRIBUTE_PARENT_PROCESS) */
        e->extra = (ULONG)(ULONG_PTR)CreateInfo->CreatingThreadId.UniqueProcess;
        sd_copy_ustr(e->image, CreateInfo->ImageFileName);
        sd_copy_ustr(e->cmdline, CreateInfo->CommandLine);
    }
    sd_event_push(e);
}

static void SdThreadNotify(HANDLE ProcessId, HANDLE ThreadId, BOOLEAN Create) {
    SD_KEVENT* e;
    HANDLE creator = PsGetCurrentProcessId();
    UNREFERENCED_PARAMETER(ThreadId);
    if (!Create) return;
    if (!sd_wants(SD_EV_THREAD_CREATE)) return;
    /* only cross-process (remote) thread creation is interesting. User-mode
     * discards the rest anyway; dropping them here keeps the ring for real signals. */
    if (creator == ProcessId) return;
    e = sd_event_new(SD_EV_THREAD_CREATE);
    if (!e) return;
    e->pid = (ULONG)(ULONG_PTR)ProcessId;       /* target process */
    e->extra = (ULONG)(ULONG_PTR)creator;       /* creator process */
    sd_event_push(e);
}

/* report-only: an image (EXE, DLL, driver) was mapped. OFF until an agent asks
 * for it: one process start maps dozens to hundreds of images.
 * Windows calls this at PASSIVE_LEVEL with APCs disabled and, for a user-mode
 * image, while the loader works on the process: it must not touch the file
 * system, map anything or wait. It copies the name it is handed, nothing more. */
static void SdImageNotify(_In_opt_ PUNICODE_STRING FullImageName, _In_ HANDLE ProcessId, _In_ PIMAGE_INFO ImageInfo) {
    SD_KEVENT* e;
    if (!sd_wants(SD_EV_IMAGE_LOAD)) return;
    if (!ImageInfo) return;
    if ((g_cfg_flags & (LONG)SD_CFG_F_IMAGE_KERNEL_ONLY) && !ImageInfo->SystemModeImage) return;
    e = sd_event_new(SD_EV_IMAGE_LOAD);
    if (!e) return;
    e->pid = (ULONG)(ULONG_PTR)ProcessId;       /* 0 = a driver */
    e->access = ImageInfo->Properties;          /* kernel/user, signature level: decoded in user mode */
    sd_copy_ustr(e->image, FullImageName);
    sd_event_push(e);
}

/* report-only: a cross-process handle open/dup requesting dangerous rights.
 * The kernel does NOT strip access — user-mode decides (e.g. target == lsass). */
static OB_PREOP_CALLBACK_STATUS SdPreOp(PVOID ctx, POB_PRE_OPERATION_INFORMATION info) {
    ULONG target_pid, src_pid;
    ACCESS_MASK desired;
    SD_KEVENT* e;
    UNREFERENCED_PARAMETER(ctx);

    if (info->ObjectType != *PsProcessType) return OB_PREOP_SUCCESS;
    if (info->KernelHandle) return OB_PREOP_SUCCESS;   /* ignore kernel-initiated */
    if (!sd_wants(SD_EV_PROCESS_ACCESS)) return OB_PREOP_SUCCESS;

    target_pid = (ULONG)(ULONG_PTR)PsGetProcessId((PEPROCESS)info->Object);
    src_pid = (ULONG)(ULONG_PTR)PsGetCurrentProcessId();
    if (src_pid == target_pid) return OB_PREOP_SUCCESS; /* self-access is normal */

    if (info->Operation == OB_OPERATION_HANDLE_CREATE)
        desired = info->Parameters->CreateHandleInformation.DesiredAccess;
    else
        desired = info->Parameters->DuplicateHandleInformation.DesiredAccess;

    if (!(desired & (ACCESS_MASK)g_access_mask)) return OB_PREOP_SUCCESS;

    e = sd_event_new(SD_EV_PROCESS_ACCESS);
    if (!e) return OB_PREOP_SUCCESS;
    e->pid = target_pid;             /* accessed (e.g. lsass) */
    e->extra = src_pid;              /* accessor */
    e->access = (ULONG)desired;
    sd_event_push(e);
    return OB_PREOP_SUCCESS;
}

/* ------------------------------------------------------------------------
 *  Registry callback: report SetValue on autorun/persistence-relevant keys.
 *  Filter in kernel (case-insensitive substring on the key path) to keep the
 *  ring from filling with unrelated writes. Report-only: no block, no deny.
 *  SD_PERSIST_KEYS is the list a freshly loaded driver uses; the agent can
 *  replace it (SD_IOCTL_SET_REG_KEYS).
 * ------------------------------------------------------------------------ */
static const WCHAR* const SD_PERSIST_KEYS[] = {
    /* classic autoruns */
    L"\\CurrentVersion\\Run",
    L"\\CurrentVersion\\RunOnce",
    L"\\CurrentVersion\\RunServices",
    L"\\CurrentVersion\\Explorer\\StartupApproved",
    /* logon interception */
    L"\\Winlogon\\Userinit",
    L"\\Winlogon\\Shell",
    L"\\Winlogon\\Notify",
    /* image hijack */
    L"\\Image File Execution Options",
    L"\\CurrentVersion\\AppInit_DLLs",
    /* services (drivers included) */
    L"\\CurrentControlSet\\Services\\",
    L"\\Session Manager\\BootExecute",
    L"\\Session Manager\\KnownDlls",
    /* scheduled tasks */
    L"\\Schedule\\TaskCache\\Tasks",
    L"\\Schedule\\TaskCache\\Tree",
    /* COM hijack */
    L"\\Software\\Classes\\CLSID",
    /* shell */
    L"\\CurrentVersion\\Explorer\\Shell Folders",
};

static BOOLEAN sd_wistr(PCUNICODE_STRING hay, const WCHAR* needle) {
    ULONG nlen = 0, hlen, i;
    while (needle[nlen]) nlen++;
    if (!hay || !hay->Buffer) return FALSE;
    hlen = hay->Length / sizeof(WCHAR);
    if (hlen < nlen) return FALSE;
    for (i = 0; i + nlen <= hlen; i++) {
        ULONG k;
        for (k = 0; k < nlen; k++) {
            WCHAR a = hay->Buffer[i + k], b = needle[k];
            if (a >= L'A' && a <= L'Z') a = (WCHAR)(a + 32);
            if (b >= L'A' && b <= L'Z') b = (WCHAR)(b + 32);
            if (a != b) break;
        }
        if (k == nlen) return TRUE;
    }
    return FALSE;
}

/* the built-in list -> g_regkeys. DriverEntry only (nothing else runs yet). */
static void sd_regkeys_defaults(void) {
    ULONG i, n = 0;
    RtlZeroMemory(g_regkeys, sizeof g_regkeys);
    for (i = 0; i < sizeof(SD_PERSIST_KEYS)/sizeof(SD_PERSIST_KEYS[0]) && n < SD_REG_KEYS_MAX; i++) {
        const WCHAR* src = SD_PERSIST_KEYS[i];
        ULONG k = 0;
        while (src[k] && k < SD_REG_KEY_CHARS - 1) { g_regkeys[n][k] = src[k]; k++; }
        g_regkeys[n][k] = 0;
        n++;
    }
    g_regkeys_count = n;
}

/* is this key one of the watched places? Caller is at IRQL <= APC_LEVEL. */
static BOOLEAN sd_regkeys_match(PCUNICODE_STRING keyName) {
    BOOLEAN match = FALSE;
    ULONG i;
    FltAcquirePushLockShared(&g_regkeys_lock);
    for (i = 0; i < g_regkeys_count; i++) {
        if (sd_wistr(keyName, g_regkeys[i])) { match = TRUE; break; }
    }
    FltReleasePushLock(&g_regkeys_lock);
    return match;
}

/* validate a list from user mode (in the system buffer) and make it the list
 * in effect. Nothing changes unless the whole list is well-formed. */
static NTSTATUS sd_regkeys_set(_In_reads_bytes_(inlen) const void* buf, ULONG inlen) {
    const SD_REG_KEYS* in = (const SD_REG_KEYS*)buf;
    ULONG count, i, k;

    if (inlen < SD_REG_KEYS_HEADER) return STATUS_INVALID_PARAMETER;
    count = in->count;
    if (count == 0 || count > SD_REG_KEYS_MAX) return STATUS_INVALID_PARAMETER;
    if (in->size < SD_REG_KEYS_HEADER || in->size > inlen) return STATUS_INVALID_PARAMETER;
    if ((in->size - SD_REG_KEYS_HEADER) / sizeof(in->key[0]) < count) return STATUS_INVALID_PARAMETER;
    for (i = 0; i < count; i++) {
        for (k = 0; k < SD_REG_KEY_CHARS && in->key[i][k]; k++) { }
        if (k == 0 || k == SD_REG_KEY_CHARS) return STATUS_INVALID_PARAMETER;  /* empty / no NUL */
    }

    FltAcquirePushLockExclusive(&g_regkeys_lock);
    RtlZeroMemory(g_regkeys, sizeof g_regkeys);
    for (i = 0; i < count; i++) {
        for (k = 0; k < SD_REG_KEY_CHARS - 1 && in->key[i][k]; k++) g_regkeys[i][k] = in->key[i][k];
        g_regkeys[i][k] = 0;
    }
    g_regkeys_count = count;
    FltReleasePushLock(&g_regkeys_lock);
    InterlockedIncrement(&g_cfg_generation);
    return STATUS_SUCCESS;
}

static NTSTATUS SdRegNotify(PVOID CallbackContext, PVOID Argument1, PVOID Argument2) {
    REG_NOTIFY_CLASS c = (REG_NOTIFY_CLASS)(ULONG_PTR)Argument1;
    UNREFERENCED_PARAMETER(CallbackContext);

    if (c != RegNtPostSetValueKey || !Argument2) return STATUS_SUCCESS;
    if (!sd_wants(SD_EV_REGISTRY_SET)) return STATUS_SUCCESS;
    /* registry callbacks run at PASSIVE_LEVEL; the list lock needs <= APC_LEVEL */
    if (KeGetCurrentIrql() > APC_LEVEL) return STATUS_SUCCESS;
    {
        REG_POST_OPERATION_INFORMATION* post = (REG_POST_OPERATION_INFORMATION*)Argument2;
        REG_SET_VALUE_KEY_INFORMATION* pre;
        PCUNICODE_STRING keyName = NULL;
        SD_KEVENT* e;

        if (!NT_SUCCESS(post->Status)) return STATUS_SUCCESS;
        pre = (REG_SET_VALUE_KEY_INFORMATION*)post->PreInformation;
        if (!pre) return STATUS_SUCCESS;

        if (!NT_SUCCESS(CmCallbackGetKeyObjectIDEx(&g_cm_cookie, post->Object, NULL, &keyName, 0))
            || !keyName)
            return STATUS_SUCCESS;

        if (sd_regkeys_match(keyName)) {
            e = sd_event_new(SD_EV_REGISTRY_SET);
            if (e) {
                e->pid = (ULONG)(ULONG_PTR)PsGetCurrentProcessId();
                sd_copy_ustr(e->image, keyName);
                sd_copy_ustr(e->cmdline, pre->ValueName);
                sd_event_push(e);
            }
        }
        CmCallbackReleaseKeyObjectIDEx(keyName);
    }
    return STATUS_SUCCESS;
}

/* ------------------------------------------------------------------------
 *  Minifilter: report NEW file creations and renames. Post-op only, never
 *  blocks, always returns FLT_POSTOP_FINISHED_PROCESSING.
 * ------------------------------------------------------------------------ */
static void sd_report_file(PFLT_CALLBACK_DATA Data, ULONG kind) {
    PFLT_FILE_NAME_INFORMATION fni = NULL;
    SD_KEVENT* e;
    /* FltGetFileNameInformation needs IRQL <= APC_LEVEL: both callers guarantee it */
    if (!NT_SUCCESS(FltGetFileNameInformation(Data,
            FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT, &fni)))
        return;
    e = sd_event_new(kind);
    if (e) {
        e->pid = (ULONG)(ULONG_PTR)PsGetCurrentProcessId();
        sd_copy_ustr(e->image, &fni->Name);
        sd_event_push(e);
    }
    FltReleaseFileNameInformation(fni);
}

static FLT_PREOP_CALLBACK_STATUS SdFltPreCreate(
    PFLT_CALLBACK_DATA Data, PCFLT_RELATED_OBJECTS Rel, PVOID* CtxOut) {
    ULONG disposition;
    UNREFERENCED_PARAMETER(Rel);
    UNREFERENCED_PARAMETER(CtxOut);
    if (!sd_wants(SD_EV_FILE_CREATE)) return FLT_PREOP_SUCCESS_NO_CALLBACK;
    /* skip kernel-initiated and paging-file opens — we don't want the ring flooded */
    if (Data->RequestorMode == KernelMode) return FLT_PREOP_SUCCESS_NO_CALLBACK;
    if (FlagOn(Data->Iopb->OperationFlags, SL_OPEN_PAGING_FILE)) return FLT_PREOP_SUCCESS_NO_CALLBACK;
    /* FILE_OPEN can never create, overwrite or supersede: no post-op needed */
    disposition = (Data->Iopb->Parameters.Create.Options >> 24) & 0xFF;
    if (disposition == FILE_OPEN) return FLT_PREOP_SUCCESS_NO_CALLBACK;
    return FLT_PREOP_SUCCESS_WITH_CALLBACK;  /* need the post-op to see the outcome */
}

/* post-create always runs at PASSIVE_LEVEL in the originating thread */
static FLT_POSTOP_CALLBACK_STATUS SdFltPostCreate(
    PFLT_CALLBACK_DATA Data, PCFLT_RELATED_OBJECTS Rel, PVOID Ctx, FLT_POST_OPERATION_FLAGS Flags) {
    ULONG_PTR info;
    UNREFERENCED_PARAMETER(Rel);
    UNREFERENCED_PARAMETER(Ctx);

    if (Flags & FLTFL_POST_OPERATION_DRAINING) return FLT_POSTOP_FINISHED_PROCESSING;
    if (!NT_SUCCESS(Data->IoStatus.Status)) return FLT_POSTOP_FINISHED_PROCESSING;
    /* STATUS_REPARSE is a success code whose Information (IO_REPARSE == 0) would
     * read as FILE_SUPERSEDED; nothing was created and the file is not open. */
    if (Data->IoStatus.Status == STATUS_REPARSE) return FLT_POSTOP_FINISHED_PROCESSING;

    info = Data->IoStatus.Information;   /* FILE_CREATED / FILE_OPENED / ... */
    if (info != FILE_CREATED && info != FILE_OVERWRITTEN && info != FILE_SUPERSEDED)
        return FLT_POSTOP_FINISHED_PROCESSING;

    sd_report_file(Data, SD_EV_FILE_CREATE);
    return FLT_POSTOP_FINISHED_PROCESSING;
}

/* Rename: after the rename succeeds, ask for the current path = the NEW name.
 * A post-operation callback may run at DISPATCH_LEVEL in an arbitrary thread,
 * where the name query is not allowed. FLT_PREOP_SYNCHRONIZE makes the filter
 * manager call the post-op at IRQL <= APC_LEVEL in the originating thread.
 * Renames are rare, so the synchronisation costs nothing measurable. */
static FLT_PREOP_CALLBACK_STATUS SdFltPreSetInfo(
    PFLT_CALLBACK_DATA Data, PCFLT_RELATED_OBJECTS Rel, PVOID* CtxOut) {
    FILE_INFORMATION_CLASS cls = Data->Iopb->Parameters.SetFileInformation.FileInformationClass;
    UNREFERENCED_PARAMETER(Rel); UNREFERENCED_PARAMETER(CtxOut);
    if (cls != FileRenameInformation && cls != FileRenameInformationEx)
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    if (!sd_wants(SD_EV_FILE_RENAME)) return FLT_PREOP_SUCCESS_NO_CALLBACK;
    if (Data->RequestorMode == KernelMode) return FLT_PREOP_SUCCESS_NO_CALLBACK;
    if (!FLT_IS_IRP_OPERATION(Data)) return FLT_PREOP_SUCCESS_NO_CALLBACK;
    return FLT_PREOP_SYNCHRONIZE;
}

static FLT_POSTOP_CALLBACK_STATUS SdFltPostSetInfo(
    PFLT_CALLBACK_DATA Data, PCFLT_RELATED_OBJECTS Rel, PVOID Ctx, FLT_POST_OPERATION_FLAGS Flags) {
    UNREFERENCED_PARAMETER(Ctx); UNREFERENCED_PARAMETER(Rel);

    if (Flags & FLTFL_POST_OPERATION_DRAINING) return FLT_POSTOP_FINISHED_PROCESSING;
    if (!NT_SUCCESS(Data->IoStatus.Status)) return FLT_POSTOP_FINISHED_PROCESSING;
    if (KeGetCurrentIrql() > APC_LEVEL) return FLT_POSTOP_FINISHED_PROCESSING;  /* belt and braces */

    sd_report_file(Data, SD_EV_FILE_RENAME);   /* NEW name (post-rename) */
    return FLT_POSTOP_FINISHED_PROCESSING;
}

static NTSTATUS SdFltInstanceSetup(
    PCFLT_RELATED_OBJECTS Rel, FLT_INSTANCE_SETUP_FLAGS Flags,
    DEVICE_TYPE VolDevType, FLT_FILESYSTEM_TYPE VolFsType) {
    UNREFERENCED_PARAMETER(Rel); UNREFERENCED_PARAMETER(Flags);
    UNREFERENCED_PARAMETER(VolDevType); UNREFERENCED_PARAMETER(VolFsType);
    return STATUS_SUCCESS;
}

static NTSTATUS SdFltInstanceQueryTeardown(
    PCFLT_RELATED_OBJECTS Rel, FLT_INSTANCE_QUERY_TEARDOWN_FLAGS Flags) {
    UNREFERENCED_PARAMETER(Rel); UNREFERENCED_PARAMETER(Flags);
    return STATUS_SUCCESS;
}

static NTSTATUS SdFltUnload(FLT_FILTER_UNLOAD_FLAGS Flags);

static const FLT_OPERATION_REGISTRATION SdFltCallbacks[] = {
    { IRP_MJ_CREATE,          0, SdFltPreCreate,  SdFltPostCreate  },
    { IRP_MJ_SET_INFORMATION, 0, SdFltPreSetInfo, SdFltPostSetInfo },
    { IRP_MJ_OPERATION_END }
};

static const FLT_REGISTRATION SdFltReg = {
    sizeof(FLT_REGISTRATION), FLT_REGISTRATION_VERSION, 0,
    NULL,                       /* ContextRegistration */
    SdFltCallbacks,
    SdFltUnload,
    SdFltInstanceSetup,
    SdFltInstanceQueryTeardown,
    NULL, NULL,                 /* InstanceTeardownStart/Complete */
    NULL, NULL, NULL, NULL      /* Generate*Name, NormalizeNameComponent, TransactionNotification */
};

/* ------------------------------------------------------------------------
 *  Version / feature query (SD_IOCTL_GET_INFO).
 *
 *  This driver does not isolate the network: the agent does that itself, with
 *  filters in a session of its own (so they vanish when the agent's service
 *  stops). Therefore no SD_FEAT_ISOLATE_* bit is set and the isolate_* fields
 *  are always zero.
 * ------------------------------------------------------------------------ */
static void sd_fill_info(_Out_ SD_DRIVER_INFO* info) {
    RtlZeroMemory(info, sizeof *info);
    info->size = sizeof *info;
    info->abi = SD_ABI_VERSION;
    info->version = SD_DRV_VER_PACKED;
    info->features = SD_FEAT_CONFIG | SD_FEAT_REG_KEYS | SD_FEAT_KILL_GUARD | SD_FEAT_CREATOR_PID;
    if (g_cb_image) info->features |= SD_FEAT_IMAGE_LOAD;   /* only when Windows took the registration */
    info->isolate_state = SD_ISO_OFF;
    info->config_generation = (ULONG)g_cfg_generation;
}

/* ------------------------------------------------------------------------
 *  Configuration (SD_IOCTL_SET_CONFIG / GET_CONFIG). Kept in memory only: a
 *  freshly loaded driver always starts with the defaults.
 * ------------------------------------------------------------------------ */
static void sd_fill_config(_Out_ SD_CONFIG* cfg) {
    KIRQL irql;
    RtlZeroMemory(cfg, sizeof *cfg);
    cfg->size = sizeof *cfg;
    cfg->event_mask = (ULONG)g_event_mask;
    cfg->access_mask = (ULONG)g_access_mask;
    cfg->flags = (ULONG)g_cfg_flags;
    KeAcquireSpinLock(&g_lock, &irql);
    cfg->ring_capacity = g_cap;
    KeReleaseSpinLock(&g_lock, irql);
    cfg->generation = (ULONG)g_cfg_generation;
}

/* all or nothing: every field is checked before any is applied */
static NTSTATUS sd_config_set(_In_ const SD_CONFIG* cfg) {
    if (cfg->event_mask & ~SD_EV_MASK_KNOWN) return STATUS_NOT_SUPPORTED;
    if (cfg->flags & ~SD_CFG_F_KNOWN) return STATUS_NOT_SUPPORTED;
    /* image loads cannot be asked for when the registration failed at load */
    if ((cfg->event_mask & SD_EV_BIT(SD_EV_IMAGE_LOAD)) && !g_cb_image) return STATUS_NOT_SUPPORTED;
    if (cfg->ring_capacity < SD_RING_MIN || cfg->ring_capacity > SD_RING_MAX)
        return STATUS_INVALID_PARAMETER;
    InterlockedExchange(&g_event_mask, (LONG)cfg->event_mask);
    InterlockedExchange(&g_access_mask, (LONG)cfg->access_mask);
    InterlockedExchange(&g_cfg_flags, (LONG)cfg->flags);
    sd_ring_set_capacity(cfg->ring_capacity);
    InterlockedIncrement(&g_cfg_generation);
    return STATUS_SUCCESS;
}

/* ------------------------------------------------------------------------
 *  Response: terminate a process from the kernel. Input = ULONG pid.
 *  User-mode is the decision-maker; the kernel just does the privileged act.
 *  Two guards stay here, whoever asks:
 *   - a "critical" process (csrss, wininit, smss, ...): terminating it
 *     bugchecks the machine at once;
 *   - a process Windows protects (PP / PPL: the antimalware services, LSA when
 *     it runs protected, ...). User mode cannot terminate those, not even as
 *     SYSTEM. A driver that does it for any administrator turns that boundary
 *     off for every attacker who brings the driver along, so this one refuses.
 *     If the protection cannot be read, the answer is also "no".
 * ------------------------------------------------------------------------ */
static NTSTATUS SdKillPid(ULONG pid) {
    HANDLE h;
    NTSTATUS st;
    CLIENT_ID cid;
    OBJECT_ATTRIBUTES oa;
    ULONG critical = 0;
    UCHAR protection = 0;       /* PS_PROTECTION: 0 = not protected */

    cid.UniqueProcess = (HANDLE)(ULONG_PTR)pid;
    cid.UniqueThread = NULL;
    InitializeObjectAttributes(&oa, NULL, OBJ_KERNEL_HANDLE, NULL, NULL);
    st = ZwOpenProcess(&h, PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION, &oa, &cid);
    if (!NT_SUCCESS(st)) return st;
    if (NT_SUCCESS(ZwQueryInformationProcess(h, ProcessBreakOnTermination,
                                             &critical, sizeof critical, NULL)) && critical) {
        ZwClose(h);
        return STATUS_ACCESS_DENIED;
    }
    st = ZwQueryInformationProcess(h, ProcessProtectionInformation,
                                   &protection, sizeof protection, NULL);
    if (!NT_SUCCESS(st) || protection != 0) {
        ZwClose(h);
        return STATUS_ACCESS_DENIED;
    }
    st = ZwTerminateProcess(h, STATUS_SUCCESS);
    ZwClose(h);
    return st;
}

/* ------------------------------------------------------------------------
 *  Control device
 * ------------------------------------------------------------------------ */
static NTSTATUS SdCreateClose(PDEVICE_OBJECT dev, PIRP Irp) {
    PIO_STACK_LOCATION s = IoGetCurrentIrpStackLocation(Irp);
    NTSTATUS status = STATUS_SUCCESS;
    UNREFERENCED_PARAMETER(dev);

    if (s->MajorFunction == IRP_MJ_CREATE) {
        /* count first, then look at the flag: together with the opposite order
         * in SdFltUnload either the unload sees this handle or this open fails */
        InterlockedIncrement(&g_open_handles);
        if (InterlockedCompareExchange(&g_unloading, 0, 0)) {
            InterlockedDecrement(&g_open_handles);   /* a failed create gets no IRP_MJ_CLOSE */
            status = STATUS_DELETE_PENDING;
        }
    } else if (s->MajorFunction == IRP_MJ_CLOSE) {
        InterlockedDecrement(&g_open_handles);
    }
    Irp->IoStatus.Status = status;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return status;
}

static NTSTATUS SdIoctl(PDEVICE_OBJECT dev, PIRP Irp) {
    PIO_STACK_LOCATION s = IoGetCurrentIrpStackLocation(Irp);
    PVOID buf = Irp->AssociatedIrp.SystemBuffer;
    ULONG inlen = s->Parameters.DeviceIoControl.InputBufferLength;
    ULONG outlen = s->Parameters.DeviceIoControl.OutputBufferLength;
    NTSTATUS status = STATUS_INVALID_DEVICE_REQUEST;
    ULONG info = 0;
    UNREFERENCED_PARAMETER(dev);

    /* the driver is being torn down: nothing below may run any more */
    if (!ExAcquireRundownProtection(&g_rundown)) {
        status = STATUS_DELETE_PENDING;
        goto complete_norundown;
    }
    /* every request here comes straight from a user thread; the kill uses Zw*,
     * which needs PASSIVE_LEVEL */
    if (KeGetCurrentIrql() != PASSIVE_LEVEL) {
        status = STATUS_INVALID_DEVICE_STATE;
        goto complete;
    }

    switch (s->Parameters.DeviceIoControl.IoControlCode) {
    case SD_IOCTL_GET_EVENTS: {
        SD_KEVENT* out = (SD_KEVENT*)buf;
        ULONG cap = outlen / sizeof(SD_KEVENT);
        ULONG got = 0;
        if (out) {
            while (got < cap) {
                SD_KEVENT* e = sd_event_pop();
                if (!e) break;
                RtlCopyMemory(&out[got++], e, sizeof *e);
                ExFreeToLookasideListEx(&g_ev_pool, e);
            }
        }
        info = got * sizeof(SD_KEVENT);
        status = STATUS_SUCCESS;
        break;
    }
    case SD_IOCTL_GET_DROPPED:
        if (buf && outlen >= sizeof(LONG)) {
            *(LONG*)buf = g_dropped;
            info = sizeof(LONG);
            status = STATUS_SUCCESS;
        } else {
            status = STATUS_BUFFER_TOO_SMALL;
        }
        break;

    case SD_IOCTL_KILL: {
        ULONG pid;
        if (!buf || inlen < sizeof(ULONG)) { status = STATUS_INVALID_PARAMETER; break; }
        pid = *(ULONG*)buf;
        /* refuse absurd targets (System=4, Idle=0) — never kill these */
        if (pid < 8) { status = STATUS_ACCESS_DENIED; break; }
        status = SdKillPid(pid);
        break;
    }

    /* Isolation left the driver in ABI 3. The two codes stay known so that an
     * agent written for an older driver gets a clear answer:
     *   "isolate"  -> STATUS_NOT_SUPPORTED: never report success for a block
     *                 that is not there;
     *   "restore"  -> STATUS_SUCCESS: nothing of ours is blocking the network. */
    case SD_IOCTL_ISOLATE: {
        if (!buf || inlen < sizeof(ULONG)) { status = STATUS_INVALID_PARAMETER; break; }
        status = (*(ULONG*)buf) ? STATUS_NOT_SUPPORTED : STATUS_SUCCESS;
        break;
    }

    case SD_IOCTL_GET_INFO: {
        SD_DRIVER_INFO di;
        if (!buf || outlen < SD_DRIVER_INFO_MIN) { status = STATUS_BUFFER_TOO_SMALL; break; }
        sd_fill_info(&di);
        info = outlen < sizeof di ? outlen : (ULONG)sizeof di;
        di.size = info;
        RtlCopyMemory(buf, &di, info);
        status = STATUS_SUCCESS;
        break;
    }

    case SD_IOCTL_SET_CONFIG: {
        SD_CONFIG cfg;
        if (!buf || inlen < sizeof cfg) { status = STATUS_INVALID_PARAMETER; break; }
        /* copied out of the system buffer first: the same buffer is the output */
        RtlCopyMemory(&cfg, buf, sizeof cfg);
        if (cfg.size < sizeof cfg || cfg.size > inlen) { status = STATUS_INVALID_PARAMETER; break; }
        status = sd_config_set(&cfg);
        if (NT_SUCCESS(status) && outlen >= sizeof cfg) {
            sd_fill_config(&cfg);
            RtlCopyMemory(buf, &cfg, sizeof cfg);
            info = sizeof cfg;
        }
        break;
    }

    case SD_IOCTL_GET_CONFIG: {
        SD_CONFIG cfg;
        if (!buf || outlen < sizeof cfg) { status = STATUS_BUFFER_TOO_SMALL; break; }
        sd_fill_config(&cfg);
        RtlCopyMemory(buf, &cfg, sizeof cfg);
        info = sizeof cfg;
        status = STATUS_SUCCESS;
        break;
    }

    case SD_IOCTL_SET_REG_KEYS:
        if (!buf) { status = STATUS_INVALID_PARAMETER; break; }
        status = sd_regkeys_set(buf, inlen);
        break;

    case SD_IOCTL_GET_REG_KEYS: {
        SD_REG_KEYS* out = (SD_REG_KEYS*)buf;
        if (!out || outlen < sizeof *out) { status = STATUS_BUFFER_TOO_SMALL; break; }
        RtlZeroMemory(out, sizeof *out);
        out->size = sizeof *out;
        FltAcquirePushLockShared(&g_regkeys_lock);
        out->count = g_regkeys_count;
        RtlCopyMemory(out->key, g_regkeys, sizeof g_regkeys);
        FltReleasePushLock(&g_regkeys_lock);
        info = sizeof *out;
        status = STATUS_SUCCESS;
        break;
    }

    case SD_IOCTL_ISOLATE_EX: {
        struct { ULONG size, state, flags, count; } h;
        if (!buf || inlen < SD_ISOLATE_REQUEST_HEADER) { status = STATUS_INVALID_PARAMETER; break; }
        /* the header is copied out of the system buffer before the same buffer
         * is reused for the optional output */
        RtlCopyMemory(&h, buf, sizeof h);
        if (h.size < SD_ISOLATE_REQUEST_HEADER || h.size > inlen || h.state > 1) {
            status = STATUS_INVALID_PARAMETER;
            break;
        }
        status = h.state ? STATUS_NOT_SUPPORTED : STATUS_SUCCESS;
        if (NT_SUCCESS(status) && outlen >= SD_DRIVER_INFO_MIN) {
            SD_DRIVER_INFO di;   /* as before: the state after the call (always "off") */
            sd_fill_info(&di);
            info = outlen < sizeof di ? outlen : (ULONG)sizeof di;
            di.size = info;
            RtlCopyMemory(buf, &di, info);
        }
        break;
    }
    }

complete:
    ExReleaseRundownProtection(&g_rundown);
complete_norundown:
    Irp->IoStatus.Status = status;
    Irp->IoStatus.Information = info;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return status;
}

/* ------------------------------------------------------------------------
 *  Teardown. Reached from the filter manager's unload callback (the normal
 *  path: once FltRegisterFilter succeeded the filter manager owns the unload
 *  and DriverUnload is not what runs), from DriverUnload (no minifilter), and
 *  from a failing DriverEntry. Safe to call twice.
 * ------------------------------------------------------------------------ */
static void sd_teardown(void) {
    SD_KEVENT* e;

    if (g_torn_down) return;
    g_torn_down = TRUE;
    InterlockedExchange(&g_unloading, 1);

    /* 1) no IOCTL is running after this, and none will start */
    ExWaitForRundownProtectionRelease(&g_rundown);

    /* 2) unregister every callback: after each returns none is in flight */
    if (g_flt)           { FltUnregisterFilter(g_flt); g_flt = NULL; }
    if (g_cm_registered) { CmUnRegisterCallback(g_cm_cookie); g_cm_registered = FALSE; }
    if (g_ob_handle)     { ObUnRegisterCallbacks(g_ob_handle); g_ob_handle = NULL; }
    if (g_cb_proc)       { PsSetCreateProcessNotifyRoutineEx(SdProcNotify, TRUE); g_cb_proc = FALSE; }
    if (g_cb_thread)     { PsRemoveCreateThreadNotifyRoutine(SdThreadNotify); g_cb_thread = FALSE; }
    if (g_cb_image)      { PsRemoveLoadImageNotifyRoutine(SdImageNotify); g_cb_image = FALSE; }

    /* 3) the control device */
    if (g_symlink_created) { IoDeleteSymbolicLink(&g_symlink); g_symlink_created = FALSE; }
    if (g_device)          { IoDeleteDevice(g_device); g_device = NULL; }

    /* 4) memory: nothing can produce or consume events any more */
    if (g_ev_pool_ready) {
        while ((e = sd_event_pop()) != NULL) ExFreeToLookasideListEx(&g_ev_pool, e);
        ExDeleteLookasideListEx(&g_ev_pool);
        g_ev_pool_ready = FALSE;
    }
    if (g_regkeys_lock_ready) { FltDeletePushLock(&g_regkeys_lock); g_regkeys_lock_ready = FALSE; }
}

/* fltmc unload / FilterUnload are optional requests: refuse them while the
 * agent holds the device open. `sc stop` is mandatory. */
static NTSTATUS SdFltUnload(FLT_FILTER_UNLOAD_FLAGS Flags) {
    InterlockedExchange(&g_unloading, 1);
    if (!FlagOn(Flags, FLTFL_FILTER_UNLOAD_MANDATORY) &&
        InterlockedCompareExchange(&g_open_handles, 0, 0) > 0) {
        InterlockedExchange(&g_unloading, 0);
        return STATUS_FLT_DO_NOT_DETACH;
    }
    sd_teardown();
    return STATUS_SUCCESS;
}

static void SdUnload(PDRIVER_OBJECT drv) {
    UNREFERENCED_PARAMETER(drv);
    sd_teardown();
}

NTSTATUS DriverEntry(PDRIVER_OBJECT drv, PUNICODE_STRING reg) {
    NTSTATUS status;
    UNICODE_STRING devname;

    /* state that callbacks and IOCTLs rely on comes first */
    UNREFERENCED_PARAMETER(reg);
    KeInitializeSpinLock(&g_lock);
    ExInitializeRundownProtection(&g_rundown);
    FltInitializePushLock(&g_regkeys_lock);
    g_regkeys_lock_ready = TRUE;
    sd_regkeys_defaults();

    status = ExInitializeLookasideListEx(&g_ev_pool, NULL, NULL, NonPagedPoolNx, 0,
                                         sizeof(SD_KEVENT), SD_TAG, 0);
    if (!NT_SUCCESS(status)) { sd_teardown(); return status; }
    g_ev_pool_ready = TRUE;

    /* SYSTEM and Administrators only. A plain IoCreateDevice would get the
     * default descriptor, which lets every user open the device and drain (i.e.
     * steal and read) the event stream. */
    RtlInitUnicodeString(&devname, SD_NT_DEVICE);
    status = IoCreateDeviceSecure(drv, 0, &devname, FILE_DEVICE_UNKNOWN,
                                  FILE_DEVICE_SECURE_OPEN, FALSE,
                                  &SDDL_DEVOBJ_SYS_ALL_ADM_ALL, &SD_DEVICE_CLASS_GUID, &g_device);
    if (!NT_SUCCESS(status)) { g_device = NULL; sd_teardown(); return status; }

    RtlInitUnicodeString(&g_symlink, SD_NT_SYMLINK);
    status = IoCreateSymbolicLink(&g_symlink, &devname);
    if (!NT_SUCCESS(status)) { sd_teardown(); return status; }
    g_symlink_created = TRUE;

    drv->DriverUnload = SdUnload;
    drv->MajorFunction[IRP_MJ_CREATE] = SdCreateClose;
    drv->MajorFunction[IRP_MJ_CLEANUP] = SdCreateClose;
    drv->MajorFunction[IRP_MJ_CLOSE] = SdCreateClose;
    drv->MajorFunction[IRP_MJ_DEVICE_CONTROL] = SdIoctl;

    status = PsSetCreateProcessNotifyRoutineEx(SdProcNotify, FALSE);
    if (!NT_SUCCESS(status)) { sd_teardown(); return status; }
    g_cb_proc = TRUE;

    /* thread-create is a bonus signal; its failure is non-fatal */
    if (NT_SUCCESS(PsSetCreateThreadNotifyRoutine(SdThreadNotify)))
        g_cb_thread = TRUE;

    /* image loads: reported only once an agent asks (the routine returns at once
     * until then). Non-fatal; without it SD_FEAT_IMAGE_LOAD is not announced. */
    if (NT_SUCCESS(PsSetLoadImageNotifyRoutine(SdImageNotify)))
        g_cb_image = TRUE;

    /* object callback for cross-process handle access (LSASS dump detection).
     * non-fatal: an altitude collision must not stop the core collector. */
    {
        OB_OPERATION_REGISTRATION op;
        OB_CALLBACK_REGISTRATION cb;
        RtlZeroMemory(&op, sizeof op);
        op.ObjectType = PsProcessType;
        op.Operations = OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE;
        op.PreOperation = SdPreOp;
        RtlZeroMemory(&cb, sizeof cb);
        cb.Version = OB_FLT_REGISTRATION_VERSION;
        cb.OperationRegistrationCount = 1;
        RtlInitUnicodeString(&cb.Altitude, L"385201");
        cb.OperationRegistration = &op;
        if (!NT_SUCCESS(ObRegisterCallbacks(&cb, &g_ob_handle)))
            g_ob_handle = NULL;
    }

    /* registry callback (persistence hunting). Non-fatal on failure. */
    {
        UNICODE_STRING alt;
        RtlInitUnicodeString(&alt, L"385200");
        if (NT_SUCCESS(CmRegisterCallbackEx(SdRegNotify, &alt, drv, NULL, &g_cm_cookie, NULL)))
            g_cm_registered = TRUE;
    }

    /* minifilter for file creates (ransomware/dropper hunting). Non-fatal. */
    {
        NTSTATUS ff = FltRegisterFilter(drv, &SdFltReg, &g_flt);
        if (NT_SUCCESS(ff)) {
            if (!NT_SUCCESS(FltStartFiltering(g_flt))) {
                FltUnregisterFilter(g_flt);
                g_flt = NULL;
            }
        } else {
            g_flt = NULL;
        }
    }

    return STATUS_SUCCESS;
}
