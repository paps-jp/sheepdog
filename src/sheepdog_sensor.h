/* Wire format shared between the kernel sensor driver and the user-mode agent.
 * Keep this tiny and stable: it is an ABI contract crossing the kernel boundary.
 *
 * The includer must have CTL_CODE etc. available:
 *   - kernel: #include <ntddk.h>
 *   - user:   #include <windows.h> + <winioctl.h>
 *
 * Compatibility rules:
 *   - IOCTL codes 0x800-0x803 never change meaning. A driver that does not know
 *     a code fails it with STATUS_INVALID_DEVICE_REQUEST (Win32 error 1,
 *     ERROR_INVALID_FUNCTION). That is how a new agent recognises an old driver.
 *   - Before using anything added after ABI 1, ask with SD_IOCTL_GET_INFO and
 *     look at `features`. Decide by the feature bit, never by comparing `abi`:
 *     a later driver may drop something an earlier one had (ABI 3 did).
 *   - A feature bit, an IOCTL code and a flag bit are never reused for another
 *     meaning, also not after the thing they stood for is gone.
 *   - Structures only grow at the end. Each carries its own `size`; the driver
 *     fills / reads at most that many bytes.
 */
#ifndef SHEEPDOG_SENSOR_H
#define SHEEPDOG_SENSOR_H

#define SD_NT_DEVICE   L"\\Device\\sheepdogsensor"
#define SD_NT_SYMLINK  L"\\DosDevices\\sheepdogsensor"
#define SD_WIN32_PATH  L"\\\\.\\sheepdogsensor"

/* ABI 1 = drivers 1.0.0.0 / 1.0.1.0 (IOCTL 0x800-0x803 only, no GET_INFO).
 * ABI 2 = driver 1.0.2.0 (test builds only, never released): GET_INFO,
 *         ISOLATE_EX (allow list + persistence).
 * ABI 3 = driver 1.1.0.0: the driver no longer isolates the network. The agent
 *         does it from user mode. No SD_FEAT_ISOLATE_* bit is set, the
 *         isolate_* fields of SD_DRIVER_INFO are 0, and the registry values
 *         below are neither read nor written. Events and the kill are unchanged.
 *         New: what is watched can be tuned (SD_FEAT_CONFIG, SD_FEAT_REG_KEYS).
 *         An agent that never sends a configuration gets exactly the ABI 2
 *         monitoring. The kill refuses processes that Windows protects
 *         (SD_FEAT_KILL_GUARD). A process_create event names the process that
 *         really made it (SD_FEAT_CREATOR_PID). Image loads can be reported
 *         (SD_FEAT_IMAGE_LOAD); they are OFF until an agent asks for them.
 *         All of this went into 1.1.0.0 before it was first submitted, so the
 *         ABI number did not move; the feature bits tell. */
#define SD_ABI_VERSION 3

/* pull events (drain the kernel ring). METHOD_BUFFERED = no user-pointer deref
 * in kernel (BSOD-safe). Output buffer = array of SD_KEVENT. */
#define SD_IOCTL_GET_EVENTS  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_BUFFERED, FILE_READ_DATA)
/* return dropped-event counter (ULONG) so user-mode can surface backpressure */
#define SD_IOCTL_GET_DROPPED CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_READ_DATA)
/* response: terminate a process from the kernel. Input buffer = ULONG pid.
 * User-mode decides; the kernel only executes the kill. Refused with
 * ERROR_ACCESS_DENIED (5), whoever asks: pid < 8, a critical process (its end
 * would bugcheck the PC) and - with SD_FEAT_KILL_GUARD - a process that
 * Windows protects (PP / PPL, e.g. the antimalware services). */
#define SD_IOCTL_KILL        CTL_CODE(FILE_DEVICE_UNKNOWN, 0x802, METHOD_BUFFERED, FILE_WRITE_DATA)
/* response: host isolation via WFP kernel client, the ABI 1 form. Input buffer
 * = ULONG state (1 = isolate, 0 = restore).
 *   - ABI 1 driver: blocks every new IPv4/IPv6 flow, loopback included.
 *   - ABI 2 driver: same as SD_IOCTL_ISOLATE_EX with flags
 *     SD_ISOLATE_F_ADDRCONF | SD_ISOLATE_F_DNS, no endpoints, NOT persistent.
 *   - ABI 3 driver: retired. state 1 fails with STATUS_NOT_SUPPORTED (Win32
 *     error 50) and blocks nothing; state 0 succeeds and does nothing. */
#define SD_IOCTL_ISOLATE     CTL_CODE(FILE_DEVICE_UNKNOWN, 0x803, METHOD_BUFFERED, FILE_WRITE_DATA)

/* ---- ABI 2 and later ---- */

/* version / feature / isolation-state query. Output buffer = SD_DRIVER_INFO
 * (at least the first 16 bytes; the driver fills min(buffer, what it knows)
 * and reports the count in `size`). Works on a read-only or a write-only handle. */
#define SD_IOCTL_GET_INFO    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x804, METHOD_BUFFERED, FILE_ANY_ACCESS)
/* response: host isolation with an allow list. Input buffer = SD_ISOLATE_REQUEST
 * (header + `count` endpoints; trailing unused endpoints may be omitted).
 * Optional output buffer = SD_DRIVER_INFO describing the state after the call.
 * Sending state=1 while already isolated replaces the allow list atomically.
 * Only for a driver that reports SD_FEAT_ISOLATE_EX (ABI 2). An ABI 3 driver
 * answers it like SD_IOCTL_ISOLATE: state 1 -> error 50, state 0 -> success. */
#define SD_IOCTL_ISOLATE_EX  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x805, METHOD_BUFFERED, FILE_WRITE_DATA)

/* ---- ABI 3: tuning what is watched ----
 * Nothing here adds a power to the driver: it only narrows or widens what the
 * existing callbacks report. The configuration lives in the driver's memory
 * only. It is back at the defaults after the driver is unloaded or the machine
 * restarts, so the agent sends it every time it starts (SD_DRIVER_INFO.
 * config_generation == 0 tells it that the driver has the defaults). */

/* set the configuration. Input = SD_CONFIG. Optional output = the SD_CONFIG in
 * effect after the call. All or nothing: a value the driver cannot honour fails
 * the call and changes nothing.
 *   unknown bit in event_mask or flags   -> STATUS_NOT_SUPPORTED     (Win32 50)
 *   ring_capacity out of range, bad size -> STATUS_INVALID_PARAMETER (Win32 87) */
#define SD_IOCTL_SET_CONFIG   CTL_CODE(FILE_DEVICE_UNKNOWN, 0x806, METHOD_BUFFERED, FILE_WRITE_DATA)
/* read the configuration in effect. Output = SD_CONFIG. */
#define SD_IOCTL_GET_CONFIG   CTL_CODE(FILE_DEVICE_UNKNOWN, 0x807, METHOD_BUFFERED, FILE_ANY_ACCESS)
/* replace the list of registry places whose value writes are reported. Input =
 * SD_REG_KEYS (header + `count` entries; unused trailing entries may be
 * omitted). The whole list is replaced at once. A malformed list (count 0 or
 * above SD_REG_KEYS_MAX, an entry that is empty or has no terminating NUL)
 * fails with STATUS_INVALID_PARAMETER and changes nothing. */
#define SD_IOCTL_SET_REG_KEYS CTL_CODE(FILE_DEVICE_UNKNOWN, 0x808, METHOD_BUFFERED, FILE_WRITE_DATA)
/* read the list in effect. Output = SD_REG_KEYS (the full structure). */
#define SD_IOCTL_GET_REG_KEYS CTL_CODE(FILE_DEVICE_UNKNOWN, 0x809, METHOD_BUFFERED, FILE_ANY_ACCESS)

/* SD_DRIVER_INFO.features. An ABI 3 driver sets none of the three ISOLATE bits. */
#define SD_FEAT_ISOLATE_EX        0x00000001UL  /* SD_IOCTL_ISOLATE_EX exists */
#define SD_FEAT_ISOLATE_ALLOWLIST 0x00000002UL  /* endpoints + loopback/addrconf/DNS exceptions */
#define SD_FEAT_ISOLATE_PERSIST   0x00000004UL  /* SD_ISOLATE_F_PERSIST survives a reboot */
#define SD_FEAT_CONFIG            0x00000010UL  /* SD_IOCTL_SET_CONFIG / GET_CONFIG exist */
#define SD_FEAT_REG_KEYS          0x00000020UL  /* SD_IOCTL_SET_REG_KEYS / GET_REG_KEYS exist */
#define SD_FEAT_KILL_GUARD        0x00000040UL  /* SD_IOCTL_KILL refuses protected processes (PP / PPL) */
#define SD_FEAT_CREATOR_PID       0x00000080UL  /* process_create: `extra` = pid of the process that made the call */
#define SD_FEAT_IMAGE_LOAD        0x00000100UL  /* SD_EV_IMAGE_LOAD and SD_CFG_F_IMAGE_KERNEL_ONLY exist */

/* SD_ISOLATE_REQUEST.flags. Loopback is always allowed by an ABI 2 driver.
 * A driver rejects flag bits it does not know (STATUS_NOT_SUPPORTED). */
#define SD_ISOLATE_F_ADDRCONF 0x00000001UL  /* DHCPv4, DHCPv6, IPv6 neighbor/router discovery */
#define SD_ISOLATE_F_DNS      0x00000002UL  /* outbound UDP/TCP to remote port 53 (any server) */
#define SD_ISOLATE_F_PERSIST  0x00000004UL  /* record in the registry; re-apply after a reboot */
#define SD_ISOLATE_F_KNOWN    0x00000007UL

/* SD_DRIVER_INFO.isolate_state */
#define SD_ISO_OFF     0   /* not isolated */
#define SD_ISO_ON      1   /* filters are in place */
#define SD_ISO_PENDING 2   /* isolation is wanted but the filters are NOT in place
                              (the filter engine is not running yet, or adding
                              them failed: see apply_status) */

/* SD_DRIVER_INFO.isolate_info */
#define SD_ISO_I_PERSISTED 0x00000001UL  /* the registry holds this state (survives reboot) */
#define SD_ISO_I_RESTORED  0x00000002UL  /* this state came from the registry at driver load */
#define SD_ISO_I_FALLBACK  0x00000004UL  /* the stored allow list was unreadable; base exceptions only */

#define SD_ISOLATE_MAX_ENDPOINTS 16

#define SD_STR_MAX 512   /* WCHARs incl NUL; strings are truncated to fit */

/* event kinds */
#define SD_EV_PROCESS_CREATE 1
#define SD_EV_PROCESS_EXIT   2
#define SD_EV_THREAD_CREATE  3
#define SD_EV_PROCESS_ACCESS 4   /* cross-process handle open w/ dangerous rights */
#define SD_EV_REGISTRY_SET   5   /* RegSetValue (persistence hunting) */
#define SD_EV_FILE_CREATE    6   /* new file created (ransomware/dropper hunting) */
#define SD_EV_FILE_RENAME    7   /* file rename (ransomware extension flip)     */
#define SD_EV_IMAGE_LOAD     8   /* an image was mapped: EXE, DLL or driver. Many per
                                    process start, so OFF by default (SD_FEAT_IMAGE_LOAD) */

/* SD_CONFIG.event_mask: one bit per event kind. A kind added later is OFF until
 * an agent that knows it asks for it. */
#define SD_EV_BIT(kind)        (1UL << ((kind) - 1))
#define SD_EV_MASK_KNOWN       0x000000FFUL   /* kinds 1..8 */
#define SD_EV_MASK_DEFAULT     0x0000007FUL   /* what a driver reports before any SD_IOCTL_SET_CONFIG (1..7) */
/* SD_CONFIG.flags. A driver rejects bits it does not know (STATUS_NOT_SUPPORTED). */
#define SD_CFG_F_IMAGE_KERNEL_ONLY 0x00000001UL /* image_load: report drivers only (kernel-mode images) */
#define SD_CFG_F_KNOWN             0x00000001UL
/* SD_KEVENT.access of an image_load event is IMAGE_INFO.Properties as Windows
 * hands it to the driver. The bits an agent may want: */
#define SD_IMG_KERNEL          0x00000100UL   /* SystemModeImage: a driver */
#define SD_IMG_SIGLEVEL(p)     (((p) >> 12) & 0xFUL)  /* ImageSignatureLevel (SE_SIGNING_LEVEL_*), 0 = unchecked */
#define SD_IMG_SIGTYPE(p)      (((p) >> 16) & 0x7UL)  /* ImageSignatureType (SE_IMAGE_SIGNATURE_*) */
/* SD_CONFIG.access_mask default: PROCESS_VM_READ | VM_WRITE | VM_OPERATION |
 * CREATE_THREAD | DUP_HANDLE. An open of another process is reported when it
 * asks for at least one of the rights in the mask. */
#define SD_ACCESS_MASK_DEFAULT 0x0000007AUL
/* SD_CONFIG.ring_capacity: events held for the agent before the oldest one is
 * dropped (each event is 2080 bytes of non-paged memory while it waits). */
#define SD_RING_MIN            256
#define SD_RING_MAX            8192
#define SD_RING_DEFAULT        256
/* SD_REG_KEYS */
#define SD_REG_KEYS_MAX        64    /* entries */
#define SD_REG_KEY_CHARS       128   /* WCHARs per entry, terminating NUL included */

#pragma pack(push, 8)
typedef struct _SD_KEVENT {
    unsigned long      kind;
    unsigned long      pid;        /* subject: created/target/accessed process.
                                      image_load: the process it was mapped into, 0 = a driver */
    unsigned long      ppid;       /* parent (process_create): what the new process calls its
                                      parent. The caller of CreateProcess can choose it */
    unsigned long      extra;      /* thread_create/process_access: source(creator) pid.
                                      process_create with SD_FEAT_CREATOR_PID: the process that
                                      really made the call (differs from ppid when the parent
                                      was chosen); 0 from a driver without that feature */
    unsigned long      access;     /* process_access: desired access mask.
                                      image_load: IMAGE_INFO.Properties (SD_IMG_*) */
    unsigned long long time100ns;  /* KeQuerySystemTime (100ns units since 1601) */
    wchar_t            image[SD_STR_MAX];    /* process image path (process_create), image path
                                                (image_load; may be empty when Windows has none) */
    wchar_t            cmdline[SD_STR_MAX];  /* command line (process_create) */
} SD_KEVENT;

/* One remote endpoint that stays reachable while isolated (outbound only: the
 * machine may connect TO it). Typically the management server. 24 bytes. */
typedef struct _SD_ISOLATE_ENDPOINT {
    unsigned char  family;     /* 4 = IPv4, 6 = IPv6 */
    unsigned char  protocol;   /* 6 = TCP, 17 = UDP, 0 = any */
    unsigned short port;       /* remote port, host byte order; 0 = any */
    unsigned char  addr[16];   /* network byte order; IPv4 uses addr[0..3] */
    unsigned long  reserved;   /* 0 */
} SD_ISOLATE_ENDPOINT;

/* Input of SD_IOCTL_ISOLATE_EX. 16-byte header + up to 16 endpoints = 400 bytes. */
typedef struct _SD_ISOLATE_REQUEST {
    unsigned long size;        /* bytes the caller sends: 16 + count * 24 or more */
    unsigned long state;       /* 1 = isolate, 0 = restore (flags/endpoints ignored) */
    unsigned long flags;       /* SD_ISOLATE_F_* */
    unsigned long count;       /* endpoints that follow, 0..SD_ISOLATE_MAX_ENDPOINTS */
    SD_ISOLATE_ENDPOINT ep[SD_ISOLATE_MAX_ENDPOINTS];
} SD_ISOLATE_REQUEST;

#define SD_ISOLATE_REQUEST_HEADER 16   /* bytes before ep[] */

/* Output of SD_IOCTL_GET_INFO (and optionally of SD_IOCTL_ISOLATE_EX). 48 bytes. */
typedef struct _SD_DRIVER_INFO {
    unsigned long size;            /* bytes the driver filled in */
    unsigned long abi;             /* SD_ABI_VERSION of the driver */
    unsigned long version;         /* a.b.c.d packed as (a<<24)|(b<<16)|(c<<8)|d */
    unsigned long features;        /* SD_FEAT_* */
    unsigned long isolate_state;   /* SD_ISO_OFF / SD_ISO_ON / SD_ISO_PENDING */
    unsigned long isolate_flags;   /* SD_ISOLATE_F_* in effect */
    unsigned long isolate_count;   /* endpoints in effect */
    unsigned long isolate_info;    /* SD_ISO_I_* */
    long          apply_status;    /* NTSTATUS of the last attempt to add the filters */
    long          persist_status;  /* NTSTATUS of the last registry write */
    unsigned long config_generation; /* ABI 3: configurations accepted since the driver was
                                        loaded; 0 = defaults. (0 in ABI 2, where it was reserved) */
    unsigned long reserved;        /* 0 */
} SD_DRIVER_INFO;

#define SD_DRIVER_INFO_MIN 16      /* smallest output buffer GET_INFO accepts */

/* Input of SD_IOCTL_SET_CONFIG, output of SD_IOCTL_GET_CONFIG. 32 bytes. */
typedef struct _SD_CONFIG {
    unsigned long size;            /* bytes the caller sends / the driver filled in */
    unsigned long event_mask;      /* SD_EV_BIT(kind) set = report that kind */
    unsigned long access_mask;     /* process_access: rights worth reporting (any value) */
    unsigned long ring_capacity;   /* SD_RING_MIN..SD_RING_MAX */
    unsigned long flags;           /* SD_CFG_F_*; 0 = the default */
    unsigned long generation;      /* out: same as SD_DRIVER_INFO.config_generation; ignored on input */
    unsigned long reserved[2];     /* 0 */
} SD_CONFIG;

/* Input of SD_IOCTL_SET_REG_KEYS, output of SD_IOCTL_GET_REG_KEYS.
 * 16-byte header + up to 64 entries of 256 bytes = 16400 bytes.
 * A successful registry value write is reported when the full path of its key
 * (\REGISTRY\MACHINE\... or \REGISTRY\USER\<sid>\...) contains one of the
 * entries; the comparison ignores the case of A-Z. */
typedef struct _SD_REG_KEYS {
    unsigned long size;            /* bytes the caller sends: 16 + count * 256 or more */
    unsigned long count;           /* entries that follow, 1..SD_REG_KEYS_MAX */
    unsigned long reserved[2];     /* 0 */
    wchar_t       key[SD_REG_KEYS_MAX][SD_REG_KEY_CHARS];
} SD_REG_KEYS;

#define SD_REG_KEYS_HEADER 16      /* bytes before key[] */
#pragma pack(pop)

/* layout guards: these sizes are the ABI */
typedef char sd_abi_check_endpoint[(sizeof(SD_ISOLATE_ENDPOINT) == 24) ? 1 : -1];
typedef char sd_abi_check_request [(sizeof(SD_ISOLATE_REQUEST) == 400) ? 1 : -1];
typedef char sd_abi_check_info    [(sizeof(SD_DRIVER_INFO) == 48) ? 1 : -1];
typedef char sd_abi_check_config  [(sizeof(SD_CONFIG) == 32) ? 1 : -1];
typedef char sd_abi_check_regkeys [(sizeof(SD_REG_KEYS) == 16400) ? 1 : -1];

/* Where an ABI 2 driver records a persistent isolation (K2). An administrator
 * can clear it by hand: set IsolateState to 0 and reboot (see the notes).
 * An ABI 3 driver ignores these values; the agent's installer should delete
 * them so that a 1.0.2.0 test build loaded later does not isolate again. */
#define SD_REG_PARAMETERS    L"Parameters"       /* under ...\Services\sheepdogsensor */
#define SD_REG_ISOLATE_STATE L"IsolateState"     /* REG_DWORD 0 / 1 */
#define SD_REG_ISOLATE_CFG   L"IsolateConfig"    /* REG_BINARY SD_ISOLATE_REQUEST */

#endif /* SHEEPDOG_SENSOR_H */
