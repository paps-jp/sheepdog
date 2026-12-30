#define _CRT_SECURE_NO_WARNINGS
#include "sheepdog.h"
#include <string.h>
#include <stdlib.h>

char g_rules_path[MAX_PATH];
char g_out_path[MAX_PATH];
char g_spool_path[MAX_PATH];
char g_status_path[MAX_PATH];
char g_channel[256];

static void exe_dir(char* out, int n) {
    char path[MAX_PATH];
    char* slash;
    GetModuleFileNameA(NULL, path, MAX_PATH);
    slash = strrchr(path, '\\');
    if (slash) *slash = 0;
    sd_copy(out, n, path);
}

static void default_paths(void) {
    char dir[MAX_PATH];
    exe_dir(dir, sizeof dir);
    if (!g_rules_path[0]) snprintf(g_rules_path, sizeof g_rules_path, "%s\\rules\\sheepdog.rules", dir);
    {
        /* installed layout: alerts and the upload queue live in data\ (SYSTEM and
         * Administrators only). A plain checkout keeps them beside the exe. */
        char data[MAX_PATH];
        DWORD attr;
        snprintf(data, sizeof data, "%s\\data", dir);
        attr = GetFileAttributesA(data);
        if (attr == INVALID_FILE_ATTRIBUTES || !(attr & FILE_ATTRIBUTE_DIRECTORY)) {
            /* The installed copy never falls back to the folder every user can
             * read: if data\ has gone, make it again (closed) and keep using it. */
            char inst[MAX_PATH];
            if (sd_install_dir(inst, sizeof inst) && sd_same_dir(inst, dir)) sd_make_data_dir(dir);
            else sd_copy(data, sizeof data, dir);
        }
        if (!g_out_path[0])   snprintf(g_out_path, sizeof g_out_path, "%s\\alerts.jsonl", data);
        if (!g_spool_path[0]) snprintf(g_spool_path, sizeof g_spool_path, "%s\\spool.jsonl", data);
    }
    if (!g_status_path[0]) snprintf(g_status_path, sizeof g_status_path, "%s\\status.json", dir);
    if (!g_channel[0])    sd_copy(g_channel, sizeof g_channel, "Microsoft-Windows-Sysmon/Operational");
}

static void usage(void) {
    fprintf(stderr,
        "sheepdog - lightweight Windows EDR agent\n\n"
        "  sheepdogw setup [--server <url>]  setup window: asks for the registration code,\n"
        "                              then installs to Program Files and starts (admin)\n"
        "                              (the address also comes from server.txt beside the exe)\n"
        "  sheepdog setup --quiet [--server <url>] [--token <code>]\n"
        "                              the same with no window (scripted roll-out; omit\n"
        "                              --token to keep an existing registration; --token local =\n"
        "                              use it without registering: nothing found is sent)\n"
        "  sheepdog uninstall [--quiet] remove everything: service, kernel sensor, files\n"
        "                              (asks and elevates; --quiet needs admin and asks nothing)\n"
        "  sheepdog enroll --server <url> --token <tok>   register with the console (admin)\n"
        "  sheepdog tray               system tray helper (runs in the user session)\n"
        "  sheepdog console            run interactively (Ctrl-C to stop)\n"
        "  sheepdog console --source kernel   read from the sheepdog-sensor.sys driver\n"
        "  sheepdog kill <pid>         kernel-mediated process kill (admin + kernel sensor)\n"
        "  sheepdog isolate <on|off>   cut this PC off from the network / restore it\n"
        "                              (admin; done by the running service, no driver needed)\n"
        "  sheepdog test [file.xml]    replay rendered Sysmon XML through the rules\n"
        "  sheepdog install            register the service for this folder only (dev)\n"
        "  sheepdog checkfile <file>   who signed an installer or a rules pack, what version it is,\n"
        "                              and whether this program would take it as an update\n"
        "  sheepdog version            print the version\n"
        "  sheepdog                    run as a service (started by the SCM)\n\n"
        "  --rules   <path>  rule file    (default: <exedir>\\rules\\sheepdog.rules)\n"
        "  --out     <path>  alert JSONL  (default: <exedir>\\alerts.jsonl)\n"
        "  --offline         never contact the server (for replaying rule tests)\n"
        "  --channel <name>  event log channel to subscribe\n"
        "                    (default: Microsoft-Windows-Sysmon/Operational;\n"
        "                     'Security' needs admin + process-creation auditing)\n");
}

/* setup and uninstall run elevated out of a folder an ordinary user unpacked
 * (Downloads, a USB stick). A DLL placed beside the exe under the name of one
 * we import (winhttp.dll, wevtapi.dll, ...) would be loaded into that elevated
 * process. The import table is told to look in System32 only by the linker
 * option /DEPENDENTLOADFLAG:0x800 in build.bat (it cannot be given from a
 * source file), later LoadLibrary calls by SetDefaultDllDirectories below. */

/* kill / isolate by hand: say why it did not work, in words, and return a small
 * exit code (0 ok, 2 the kernel sensor is not loaded, 3 not Administrator, 4 other) */
static int response_exit(int rc, const char* what) {
    if (rc == 0) return 0;
    if (rc == -(int)ERROR_FILE_NOT_FOUND || rc == -(int)ERROR_PATH_NOT_FOUND) {
        fprintf(stderr, "%s: the kernel sensor is not loaded on this PC.\n", what);
        return 2;
    }
    if (rc == -(int)ERROR_SERVICE_NOT_ACTIVE) {
        fprintf(stderr, "%s: the sheepdog service is not running on this PC, so nothing was changed.\n", what);
        return 2;
    }
    if (rc == -(int)ERROR_ACCESS_DENIED && !sd_is_elevated()) {
        fprintf(stderr, "%s: run this as Administrator.\n", what);
        return 3;
    }
    if (rc == -(int)WAIT_TIMEOUT) {
        fprintf(stderr, "%s: the sheepdog service did not answer in time. It acts on the request when it can;\n"
                        "look at data\\sheepdog.log in the folder sheepdog is installed in.\n", what);
        return 4;
    }
    fprintf(stderr, "%s: failed (Windows error %lu, 0x%08lx).\n", what,
            isolate_error_code(rc), isolate_error_code(rc));
    return 4;
}

int main(int argc, char** argv) {
    const char* mode = "service";
    const char* xml_path = NULL;
    const char* server = NULL;
    const char* token = NULL;
    const char* source = "sysmon";   /* sysmon | kernel */
    const char* check_path = NULL;
    unsigned long kill_pid = 0;
    int quiet = 0, launched = 0;
    int i;

    SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);

    /* sheepdogw.exe started with no arguments (e.g. opened from the shell) is the tray */
    {
        char me[MAX_PATH];
        size_t n;
        GetModuleFileNameA(NULL, me, MAX_PATH);
        n = strlen(me);
        if (argc == 1 && n >= 13 && _stricmp(me + n - 13, "sheepdogw.exe") == 0) mode = "tray";
    }

    for (i = 1; i < argc; i++) {
        if      (_stricmp(argv[i], "console") == 0)   mode = "console";
        else if (_stricmp(argv[i], "install") == 0)   mode = "install";
        else if (_stricmp(argv[i], "uninstall") == 0) mode = "uninstall";
        else if (_stricmp(argv[i], "enroll") == 0)    mode = "enroll";
        else if (_stricmp(argv[i], "tray") == 0)      mode = "tray";
        else if (_stricmp(argv[i], "setup") == 0)     mode = "setup";
        else if (_stricmp(argv[i], "kill") == 0) {
            mode = "kill";
            if (i + 1 < argc) kill_pid = strtoul(argv[++i], NULL, 10);
        }
        else if (_stricmp(argv[i], "isolate") == 0) {
            mode = "isolate";   /* args parsed later */
        }
        else if (_stricmp(argv[i], "checkfile") == 0 && i + 1 < argc) {
            mode = "checkfile";
            check_path = argv[++i];
        }
        else if (_stricmp(argv[i], "test") == 0) {
            mode = "test";
            if (i + 1 < argc && argv[i+1][0] != '-') xml_path = argv[++i];
        }
        else if (_stricmp(argv[i], "--rules") == 0 && i + 1 < argc)  sd_copy(g_rules_path, sizeof g_rules_path, argv[++i]);
        else if (_stricmp(argv[i], "--out") == 0 && i + 1 < argc)    sd_copy(g_out_path, sizeof g_out_path, argv[++i]);
        else if (_stricmp(argv[i], "--channel") == 0 && i + 1 < argc) sd_copy(g_channel, sizeof g_channel, argv[++i]);
        else if (_stricmp(argv[i], "--server") == 0 && i + 1 < argc)  server = argv[++i];
        else if (_stricmp(argv[i], "--token") == 0 && i + 1 < argc)   token = argv[++i];
        else if (_stricmp(argv[i], "--source") == 0 && i + 1 < argc)  source = argv[++i];
        else if (_stricmp(argv[i], "--quiet") == 0)    quiet = 1;
        else if (_stricmp(argv[i], "--launched") == 0) launched = 1;
        else if (_stricmp(argv[i], "--lang") == 0 && i + 1 < argc) sd_lang_set(sd_lang_of(argv[++i]));   /* (install.c: the language the question was asked in) */
        else if (_stricmp(argv[i], "--welcome") == 0)  g_tray_welcome = 1;   /* (setup.c: this PC has just been registered) */
        else if (_stricmp(argv[i], "--allow-http") == 0) g_allow_http = 1;
        else if (_stricmp(argv[i], "--offline") == 0)    g_offline = 1;
        else if (_stricmp(argv[i], "-h") == 0 || _stricmp(argv[i], "--help") == 0) { usage(); return 0; }
        else if (_stricmp(argv[i], "version") == 0 || _stricmp(argv[i], "--version") == 0) {
            printf("sheepdog %s\n", SD_VERSION);
            return 0;
        }
        else if (strcmp(mode, "isolate") == 0 && (_stricmp(argv[i], "on") == 0 || _stricmp(argv[i], "off") == 0)) {
            /* read again below */
        }
        else {
            /* a mistyped word must not start the agent */
            fprintf(stderr, "sheepdog: unknown argument '%s'\n\n", argv[i]);
            usage();
            return 1;
        }
    }
    default_paths();

    if (strcmp(mode, "enroll") == 0)    return agent_enroll(server, token);
    if (strcmp(mode, "checkfile") == 0) return update_checkfile(check_path);
    if (strcmp(mode, "tray") == 0)      return run_tray();
    if ((strcmp(mode, "setup") == 0 || strcmp(mode, "uninstall") == 0) && sd_is_elevated()) {
        /* what the installer did, for whoever has to work out why it failed */
        char log[MAX_PATH], win[MAX_PATH];
        GetWindowsDirectoryA(win, sizeof win);
        snprintf(log, sizeof log, "%s\\Temp\\sheepdog-setup.log", win);
        sd_log_to(log);
        sd_log("%s starting (version %s)", mode, SD_VERSION);
    }
    if (strcmp(mode, "setup") == 0)
        return quiet ? run_setup_quiet(server, token) : run_setup(server, launched);
    if (strcmp(mode, "kill") == 0) {
        int rc;
        if (!kill_pid) { fprintf(stderr, "usage: sheepdog kill <pid>\n"); return 1; }
        rc = response_kill(kill_pid);
        if (rc == -(int)ERROR_ACCESS_DENIED && sd_is_elevated()) {
            /* the driver's answer, not a missing right: see SD_IOCTL_KILL */
            fprintf(stderr, "kill: refused. Windows protects this process or needs it to keep running,\n"
                            "or it has already ended.\n");
            return 4;
        }
        return response_exit(rc, "kill");
    }
    if (strcmp(mode, "isolate") == 0) {
        /* argv walk again just for the on/off token (simplest) */
        int on = -1;
        for (i = 1; i < argc; i++) {
            if (_stricmp(argv[i], "on") == 0) on = 1;
            else if (_stricmp(argv[i], "off") == 0) on = 0;
        }
        if (on < 0) { fprintf(stderr, "usage: sheepdog isolate <on|off>\n"); return 1; }
        {
            int rc = response_exit(response_isolate(on), on ? "isolate on" : "isolate off");
            if (rc == 0 && on)
                fprintf(stderr, "This PC is now cut off from the network. It stays that way, across restarts, until\n"
                                "'sheepdog isolate off' is run here as Administrator, or the console releases it.\n");
            else if (rc == 0)
                fprintf(stderr, "sheepdog is not blocking the network on this PC.\n");
            else if (rc == 4 && on && isolate_wanted())
                fprintf(stderr, "The request is recorded: the service keeps trying to isolate this PC.\n"
                                "'sheepdog isolate off' calls it off.\n");
            else if (rc != 0 && on)
                fprintf(stderr, "Nothing was recorded: this PC will not be isolated.\n");
            return rc;
        }
    }
    if (strcmp(mode, "console") == 0)
        return (_stricmp(source, "kernel") == 0)
               ? run_kernel(g_rules_path, g_out_path)
               : run_console(g_rules_path, g_out_path);
    if (strcmp(mode, "install") == 0)   return service_install();
    if (strcmp(mode, "uninstall") == 0) return run_uninstall(quiet, launched);
    if (strcmp(mode, "test") == 0) {
        char def[MAX_PATH];
        if (!xml_path) {
            char dir[MAX_PATH];
            exe_dir(dir, sizeof dir);
            snprintf(def, sizeof def, "%s\\testdata\\proc_create_powershell.xml", dir);
            xml_path = def;
        }
        return run_test(g_rules_path, xml_path, g_out_path);
    }
    return service_run();
}
