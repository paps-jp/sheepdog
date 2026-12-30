#include "sheepdog.h"
#include <string.h>

const char* sd_event_get(const SdEvent* e, const char* name) {
    int i;
    for (i = 0; i < e->field_count; i++) {
        if (_stricmp(e->fields[i].name, name) == 0) return e->fields[i].value;
    }
    return NULL;
}

/* Sysmon EventID -> Sigma logsource.category */
const char* sysmon_category(unsigned int event_id) {
    switch (event_id) {
        case 1:  return "process_creation";
        case 2:  return "file_change";
        case 3:  return "network_connection";
        case 5:  return "process_termination";
        case 6:  return "driver_load";
        case 7:  return "image_load";
        case 8:  return "create_remote_thread";
        case 9:  return "raw_access_read";
        case 10: return "process_access";
        case 11: return "file_event";
        case 12:
        case 13:
        case 14: return "registry_event";
        case 15: return "file_event";
        case 17:
        case 18: return "pipe_created";
        case 19:
        case 20:
        case 21: return "wmi_event";
        case 22: return "dns_query";
        case 23:
        case 26: return "file_delete";
        case 25: return "process_tampering";
        default: return "other";
    }
}
