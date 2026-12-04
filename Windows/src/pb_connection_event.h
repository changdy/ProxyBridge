#ifndef PB_CONNECTION_EVENT_H
#define PB_CONNECTION_EVENT_H

#include <windows.h>

// Strings are UTF-8 and belong to the caller. A domain update carries only id and domain.
typedef struct {
    UINT64 id, timestamp;           // zero id for legacy events, UTC FILETIME ticks for a new row
    BOOL domain_update;
    DWORD pid;
    UINT16 port;
    const char *process, *ip, *info, *path, *domain;
} PBConnectionEvent;

typedef void (*PBConnectionEventCallback)(const PBConnectionEvent* event);

#endif
