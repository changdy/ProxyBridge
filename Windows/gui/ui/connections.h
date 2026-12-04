// Connections history. Callback threads queue rows and the UI timer drains them in batches.
// The report list reads from a sorted view of the bounded history.

#define IDC_CONNECTIONS 3005

enum { CONN_TIME, CONN_NAME, CONN_PID, CONN_PATH, CONN_ADDRESS, CONN_DOMAIN, CONN_MODE };

typedef struct {
    UINT64 time, sequence, eventId;
    DWORD pid;
    UINT16 port;
    BOOL udp, domainUpdate;
    PBRuleAction action;
    int family;
    BYTE address[16];
    wchar_t name[MAX_PATH], path[MAX_PATH], ip[64], domain[256], info[128];
} ConnRow;

static const struct { int label, width; } g_connColumns[PB_CONN_COLUMNS] = {
    { S_CONN_TIME, 98 }, { S_CONN_NAME, 158 }, { S_PP_COL_PID, 60 },
    { S_CONN_PATH, 214 }, { S_CONN_ADDRESS, 158 }, { S_CONN_DOMAIN, 174 }, { S_CONN_MODE, 164 }
};

// The native ListView draws the item's image with subitem zero. Swap time and name in
// the control so only the process cell gets that image slot. The same swap restores the
// visual order and keeps the existing saved widths and sort column in display order.
static const int g_connColumnBySubitem[PB_CONN_COLUMNS] = {
    CONN_NAME, CONN_TIME, CONN_PID, CONN_PATH, CONN_ADDRESS, CONN_DOMAIN, CONN_MODE
};

static ConnRow* g_connRows[LOG_MAX_LINES];
static ConnRow* g_connView[LOG_MAX_LINES];
static ConnRow* g_connPending[LOG_PEND_MAX];
static int g_connHead, g_connCount, g_connViewCount, g_connPendCount;
static UINT64 g_connSequence;
static wchar_t g_connSearchText[128];
static SRWLOCK g_connLock = SRWLOCK_INIT;
static BOOL g_connAccepting, g_connComInitialized;
static PBConnectionLayout g_connLayout;
static int g_connInitialWidths[PB_CONN_COLUMNS];
static BOOL g_connSortChanged;

// The ListView reserves a slot only in the name column. Draw the shell icon in the
// slot ourselves so its size follows text zoom and its center follows the text row.
static HIMAGELIST g_connIconSlots;
static int g_connIconSize;
static struct { wchar_t path[MAX_PATH]; HICON icon; } g_connIcons[128];
static unsigned g_connNextIcon;

static const wchar_t* ConnModeName(const ConnRow* row)
{
    if (row->action == PB_ACTION_DIRECT) return T(S_CONN_DIRECT);
    if (row->action == PB_ACTION_BLOCK) return T(S_CONN_BLOCKED);
    if (_wcsnicmp(row->info, L"Proxy SOCKS5://", 15) == 0) return T(S_CONN_SOCKS5);
    if (_wcsnicmp(row->info, L"Proxy HTTP://", 13) == 0) return T(S_CONN_HTTP);
    return T(S_CONN_PROXY);
}

static void ConnText(const ConnRow* row, int col, wchar_t* out, int cap)
{
    out[0] = 0;
    switch (col)
    {
    case CONN_TIME:
    {
        FILETIME ft = { (DWORD)row->time, (DWORD)(row->time >> 32) };
        SYSTEMTIME utc, local;
        if (FileTimeToSystemTime(&ft, &utc) && SystemTimeToTzSpecificLocalTime(NULL, &utc, &local))
            _snwprintf_s(out, cap, _TRUNCATE, L"%02u:%02u:%02u", local.wHour, local.wMinute, local.wSecond);
        break;
    }
    case CONN_NAME: lstrcpynW(out, row->name, cap); break;
    case CONN_PID: _snwprintf_s(out, cap, _TRUNCATE, L"%lu", row->pid); break;
    case CONN_PATH: lstrcpynW(out, row->path, cap); break;
    case CONN_ADDRESS:
        if (wcschr(row->ip, L':')) _snwprintf_s(out, cap, _TRUNCATE, L"[%s]:%u", row->ip, row->port);
        else                      _snwprintf_s(out, cap, _TRUNCATE, L"%s:%u", row->ip, row->port);
        break;
    case CONN_DOMAIN: lstrcpynW(out, row->domain, cap); break;
    case CONN_MODE:
    {
        const wchar_t* endpoint = wcsstr(row->info, L"://");
        const wchar_t* protocol = row->udp ? L"UDP" : L"TCP";
        if (endpoint)
        {
            endpoint += 3;
            const wchar_t* suffix = wcsstr(endpoint, L" (UDP)");
            int length = suffix ? (int)(suffix - endpoint) : (int)wcslen(endpoint);
            _snwprintf_s(out, cap, _TRUNCATE, L"%s · %s (%.*s)", ConnModeName(row), protocol, length, endpoint);
        }
        else _snwprintf_s(out, cap, _TRUNCATE, L"%s · %s", ConnModeName(row), protocol);
        break;
    }
    }
}

static int ConnCompare(const void* a, const void* b)
{
    const ConnRow* x = *(ConnRow* const*)a;
    const ConnRow* y = *(ConnRow* const*)b;
    int c = 0;
    switch (g_connLayout.sortColumn)
    {
    case CONN_TIME: c = (x->time > y->time) - (x->time < y->time); break;
    case CONN_NAME:
        c = _wcsicmp(x->name, y->name);
        if (!c) c = _wcsicmp(x->path, y->path);
        break;
    case CONN_PID: c = (x->pid > y->pid) - (x->pid < y->pid); break;
    case CONN_PATH: c = _wcsicmp(x->path, y->path); break;
    case CONN_ADDRESS:
        c = x->family - y->family;
        if (!c) c = x->family ? memcmp(x->address, y->address, sizeof(x->address)) : _wcsicmp(x->ip, y->ip);
        if (!c) c = (int)x->port - (int)y->port;
        break;
    case CONN_DOMAIN: c = _wcsicmp(x->domain, y->domain); break;
    case CONN_MODE:
        c = _wcsicmp(ConnModeName(x), ConnModeName(y));
        if (!c) c = x->udp - y->udp;
        if (!c) c = _wcsicmp(x->info, y->info);
        break;
    }
    if (c) return g_connLayout.sortAscending ? c : -c;
    return (x->sequence < y->sequence) - (x->sequence > y->sequence);
}

static BOOL ConnSearchMatches(const ConnRow* row)
{
    if (!g_connSearchText[0]) return TRUE;
    if (ContainsCI(row->path, g_connSearchText) || ContainsCI(row->domain, g_connSearchText)) return TRUE;
    wchar_t time[32], address[80], mode[200], legacy[512];
    ConnText(row, CONN_TIME, time, ARRAYSIZE(time));
    ConnText(row, CONN_ADDRESS, address, ARRAYSIZE(address));
    ConnText(row, CONN_MODE, mode, ARRAYSIZE(mode));
    _snwprintf_s(legacy, ARRAYSIZE(legacy), _TRUNCATE, L"[%s] %s (PID:%lu) -> %s:%u  via %s",
                 time, row->name, row->pid, row->ip, row->port, row->info);
    return ContainsCI(legacy, g_connSearchText) ||
           ContainsCI(address, g_connSearchText) || ContainsCI(mode, g_connSearchText);
}

static UINT64 ConnSelected(void)
{
    int i = ListView_GetNextItem(g_hConnLog, -1, LVNI_SELECTED);
    return i >= 0 && i < g_connViewCount ? g_connView[i]->sequence : 0;
}

static void ConnRebuild(UINT64 selected)
{
    g_connViewCount = 0;
    for (int i = 0; i < g_connCount; i++)
    {
        ConnRow* row = g_connRows[(g_connHead + i) % LOG_MAX_LINES];
        if (ConnSearchMatches(row)) g_connView[g_connViewCount++] = row;
    }
    qsort(g_connView, g_connViewCount, sizeof(g_connView[0]), ConnCompare);
    ListView_SetItemCountEx(g_hConnLog, g_connViewCount, LVSICF_NOSCROLL | LVSICF_NOINVALIDATEALL);
    ListView_SetItemState(g_hConnLog, -1, 0, LVIS_SELECTED | LVIS_FOCUSED);
    if (selected)
        for (int i = 0; i < g_connViewCount; i++)
            if (g_connView[i]->sequence == selected)
            {
                ListView_SetItemState(g_hConnLog, i, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
                break;
            }
    InvalidateRect(g_hConnLog, NULL, FALSE);
}

static void ConnFreeRows(void)
{
    for (int i = 0; i < g_connCount; i++) free(g_connRows[(g_connHead + i) % LOG_MAX_LINES]);
    g_connHead = g_connCount = 0;
}

static void ConnClear(BOOL closing)
{
    AcquireSRWLockExclusive(&g_connLock);
    if (closing) g_connAccepting = FALSE;
    for (int i = 0; i < g_connPendCount; i++) free(g_connPending[i]);
    g_connPendCount = 0;
    ReleaseSRWLockExclusive(&g_connLock);
    ConnFreeRows();
    ConnRebuild(0);
    if (closing)
    {
        if (g_connIconSlots)
        {
            ListView_SetImageList(g_hConnLog, NULL, LVSIL_SMALL);
            ImageList_Destroy(g_connIconSlots);
            g_connIconSlots = NULL;
        }
        g_connIconSize = 0;
        for (int i = 0; i < ARRAYSIZE(g_connIcons); i++)
            if (g_connIcons[i].icon) DestroyIcon(g_connIcons[i].icon);
        ZeroMemory(g_connIcons, sizeof(g_connIcons));
        g_connNextIcon = 0;
        if (g_connComInitialized) { CoUninitialize(); g_connComInitialized = FALSE; }
    }
}

static int ConnFlush(void)
{
    static ConnRow* batch[LOG_PEND_MAX];
    AcquireSRWLockExclusive(&g_connLock);
    int count = g_connPendCount;
    memcpy(batch, g_connPending, (size_t)count * sizeof(batch[0]));
    g_connPendCount = 0;
    ReleaseSRWLockExclusive(&g_connLock);
    if (!count) return 0;

    UINT64 selected = ConnSelected();
    BOOL changed = FALSE;
    for (int i = 0; i < count; i++)
    {
        ConnRow* row = batch[i];
        if (row->domainUpdate)
        {
            // The matching row is usually near the end, since only the first TCP bytes are watched.
            for (int j = g_connCount - 1; j >= 0; j--)
            {
                ConnRow* previous = g_connRows[(g_connHead + j) % LOG_MAX_LINES];
                if (previous->eventId != row->eventId) continue;
                if (_wcsicmp(previous->domain, row->domain) != 0)
                {
                    lstrcpynW(previous->domain, row->domain, ARRAYSIZE(previous->domain));
                    changed = TRUE;
                }
                break;
            }
            free(row);
            continue;
        }
        wchar_t port[8]; _snwprintf_s(port, ARRAYSIZE(port), _TRUNCATE, L"%u", row->port);
        const wchar_t* action = row->action == PB_ACTION_DIRECT ? L"Direct" : row->action == PB_ACTION_BLOCK ? L"Blocked" : L"Proxy";
        if (!PassesLogFilters(row->name, row->ip, port, row->udp ? L"UDP" : L"TCP", action))
        {
            free(row);
            continue;
        }
        if (g_connCount == LOG_MAX_LINES)
        {
            free(g_connRows[g_connHead]);
            g_connHead = (g_connHead + 1) % LOG_MAX_LINES;
            g_connCount--;
        }
        row->sequence = ++g_connSequence;
        g_connRows[(g_connHead + g_connCount++) % LOG_MAX_LINES] = row;
        changed = TRUE;
    }
    if (g_autoClear && g_connCount > AUTO_CLEAR_LINES) ConnFreeRows();
    if (changed) ConnRebuild(selected);
    return count;
}

static void ConnReadText(const char* from, wchar_t* out, int cap)
{
    if (!from || !MultiByteToWideChar(CP_UTF8, 0, from, -1, out, cap)) out[0] = 0;
}

static void ConnReadLegacyPath(ConnRow* row)
{
    if (!row->name[0]) return;
    HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, row->pid);
    if (!process) return;
    wchar_t path[MAX_PATH];
    DWORD length = ARRAYSIZE(path);
    if (QueryFullProcessImageNameW(process, 0, path, &length))
    {
        const wchar_t* separator = wcsrchr(path, L'\\');
        if (separator && _wcsicmp(separator + 1, row->name) == 0)
            lstrcpynW(row->path, path, ARRAYSIZE(row->path));
    }
    CloseHandle(process);
}

static void ConnQueueRow(ConnRow* row)
{
    AcquireSRWLockExclusive(&g_connLock);
    if (g_connAccepting && g_connPendCount < LOG_PEND_MAX)
    {
        g_connPending[g_connPendCount++] = row;
        row = NULL;
    }
    ReleaseSRWLockExclusive(&g_connLock);
    free(row);
}

static void PBConnEvent(const PBConnectionEvent* event)
{
    if (!g_trafficLog || (event->domain_update && (!event->id || !event->domain || !event->domain[0]))) return;
    ConnRow* row = (ConnRow*)calloc(1, sizeof(*row));
    if (!row) return;
    row->eventId = event->id;
    row->domainUpdate = event->domain_update;
    ConnReadText(event->domain, row->domain, ARRAYSIZE(row->domain));
    if (row->domainUpdate)
    {
        if (row->domain[0]) ConnQueueRow(row); else free(row);
        return;
    }
    row->time = event->timestamp;
    BOOL legacy = row->time == 0;
    if (legacy)
    {
        FILETIME ft;
        GetSystemTimeAsFileTime(&ft);
        row->time = ((UINT64)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
    }
    row->pid = event->pid;
    row->port = event->port;
    ConnReadText(event->process, row->name, ARRAYSIZE(row->name));
    ConnReadText(event->ip, row->ip, ARRAYSIZE(row->ip));
    ConnReadText(event->info, row->info, ARRAYSIZE(row->info));
    ConnReadText(event->path, row->path, ARRAYSIZE(row->path));
    if (legacy && !row->path[0]) ConnReadLegacyPath(row);
    int family = wcschr(row->ip, L':') ? AF_INET6 : AF_INET;
    if (InetPtonW(family, row->ip, row->address) == 1) row->family = family;
    const char* info = event->info;
    row->udp = info && strstr(info, "(UDP)") != NULL;
    row->action = info && _strnicmp(info, "Direct", 6) == 0 ? PB_ACTION_DIRECT :
                  info && _strnicmp(info, "Block", 5) == 0 ? PB_ACTION_BLOCK : PB_ACTION_PROXY;
    ConnQueueRow(row);
}

static void PBConnCbEx(const char* proc, DWORD pid, const char* ip, unsigned short port, const char* info,
                       const char* path, const char* domain, UINT64 timestamp)
{
    PBConnectionEvent event = {0};
    event.timestamp = timestamp; event.pid = pid; event.port = port;
    event.process = proc; event.ip = ip; event.info = info; event.path = path; event.domain = domain;
    PBConnEvent(&event);
}

static void PBConnCb(const char* proc, DWORD pid, const char* ip, unsigned short port, const char* info)
{
    PBConnCbEx(proc, pid, ip, port, info, NULL, NULL, 0);
}

static HICON ConnIcon(const ConnRow* row)
{
    if (!row->path[0]) return NULL;
    for (int i = 0; i < ARRAYSIZE(g_connIcons); i++)
        if (_wcsicmp(g_connIcons[i].path, row->path) == 0) return g_connIcons[i].icon;

    SHFILEINFOW file = {0};
    SHGetFileInfoW(row->path, 0, &file, sizeof(file), SHGFI_ICON | SHGFI_LARGEICON);
    unsigned slot = g_connNextIcon++ % ARRAYSIZE(g_connIcons);
    if (g_connIcons[slot].icon) DestroyIcon(g_connIcons[slot].icon);
    lstrcpynW(g_connIcons[slot].path, row->path, ARRAYSIZE(g_connIcons[slot].path));
    g_connIcons[slot].icon = file.hIcon;
    return file.hIcon;
}

static void ConnScaleIcons(void)
{
    int size = Sc(20);
    if (size == g_connIconSize) return;
    HIMAGELIST slots = ImageList_Create(size, size, ILC_COLOR32, 0, 0);
    if (!slots) return;
    HIMAGELIST previous = g_connIconSlots;
    g_connIconSlots = slots;
    g_connIconSize = size;
    ListView_SetImageList(g_hConnLog, slots, LVSIL_SMALL);
    if (previous) ImageList_Destroy(previous);
}

static LRESULT ConnDraw(const NMLVCUSTOMDRAW* draw)
{
    const NMCUSTOMDRAW* item = &draw->nmcd;
    if (item->dwDrawStage == CDDS_PREPAINT) return CDRF_NOTIFYITEMDRAW;
    if (item->dwDrawStage == CDDS_ITEMPREPAINT) return CDRF_NOTIFYPOSTPAINT;
    if (item->dwDrawStage == CDDS_ITEMPOSTPAINT && item->dwItemSpec < (DWORD_PTR)g_connViewCount &&
        g_connIconSlots && ListView_GetColumnWidth(g_hConnLog, 0) >= g_connIconSize + Sc(3))
    {
        int row = (int)item->dwItemSpec;
        HICON image = ConnIcon(g_connView[row]);
        RECT slot, label;
        if (image && ListView_GetItemRect(g_hConnLog, row, &slot, LVIR_ICON) &&
            ListView_GetItemRect(g_hConnLog, row, &label, LVIR_LABEL))
        {
            int top = label.top + (label.bottom - label.top - g_connIconSize) / 2;
            DrawIconEx(item->hdc, slot.left, top, image, g_connIconSize, g_connIconSize, 0, NULL, DI_NORMAL);
        }
    }
    return CDRF_DODEFAULT;
}

static void ConnSetColumns(void)
{
    HWND header = ListView_GetHeader(g_hConnLog);
    for (int i = 0; i < PB_CONN_COLUMNS; i++)
    {
        int col = g_connColumnBySubitem[i];
        LVCOLUMNW column = {0};
        column.mask = LVCF_TEXT | LVCF_FMT;
        column.pszText = (LPWSTR)T(g_connColumns[col].label);
        column.fmt = LVCFMT_LEFT;
        ListView_SetColumn(g_hConnLog, i, &column);

        HDITEMW item = {0};
        item.mask = HDI_FORMAT;
        if (!Header_GetItem(header, i, &item)) continue;
        item.fmt &= ~(HDF_SORTUP | HDF_SORTDOWN);
        if (col == g_connLayout.sortColumn) item.fmt |= g_connLayout.sortAscending ? HDF_SORTUP : HDF_SORTDOWN;
        Header_SetItem(header, i, &item);
    }
}

static void DarkListView(HWND lv, DWORD extraExStyle); // dialogs.h

static BOOL ConnCreate(HWND parent)
{
    g_hConnLog = CreateWindowExW(0, WC_LISTVIEWW, NULL, WS_CHILD | WS_VISIBLE | WS_BORDER | WS_TABSTOP |
                               LVS_REPORT | LVS_OWNERDATA | LVS_SHAREIMAGELISTS | LVS_SHOWSELALWAYS | LVS_SINGLESEL,
                               0, 0, 0, 0, parent, (HMENU)(UINT_PTR)IDC_CONNECTIONS, g_hInst, NULL);
    if (!g_hConnLog) return FALSE;
    DarkListView(g_hConnLog, LVS_EX_LABELTIP);
    PB_GetConnectionLayout(&g_connLayout);
    for (int i = 0; i < PB_CONN_COLUMNS; i++)
    {
        int col = g_connColumnBySubitem[i];
        int width = g_connLayout.widths[col];
        LVCOLUMNW column = {0};
        column.mask = LVCF_WIDTH | LVCF_SUBITEM;
        column.iSubItem = i;
        column.cx = width < 0 ? Sc(g_connColumns[col].width) : MulDiv(width, g_dpi, 96);
        ListView_InsertColumn(g_hConnLog, i, &column);
        g_connInitialWidths[col] = column.cx;
    }
    ListView_SetColumnOrderArray(g_hConnLog, PB_CONN_COLUMNS, g_connColumnBySubitem);
    ConnSetColumns();
    g_connComInitialized = SUCCEEDED(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE));
    ConnScaleIcons();
    g_connSearchText[0] = 0;
    g_connSortChanged = FALSE;
    AcquireSRWLockExclusive(&g_connLock);
    g_connAccepting = TRUE;
    ReleaseSRWLockExclusive(&g_connLock);
    return TRUE;
}

static void ConnSaveLayout(void)
{
    BOOL changed = g_connSortChanged;
    for (int i = 0; i < PB_CONN_COLUMNS; i++)
    {
        int col = g_connColumnBySubitem[i];
        int width = ListView_GetColumnWidth(g_hConnLog, i);
        if (width != g_connInitialWidths[col])
        {
            g_connLayout.widths[col] = MulDiv(width, 96, g_dpi);
            changed = TRUE;
        }
    }
    if (changed) PB_SetConnectionLayout(&g_connLayout);
}

static void ConnCopySelected(void)
{
    int i = ListView_GetNextItem(g_hConnLog, -1, LVNI_SELECTED);
    if (i < 0 || i >= g_connViewCount) return;
    const ConnRow* row = g_connView[i];
    wchar_t time[32], address[80], mode[200], line[1200];
    ConnText(row, CONN_TIME, time, ARRAYSIZE(time));
    ConnText(row, CONN_ADDRESS, address, ARRAYSIZE(address));
    ConnText(row, CONN_MODE, mode, ARRAYSIZE(mode));
    _snwprintf_s(line, ARRAYSIZE(line), _TRUNCATE, L"%s\t%s\t%lu\t%s\t%s\t%s\t%s",
                 time, row->name, row->pid, row->path, address, row->domain, mode);
    SIZE_T bytes = (wcslen(line) + 1) * sizeof(wchar_t);
    HGLOBAL memory = GlobalAlloc(GMEM_MOVEABLE, bytes);
    if (!memory) return;
    void* data = GlobalLock(memory);
    if (data)
    {
        memcpy(data, line, bytes);
        GlobalUnlock(memory);
        if (OpenClipboard(g_hConnLog))
        {
            if (EmptyClipboard() && SetClipboardData(CF_UNICODETEXT, memory)) memory = NULL;
            CloseClipboard();
        }
    }
    if (memory) GlobalFree(memory);
}

static LRESULT ConnNotify(LPARAM lp)
{
    switch (((NMHDR*)lp)->code)
    {
    case NM_CUSTOMDRAW: return ConnDraw((const NMLVCUSTOMDRAW*)lp);
    case LVN_GETDISPINFOW:
    {
        LVITEMW* item = &((NMLVDISPINFOW*)lp)->item;
        ConnRow* row = item->iItem >= 0 && item->iItem < g_connViewCount ? g_connView[item->iItem] : NULL;
        int subitem = item->iSubItem;
        int col = subitem >= 0 && subitem < PB_CONN_COLUMNS ? g_connColumnBySubitem[subitem] : -1;
        if ((item->mask & LVIF_TEXT) && item->pszText && item->cchTextMax > 0)
        {
            item->pszText[0] = 0;
            if (row) ConnText(row, col, item->pszText, item->cchTextMax);
        }
        if (item->mask & LVIF_IMAGE) item->iImage = I_IMAGENONE;
        break;
    }
    case LVN_COLUMNCLICK:
    {
        int subitem = ((NMLISTVIEW*)lp)->iSubItem;
        if (subitem < 0 || subitem >= PB_CONN_COLUMNS) break;
        int col = g_connColumnBySubitem[subitem];
        g_connLayout.sortAscending = col == g_connLayout.sortColumn ? !g_connLayout.sortAscending : col != CONN_TIME;
        g_connLayout.sortColumn = col;
        g_connSortChanged = TRUE;
        ConnSetColumns();
        ConnRebuild(ConnSelected());
        break;
    }
    case LVN_KEYDOWN:
        if (((NMLVKEYDOWN*)lp)->wVKey == 'C' && GetKeyState(VK_CONTROL) < 0) ConnCopySelected();
        break;
    }
    return 0;
}
