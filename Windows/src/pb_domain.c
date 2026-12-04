#include "pb_internal.h"

// Watch only the beginning of logged TCP flows. Most requests fit in the first packet,
// and only a split prefix needs a buffer. Payload after a decision is never examined.
#define DOMAIN_LIMIT 8192
#define DOMAIN_WATCH_LIMIT 1024
#define DOMAIN_WATCH_MS 10000

typedef enum { DOMAIN_NONE, DOMAIN_MORE, DOMAIN_FOUND } DomainResult;

static UINT16 wire16(const UINT8* p)
{
    return (UINT16)(((UINT16)p[0] << 8) | p[1]);
}

static DomainResult domain_name(const UINT8* text, size_t length, char out[256])
{
    if (length && text[length - 1] == '.') length--;
    if (!length || length > 253) return DOMAIN_NONE;
    size_t label = 0;
    BOOL has_letter = FALSE;
    for (size_t i = 0; i < length; i++)
    {
        UINT8 c = text[i];
        BOOL letter = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
        if (c == '.')
        {
            if (!label || text[i - 1] == '-') return DOMAIN_NONE;
            label = 0;
            continue;
        }
        if (!letter && !(c >= '0' && c <= '9') && !(c == '-' && label)) return DOMAIN_NONE;
        if (++label > 63) return DOMAIN_NONE;
        has_letter |= letter;
    }
    if (!has_letter || !label || text[length - 1] == '-') return DOMAIN_NONE;
    memcpy(out, text, length);
    out[length] = 0;
    return DOMAIN_FOUND;
}

static DomainResult http_domain(const UINT8* data, size_t length, char out[256])
{
    static const char* const methods[] = { "GET ", "HEAD ", "POST ", "PUT ", "DELETE ", "CONNECT ",
                                            "OPTIONS ", "TRACE ", "PATCH " };
    BOOL recognized = FALSE;
    for (size_t i = 0; i < ARRAYSIZE(methods); i++)
        if (memcmp(data, methods[i], min(length, strlen(methods[i]))) == 0) { recognized = TRUE; break; }
    if (!recognized) return DOMAIN_NONE;

    const UINT8* end = data + length;
    const UINT8* line = data;
    BOOL request_line = TRUE;
    while (line < end)
    {
        const UINT8* lf = (const UINT8*)memchr(line, '\n', (size_t)(end - line));
        if (!lf) return DOMAIN_MORE;
        if (lf == line || lf[-1] != '\r') return DOMAIN_NONE;
        const UINT8* stop = lf - 1;
        size_t size = (size_t)(stop - line);
        if (request_line)
        {
            if (size < 9 || memcmp(stop - 9, " HTTP/1.", 8) != 0 || (stop[-1] != '0' && stop[-1] != '1'))
                return DOMAIN_NONE;
            request_line = FALSE;
        }
        else if (!size) return DOMAIN_NONE;
        else if (size >= 5 && _strnicmp((const char*)line, "Host:", 5) == 0)
        {
            const UINT8* name = line + 5;
            while (name < stop && (*name == ' ' || *name == '\t')) name++;
            while (stop > name && (stop[-1] == ' ' || stop[-1] == '\t')) stop--;
            const UINT8* colon = (const UINT8*)memchr(name, ':', (size_t)(stop - name));
            if (colon)
            {
                if (colon + 1 == stop) return DOMAIN_NONE;
                for (const UINT8* p = colon + 1; p < stop; p++)
                    if (*p < '0' || *p > '9') return DOMAIN_NONE;
                stop = colon;
            }
            return domain_name(name, (size_t)(stop - name), out);
        }
        line = lf + 1;
    }
    return DOMAIN_MORE;
}

static DomainResult tls_hello_domain(const UINT8* data, size_t length, char out[256])
{
    if (length < 4) return DOMAIN_MORE;
    if (data[0] != 1) return DOMAIN_NONE;                    // ClientHello
    size_t hello_len = ((size_t)data[1] << 16) | ((size_t)data[2] << 8) | data[3];
    size_t end = 4 + hello_len;
    size_t pos = 4 + 2 + 32;                                // version and random
    if (end > DOMAIN_LIMIT || end <= pos) return DOMAIN_NONE;
    if (length < end) return DOMAIN_MORE;

    pos += 1u + data[pos];                                  // session id
    if (pos + 2 > end) return DOMAIN_NONE;
    pos += 2u + wire16(data + pos);                         // cipher suites
    if (pos >= end) return DOMAIN_NONE;
    pos += 1u + data[pos];                                  // compression methods
    if (pos + 2 > end || wire16(data + pos) != end - pos - 2) return DOMAIN_NONE;
    pos += 2;                                               // extensions
    while (pos + 4 <= end)
    {
        UINT16 type = wire16(data + pos), size = wire16(data + pos + 2);
        pos += 4;
        if (size > end - pos) return DOMAIN_NONE;
        if (type == 0)                                      // server_name
        {
            if (size < 5 || wire16(data + pos) != size - 2) return DOMAIN_NONE;
            size_t list_end = pos + size;
            pos += 2;
            while (pos + 3 <= list_end)
            {
                UINT8 name_type = data[pos];
                UINT16 name_len = wire16(data + pos + 1);
                pos += 3;
                if (name_len > list_end - pos) return DOMAIN_NONE;
                if (name_type == 0) return domain_name(data + pos, name_len, out);
                pos += name_len;
            }
            return DOMAIN_NONE;
        }
        pos += size;
    }
    return DOMAIN_NONE;
}

static DomainResult tls_fragmented_domain(const UINT8* data, size_t length, char out[256])
{
    UINT8 hello[DOMAIN_LIMIT];
    size_t collected = 0;
    while (length >= 5)
    {
        UINT16 record = wire16(data + 3);
        if (data[0] != 22 || data[1] != 3 || !record || record > 16384) return DOMAIN_NONE;
        size_t chunk = min(length - 5, record);
        memcpy(hello + collected, data + 5, chunk);
        collected += chunk;
        DomainResult result = tls_hello_domain(hello, collected, out);
        if (result != DOMAIN_MORE) return result;
        data += 5 + chunk;
        length -= 5 + chunk;
    }
    return DOMAIN_MORE;
}

static DomainResult tls_domain(const UINT8* data, size_t length, char out[256])
{
    if (length < 5) return DOMAIN_MORE;
    UINT16 record = wire16(data + 3);
    if (data[1] != 3 || !record || record > 16384) return DOMAIN_NONE;
    DomainResult result = tls_hello_domain(data + 5, min(length - 5, record), out);
    if (result != DOMAIN_MORE || length <= 5u + record) return result;
    return tls_fragmented_domain(data, length, out);
}

typedef struct {
    size_t contiguous;
    UINT8 data[DOMAIN_LIMIT], present[DOMAIN_LIMIT];
} DomainPrefix;

typedef struct {
    UINT64 id, expires;
    UINT32 first_seq;
    UINT16 source_port, dest_port;
    UINT8 address_size, source[16], dest[16];
    DomainPrefix* prefix;
} DomainWatch;

static DomainWatch watches[DOMAIN_WATCH_LIMIT];
static SRWLOCK watch_lock = SRWLOCK_INIT;
volatile LONG g_domain_watch_ports[65536];

static DomainWatch* domain_slot(UINT16 source_port, UINT16 dest_port, const UINT8* source, const UINT8* dest, UINT8 size)
{
    UINT32 hash = (UINT32)source_port * 16777619u ^ dest_port;
    for (int i = 0; i < size; i++)
        hash = ((hash ^ source[i]) * 16777619u ^ dest[i]) * 16777619u;
    return &watches[hash % DOMAIN_WATCH_LIMIT];
}

static void domain_remove(DomainWatch* watch)
{
    if (!watch->id) return;
    InterlockedDecrement(&g_domain_watch_ports[watch->source_port]);
    free(watch->prefix);
    watch->prefix = NULL;
    watch->id = 0;
}

void domain_watch_start(UINT64 id, UINT16 source_port, UINT16 dest_port, const UINT8* source, const UINT8* dest,
                       UINT8 address_size, UINT32 first_seq)
{
    DomainWatch* watch = domain_slot(source_port, dest_port, source, dest, address_size);
    AcquireSRWLockExclusive(&watch_lock);
    domain_remove(watch);
    watch->id = id;
    watch->expires = GetTickCount64() + DOMAIN_WATCH_MS;
    watch->first_seq = first_seq;
    watch->source_port = source_port;
    watch->dest_port = dest_port;
    watch->address_size = address_size;
    memcpy(watch->source, source, address_size);
    memcpy(watch->dest, dest, address_size);
    InterlockedIncrement(&g_domain_watch_ports[source_port]);
    ReleaseSRWLockExclusive(&watch_lock);
}

static DomainResult domain_inspect(DomainWatch* watch, UINT32 offset, const UINT8* data, size_t size, char out[256])
{
    if (offset >= DOMAIN_LIMIT) return DOMAIN_MORE;
    size = min(size, DOMAIN_LIMIT - offset);
    BOOL first = !offset && !watch->prefix;
    if (first)
    {
        DomainResult result = data[0] == 22 ? tls_domain(data, size, out) : http_domain(data, size, out);
        if (result != DOMAIN_MORE || size == DOMAIN_LIMIT) return result == DOMAIN_MORE ? DOMAIN_NONE : result;
    }

    if (!watch->prefix) watch->prefix = (DomainPrefix*)calloc(1, sizeof(DomainPrefix));
    DomainPrefix* prefix = watch->prefix;
    if (!prefix) return DOMAIN_NONE;
    memcpy(prefix->data + offset, data, size);
    memset(prefix->present + offset, 1, size);
    if (first) { prefix->contiguous = size; return DOMAIN_MORE; }
    size_t before = prefix->contiguous;
    while (prefix->contiguous < DOMAIN_LIMIT && prefix->present[prefix->contiguous]) prefix->contiguous++;
    if (prefix->contiguous == before) return DOMAIN_MORE;
    DomainResult result = prefix->data[0] == 22 ? tls_domain(prefix->data, prefix->contiguous, out) :
                                                http_domain(prefix->data, prefix->contiguous, out);
    if (prefix->contiguous == DOMAIN_LIMIT && result == DOMAIN_MORE) return DOMAIN_NONE;
    return result;
}

UINT64 domain_watch_data(UINT16 source_port, UINT16 dest_port, const UINT8* source, const UINT8* dest,
                         UINT8 address_size, UINT32 seq, const UINT8* data, size_t size, BOOL closed, char out[256])
{
    UINT64 found = 0;
    DomainWatch* watch = domain_slot(source_port, dest_port, source, dest, address_size);
    AcquireSRWLockExclusive(&watch_lock);
    if (watch->id && watch->source_port == source_port && watch->dest_port == dest_port &&
        watch->address_size == address_size && !memcmp(watch->source, source, address_size) &&
        !memcmp(watch->dest, dest, address_size))
    {
        if (watch->expires <= GetTickCount64()) domain_remove(watch);
        else
        {
            DomainResult result = size ? domain_inspect(watch, seq - watch->first_seq, data, size, out) : DOMAIN_MORE;
            if (result == DOMAIN_FOUND) found = watch->id;
            if (closed || result != DOMAIN_MORE) domain_remove(watch);
        }
    }
    ReleaseSRWLockExclusive(&watch_lock);
    return found;
}

void domain_watch_cleanup(BOOL all)
{
    ULONGLONG now = GetTickCount64();
    AcquireSRWLockExclusive(&watch_lock);
    for (int i = 0; i < DOMAIN_WATCH_LIMIT; i++)
        if (all || watches[i].expires <= now) domain_remove(&watches[i]);
    ReleaseSRWLockExclusive(&watch_lock);
}
