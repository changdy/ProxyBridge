#include "pb_internal.h"
#include "pbtest.h"

static const UINT8 source[] = {192, 0, 2, 1};
static const UINT8 dest[] = {192, 0, 2, 2};
static const UINT8 other[] = {192, 0, 2, 3};
static const UINT16 source_port = 44000, dest_port = 443;
static const UINT32 first_seq = 0xfffffff0u;

static void put16(UINT8* p, size_t value)
{
    p[0] = (UINT8)(value >> 8); p[1] = (UINT8)value;
}

static size_t make_hello(UINT8 hello[128], const char* host)
{
    size_t host_len = strlen(host);
    memset(hello, 0, 128);
    hello[0] = 22; hello[1] = 3; hello[2] = 1;               // TLS record
    hello[5] = 1;                                          // ClientHello
    size_t n = 9;
    hello[n++] = 3; hello[n++] = 3; n += 32;                // version and random
    hello[n++] = 0;                                        // session id
    put16(hello + n, 2); n += 2;
    put16(hello + n, 0x1301); n += 2;                       // cipher suite
    hello[n++] = 1; hello[n++] = 0;                         // compression methods
    put16(hello + n, 9 + host_len); n += 2;                 // extensions
    put16(hello + n, 0); n += 2;                            // server_name
    put16(hello + n, 5 + host_len); n += 2;
    put16(hello + n, 3 + host_len); n += 2;
    hello[n++] = 0;                                        // host_name
    put16(hello + n, host_len); n += 2;
    memcpy(hello + n, host, host_len); n += host_len;
    put16(hello + 3, n - 5);
    put16(hello + 7, n - 9);
    return n;
}

static UINT64 feed(const UINT8* data, size_t size, UINT32 offset, char name[256])
{
    return domain_watch_data(source_port, dest_port, source, dest, 4, first_seq + offset, data, size, FALSE, name);
}

int main(void)
{
    char name[256];
    static const UINT8 request[] = "GET / HTTP/1.1\r\nhOsT: Example.test:8080\t\r\n\r\n";
    static const UINT8 numeric[] = "GET / HTTP/1.1\r\nHost: [2001:db8::1]:8080\r\n\r\n";
    static const UINT8 other_protocol[] = "SSH-2.0-test\r\n";
    const size_t request_len = sizeof(request) - 1;
    domain_watch_start(11, source_port, dest_port, source, dest, 4, first_seq);
    CHECK(g_domain_watch_ports[source_port] == 1);
    CHECK(feed(request, request_len, 0, name) == 11 && strcmp(name, "Example.test") == 0);
    CHECK(g_domain_watch_ports[source_port] == 0);

    domain_watch_start(12, source_port, dest_port, source, dest, 4, first_seq);
    CHECK(feed(request + 23, request_len - 23, 23, name) == 0);         // suffix arrives first, including sequence wrap
    CHECK(g_domain_watch_ports[source_port] == 1);
    CHECK(feed(request, 23, 0, name) == 12 && strcmp(name, "Example.test") == 0);

    domain_watch_start(13, source_port, dest_port, source, dest, 4, first_seq);
    CHECK(feed(numeric, sizeof(numeric) - 1, 0, name) == 0 && !g_domain_watch_ports[source_port]);
    domain_watch_start(14, source_port, dest_port, source, dest, 4, first_seq);
    CHECK(feed(other_protocol, sizeof(other_protocol) - 1, 0, name) == 0 && !g_domain_watch_ports[source_port]);

    UINT8 hello[128];
    size_t hello_len = make_hello(hello, "tls.example.test");
    for (size_t cut = 1; cut < hello_len; cut++)
    {
        void* guard;
        UINT8* prefix = pb_guarded(hello, cut, &guard);
        domain_watch_start(15, source_port, dest_port, source, dest, 4, first_seq);
        CHECK(feed(prefix, cut, 0, name) == 0);
        pb_guard_release(guard);
        CHECK(feed(hello + cut, hello_len - cut, (UINT32)cut, name) == 15 && strcmp(name, "tls.example.test") == 0);
    }

    UINT8 fragmented[133];
    const size_t split = 38;
    memcpy(fragmented, hello, split);
    put16(fragmented + 3, split - 5);
    memcpy(fragmented + split, hello, 5);
    put16(fragmented + split + 3, hello_len - split);
    memcpy(fragmented + split + 5, hello + split, hello_len - split);
    domain_watch_start(16, source_port, dest_port, source, dest, 4, first_seq);
    CHECK(feed(fragmented, hello_len + 5, 0, name) == 16 && strcmp(name, "tls.example.test") == 0);

    domain_watch_start(17, source_port, dest_port, source, dest, 4, first_seq);
    domain_watch_start(18, source_port, dest_port, source, other, 4, first_seq);
    CHECK(g_domain_watch_ports[source_port] == 2);
    CHECK(domain_watch_data(source_port, dest_port, source, other, 4, first_seq, hello, hello_len, FALSE, name) == 18);
    CHECK(feed(hello, hello_len, 0, name) == 17 && !g_domain_watch_ports[source_port]);

    domain_watch_start(19, source_port, dest_port, source, dest, 4, first_seq);
    CHECK(feed(hello, 10, 0, name) == 0);
    domain_watch_cleanup(TRUE);
    CHECK(!g_domain_watch_ports[source_port] && feed(hello + 10, hello_len - 10, 10, name) == 0);
    return pbtest_done("test_domain");
}
