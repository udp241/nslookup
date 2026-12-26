#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <conio.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <windns.h>

static void remember_ip(const char* addr, int v6);

#define MAX_NAMES 64
static int g_defer;
static char g_a[MAX_NAMES][INET6_ADDRSTRLEN];
static char g_aaaa[MAX_NAMES][INET6_ADDRSTRLEN];
static char g_cname[MAX_NAMES][256];
static int g_na, g_naaaa, g_ncname;

static void remember_name(char list[][256], int* n, const char* s) {
    if (*n < MAX_NAMES) strcpy(list[(*n)++], s);
}

static void remember_addr(char list[][INET6_ADDRSTRLEN], int* n, const char* s) {
    for (int i = 0; i < *n; i++)
        if (strcmp(list[i], s) == 0) return;
    if (*n < MAX_NAMES) strcpy(list[(*n)++], s);
}

#ifdef _MSC_VER
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "dnsapi.lib")
#endif

#define C_RESET   "\x1b[0m"
#define C_BOLD    "\x1b[1m"
#define C_DIM     "\x1b[2m"
#define C_RED     "\x1b[38;5;203m"
#define C_GREEN   "\x1b[38;5;120m"
#define C_YELLOW  "\x1b[38;5;221m"
#define C_BLUE    "\x1b[38;5;111m"
#define C_CYAN    "\x1b[38;5;87m"
#define C_MAGENTA "\x1b[38;5;213m"
#define C_GRAY    "\x1b[38;5;245m"
#define C_BCYAN   "\x1b[96m"
#define C_BYELLOW "\x1b[93m"
#define C_BGREEN  "\x1b[92m"
#define C_BMAGENTA "\x1b[95m"
#define C_WHITE   "\x1b[37m"
#define C_AMBER   "\x1b[33m"

static void enable_vt_mode(void) {
    HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
    if (h == INVALID_HANDLE_VALUE) return;
    DWORD mode = 0;
    if (!GetConsoleMode(h, &mode)) return;
    SetConsoleMode(h, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
}

static int launched_standalone(void) {
    DWORD pids[4];
    DWORD n = GetConsoleProcessList(pids, 4);
    return (n <= 1);
}

static void pause_if_standalone(void) {
    if (!launched_standalone()) return;
    printf("\n" C_DIM "Press any key to close..." C_RESET);
    fflush(stdout);
    while (_kbhit()) (void)_getch();
    (void)_getch();
    printf("\n");
}

static void print_title_border(const char* title) {
    int border_length = 70;
    int title_length = (int)strlen(title);
    int padding = (border_length - title_length - 2) / 2;
    printf(C_CYAN);
    for (int i = 0; i < border_length; i++) printf("*");
    printf("\n*");
    for (int i = 0; i < padding; i++) printf(" ");
    printf(C_BOLD "%s" C_RESET C_CYAN, title);
    for (int i = 0; i < (border_length - title_length - padding - 2); i++) printf(" ");
    printf("*\n");
    for (int i = 0; i < border_length; i++) printf("*");
    printf(C_RESET "\n");
}

static struct {
    const char* name;
    WORD        type;
} g_types[] = {
    { "A",     DNS_TYPE_A     },
    { "AAAA",  DNS_TYPE_AAAA  },
    { "MX",    DNS_TYPE_MX    },
    { "NS",    DNS_TYPE_NS    },
    { "TXT",   DNS_TYPE_TEXT  },
    { "CNAME", DNS_TYPE_CNAME },
    { "SOA",   DNS_TYPE_SOA   },
    { "PTR",   DNS_TYPE_PTR   },
    { "SRV",   DNS_TYPE_SRV   },
    { NULL,    0              }
};

static WORD type_from_name(const char* s) {
    for (int i = 0; g_types[i].name; i++) {
        if (_stricmp(s, g_types[i].name) == 0) return g_types[i].type;
    }
    return 0;
}

static const char* name_from_type(WORD t) {
    for (int i = 0; g_types[i].name; i++) {
        if (g_types[i].type == t) return g_types[i].name;
    }
    return "?";
}

static int scheme_char(char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
           (c >= '0' && c <= '9') || c == '+' || c == '-' || c == '.';
}


static void normalize_target(const char* in, char* out, size_t outsz) {
    char buf[1024];
    size_t n = 0;

    while (*in == ' ' || *in == '\t' || *in == '\r' || *in == '\n') in++;
    while (in[n] && n + 1 < sizeof(buf)) { buf[n] = in[n]; n++; }
    buf[n] = 0;
    while (n > 0 && (buf[n-1] == ' ' || buf[n-1] == '\t' || buf[n-1] == '\r' || buf[n-1] == '\n'))
        buf[--n] = 0;

    if (n >= 2 && ((buf[0] == '"' && buf[n-1] == '"') || (buf[0] == '\'' && buf[n-1] == '\''))) {
        memmove(buf, buf + 1, n - 2);
        n -= 2;
        buf[n] = 0;
        while (n > 0 && (buf[n-1] == ' ' || buf[n-1] == '\t')) buf[--n] = 0;
        size_t lead = 0;
        while (buf[lead] == ' ' || buf[lead] == '\t') lead++;
        if (lead) memmove(buf, buf + lead, n - lead + 1);
    }

    char* p = buf;

    const char* sep = strstr(p, "://");
    if (sep && sep != p) {
        int ok = scheme_char(*p) && !(*p >= '0' && *p <= '9');
        for (const char* q = p + 1; ok && q < sep; q++) ok = scheme_char(*q);
        if (ok) p = (char*)sep + 3;
    } else if (p[0] == '/' && p[1] == '/') {
        p += 2;
    }

    p[strcspn(p, "/?#\\\\")] = 0;

    char* at = strrchr(p, '@');
    if (at) p = at + 1;

    char host[1024];
    size_t h = 0;
    if (*p == '[') {
        p++;
        while (*p && *p != ']') host[h++] = *p++;
    } else {
        int colons = 0;
        for (char* q = p; *q; q++) if (*q == ':') colons++;
        if (colons == 1) {
            char* colon = strchr(p, ':');
            int port = 1;
            for (char* q = colon + 1; *q; q++)
                if (*q < '0' || *q > '9') { port = 0; break; }
            if (port) *colon = 0;
        }
        while (*p) host[h++] = *p++;
    }
    host[h] = 0;

    while (h > 1 && host[h-1] == '.') host[--h] = 0;

    if (h >= outsz) h = outsz - 1;
    memcpy(out, host, h);
    out[h] = 0;
}

static void print_record(PDNS_RECORD r) {
    char addr[INET6_ADDRSTRLEN];

    switch (r->wType) {
        case DNS_TYPE_A: {
            struct in_addr a;
            a.S_un.S_addr = r->Data.A.IpAddress;
            inet_ntop(AF_INET, &a, addr, sizeof(addr));
            remember_ip(addr, 0);
            if (g_defer) { remember_addr(g_a, &g_na, addr); break; }
            printf("  " C_GRAY "%-22s" C_RESET C_DIM " %-6s " C_RESET
                   "TTL=" C_BLUE "%-6lu" C_RESET " " C_GREEN "%s" C_RESET "\n",
                   r->pName, "A", r->dwTtl, addr);
            break;
        }
        case DNS_TYPE_AAAA: {
            inet_ntop(AF_INET6, &r->Data.AAAA.Ip6Address, addr, sizeof(addr));
            remember_ip(addr, 1);
            if (g_defer) { remember_addr(g_aaaa, &g_naaaa, addr); break; }
            printf("  " C_GRAY "%-22s" C_RESET C_DIM " %-6s " C_RESET
                   "TTL=" C_BLUE "%-6lu" C_RESET " " C_GREEN "%s" C_RESET "\n",
                   r->pName, "AAAA", r->dwTtl, addr);
            break;
        }
        case DNS_TYPE_CNAME:
            if (g_defer) { remember_name(g_cname, &g_ncname, r->Data.CNAME.pNameHost); break; }
            printf("  " C_GRAY "%-22s" C_RESET C_DIM " %-6s " C_RESET
                   "TTL=" C_BLUE "%-6lu" C_RESET " -> " C_YELLOW "%s" C_RESET "\n",
                   r->pName, "CNAME", r->dwTtl, r->Data.CNAME.pNameHost);
            break;
        case DNS_TYPE_MX:
            printf("  " C_GRAY "%-22s" C_RESET C_DIM " %-6s " C_RESET
                   "TTL=" C_BLUE "%-6lu" C_RESET " pref=" C_MAGENTA "%-4u" C_RESET
                   " " C_YELLOW "%s" C_RESET "\n",
                   r->pName, "MX", r->dwTtl,
                   r->Data.MX.wPreference, r->Data.MX.pNameExchange);
            break;
        case DNS_TYPE_NS:
            printf("  " C_GRAY "%-22s" C_RESET C_DIM " %-6s " C_RESET
                   "TTL=" C_BLUE "%-6lu" C_RESET " " C_YELLOW "%s" C_RESET "\n",
                   r->pName, "NS", r->dwTtl, r->Data.NS.pNameHost);
            break;
        case DNS_TYPE_PTR:
            printf("  " C_GRAY "%-22s" C_RESET C_DIM " %-6s " C_RESET
                   "TTL=" C_BLUE "%-6lu" C_RESET " " C_YELLOW "%s" C_RESET "\n",
                   r->pName, "PTR", r->dwTtl, r->Data.PTR.pNameHost);
            break;
        case DNS_TYPE_TEXT: {
            printf("  " C_GRAY "%-22s" C_RESET C_DIM " %-6s " C_RESET
                   "TTL=" C_BLUE "%-6lu" C_RESET " ",
                   r->pName, "TXT", r->dwTtl);
            for (DWORD i = 0; i < r->Data.TXT.dwStringCount; i++) {
                printf(C_GREEN "\"%s\"" C_RESET, r->Data.TXT.pStringArray[i]);
                if (i + 1 < r->Data.TXT.dwStringCount) printf(" ");
            }
            printf("\n");
            break;
        }
        case DNS_TYPE_SOA:
            printf("  " C_GRAY "%-22s" C_RESET C_DIM " %-6s " C_RESET
                   "TTL=" C_BLUE "%lu" C_RESET "\n", r->pName, "SOA", r->dwTtl);
            printf("    " C_DIM "primary :" C_RESET " " C_YELLOW "%s" C_RESET "\n",
                   r->Data.SOA.pNamePrimaryServer);
            printf("    " C_DIM "mailbox :" C_RESET " " C_YELLOW "%s" C_RESET "\n",
                   r->Data.SOA.pNameAdministrator);
            printf("    " C_DIM "serial  :" C_RESET " %lu\n", r->Data.SOA.dwSerialNo);
            printf("    " C_DIM "refresh :" C_RESET " %lu\n", r->Data.SOA.dwRefresh);
            printf("    " C_DIM "retry   :" C_RESET " %lu\n", r->Data.SOA.dwRetry);
            printf("    " C_DIM "expire  :" C_RESET " %lu\n", r->Data.SOA.dwExpire);
            printf("    " C_DIM "min ttl :" C_RESET " %lu\n", r->Data.SOA.dwDefaultTtl);
            break;
        case DNS_TYPE_SRV:
            printf("  " C_GRAY "%-22s" C_RESET C_DIM " %-6s " C_RESET
                   "TTL=" C_BLUE "%-6lu" C_RESET
                   " prio=" C_MAGENTA "%u" C_RESET
                   " weight=" C_MAGENTA "%u" C_RESET
                   " port=" C_MAGENTA "%u" C_RESET
                   " " C_YELLOW "%s" C_RESET "\n",
                   r->pName, "SRV", r->dwTtl,
                   r->Data.SRV.wPriority, r->Data.SRV.wWeight,
                   r->Data.SRV.wPort, r->Data.SRV.pNameTarget);
            break;
        default:
            printf("  " C_GRAY "%-22s" C_RESET C_DIM " type=%u TTL=%lu" C_RESET "\n",
                   r->pName, r->wType, r->dwTtl);
            break;
    }
}

static WORD default_type_for(const char* host, WORD type) {
    struct in6_addr a6;
    if (type == DNS_TYPE_A && inet_pton(AF_INET6, host, &a6) == 1) return DNS_TYPE_AAAA;
    return type;
}

static int server_list(const char* server, IP4_ARRAY* list, PIP4_ARRAY* out) {
    *out = NULL;
    if (server && *server) {
        memset(list, 0, sizeof(*list));
        list->AddrCount = 1;
        list->AddrArray[0] = inet_addr(server);
        if (list->AddrArray[0] == INADDR_NONE && strcmp(server, "255.255.255.255") != 0) {
            struct addrinfo hints, *res = NULL;
            memset(&hints, 0, sizeof(hints));
            hints.ai_family = AF_INET;
            hints.ai_socktype = SOCK_DGRAM;
            if (getaddrinfo(server, NULL, &hints, &res) != 0 || !res) {
                fprintf(stderr, C_RED "[!] could not resolve dns server: %s" C_RESET "\n", server);
                return -1;
            }
            list->AddrArray[0] = ((struct sockaddr_in*)res->ai_addr)->sin_addr.s_addr;
            freeaddrinfo(res);
        }
        *out = list;
    }
    return 0;
}

static void print_query_header(const char* host, const char* server) {
    printf("\n");
    if (server && *server) printf(C_DIM "Server: " C_RESET "%s\n", server);
    printf(C_BCYAN "Query: " C_RESET C_BYELLOW "%s" C_RESET "\n", host);
}

static void print_sections(void) {
    if (g_ncname) {
        printf("\n" C_BCYAN "CNAME:" C_RESET "\n");
        for (int i = 0; i < g_ncname; i++) printf("  " C_BYELLOW "%s" C_RESET "\n", g_cname[i]);
    }
    if (g_na) {
        printf("\n" C_BCYAN "IPv4 (A Records):" C_RESET "\n");
        for (int i = 0; i < g_na; i++) printf("  " C_BGREEN "%s" C_RESET "\n", g_a[i]);
    }
    if (g_naaaa) {
        printf("\n" C_BCYAN "IPv6 (AAAA Records):" C_RESET "\n");
        for (int i = 0; i < g_naaaa; i++) printf("  " C_BGREEN "%s" C_RESET "\n", g_aaaa[i]);
    }
}

static void print_time_split(long long ms, int v4, int v6) {
    printf("\n" C_WHITE "Time: " C_AMBER "%lldms" C_WHITE " | Found: " C_BYELLOW "%d IPv4, %d IPv6" C_RESET "\n",
           ms, v4, v6);
}

static void print_time_count(long long ms, int count) {
    printf("\n" C_WHITE "Time: " C_AMBER "%lldms" C_WHITE " | Found: " C_BYELLOW "%d" C_RESET "\n", ms, count);
}

static void print_dns_reason(DNS_STATUS st) {
    const char* msg = NULL;
    switch (st) {
        case DNS_ERROR_RCODE_NAME_ERROR:     msg = "host not found (NXDOMAIN)"; break;
        case DNS_INFO_NO_RECORDS:            msg = "no records found (NO_DATA)"; break;
        case DNS_ERROR_RCODE_SERVER_FAILURE: msg = "server failure (SERVFAIL)"; break;
        case DNS_ERROR_RCODE_REFUSED:        msg = "query refused (REFUSED)"; break;
        case DNS_ERROR_RCODE_FORMAT_ERROR:   msg = "format error (FORMERR)"; break;
        case DNS_ERROR_RCODE_NOT_IMPLEMENTED:msg = "not implemented (NOTIMP)"; break;
        case ERROR_TIMEOUT:                  msg = "query timed out"; break;
        case DNS_ERROR_NO_DNS_SERVERS:       msg = "no DNS servers configured"; break;
    }
    if (msg) fprintf(stderr, C_YELLOW "  [!] %s" C_RESET "\n", msg);
    else     fprintf(stderr, C_YELLOW "  [!] dns error %lu" C_RESET "\n", (unsigned long)st);
}

static void print_lookup_failed(DNS_STATUS st) {
    fflush(stdout);
    fprintf(stderr, C_RED C_BOLD "  That Bitch Got Hit!!" C_RESET "\n");
    print_dns_reason(st);
}

#define MAX_IPS 64

static struct {
    char addr[INET6_ADDRSTRLEN];
    int  v6;
} g_ips[MAX_IPS];
static int g_nip;

static void remember_ip(const char* addr, int v6) {
    for (int i = 0; i < g_nip; i++)
        if (strcmp(g_ips[i].addr, addr) == 0) return;
    if (g_nip >= MAX_IPS) return;
    strcpy(g_ips[g_nip].addr, addr);
    g_ips[g_nip].v6 = v6;
    g_nip++;
}

static void reverse_name(const char* ip, int v6, char* out, size_t outsz) {
    if (!v6) {
        unsigned a, b, c, d;
        sscanf(ip, "%u.%u.%u.%u", &a, &b, &c, &d);
        snprintf(out, outsz, "%u.%u.%u.%u.in-addr.arpa", d, c, b, a);
        return;
    }
    struct in6_addr a6;
    inet_pton(AF_INET6, ip, &a6);
    size_t n = 0;
    for (int i = 15; i >= 0; i--) {
        n += snprintf(out + n, outsz - n, "%x.%x.", a6.s6_addr[i] & 0xf, a6.s6_addr[i] >> 4);
    }
    snprintf(out + n, outsz - n, "ip6.arpa");
}

static int ptr_lookup(const char* ip, int v6, PIP4_ARRAY srv_ptr, char* name, size_t namesz) {
    char rev[80];
    reverse_name(ip, v6, rev, sizeof(rev));
    PDNS_RECORD records = NULL;
    DNS_STATUS st = DnsQuery_A(rev, DNS_TYPE_PTR, DNS_QUERY_STANDARD | DNS_QUERY_BYPASS_CACHE,
                               srv_ptr, &records, NULL);
    if (st != 0) return 0;
    int found = 0;
    for (PDNS_RECORD r = records; r != NULL; r = r->pNext) {
        if (r->wType == DNS_TYPE_PTR) {
            strncpy(name, r->Data.PTR.pNameHost, namesz - 1);
            name[namesz - 1] = 0;
            found = 1;
            break;
        }
    }
    DnsRecordListFree(records, DnsFreeRecordList);
    return found;
}

static void print_reverse_dns(PIP4_ARRAY srv_ptr) {
    int header = 0;
    for (int i = 0; i < g_nip; i++) {
        char name[256];
        if (!ptr_lookup(g_ips[i].addr, g_ips[i].v6, srv_ptr, name, sizeof(name))) continue;
        if (!header) {
            printf("\n" C_BCYAN "Reverse DNS:" C_RESET "\n");
            header = 1;
        }
        printf("  " C_BGREEN "%s" C_RESET C_DIM " -> " C_RESET C_BMAGENTA "%s" C_RESET "\n", g_ips[i].addr, name);
    }
}

static long long elapsed_ms(LARGE_INTEGER start) {
    LARGE_INTEGER end, freq;
    QueryPerformanceCounter(&end);
    QueryPerformanceFrequency(&freq);
    return (end.QuadPart - start.QuadPart) * 1000 / freq.QuadPart;
}

static int fetch_records(const char* host, WORD type, PIP4_ARRAY srv_ptr, int skip_cname, DNS_STATUS* status) {
    PDNS_RECORD records = NULL;

    DNS_STATUS st = DnsQuery_A(
        host,
        type,
        DNS_QUERY_STANDARD | DNS_QUERY_BYPASS_CACHE,
        srv_ptr,
        &records,
        NULL
    );

    *status = st;
    if (st != 0) return -1;

    int count = 0;
    for (PDNS_RECORD r = records; r != NULL; r = r->pNext) {
        if (type != DNS_TYPE_ANY && r->wType != type &&
            !(type == DNS_TYPE_A && r->wType == DNS_TYPE_CNAME) &&
            !(type == DNS_TYPE_AAAA && r->wType == DNS_TYPE_CNAME)) {
            continue;
        }
        if (skip_cname && r->wType == DNS_TYPE_CNAME) continue;
        print_record(r);
        count++;
    }

    DnsRecordListFree(records, DnsFreeRecordList);
    return count;
}

static int is_ip_literal(const char* host) {
    struct in_addr a4;
    struct in6_addr a6;
    return inet_pton(AF_INET, host, &a4) == 1 || inet_pton(AF_INET6, host, &a6) == 1;
}

static int reverse_lookup(const char* ip, const char* server);

static int do_query(const char* host, WORD type, const char* server) {
    IP4_ARRAY srv_list;
    PIP4_ARRAY srv_ptr = NULL;
    if (server_list(server, &srv_list, &srv_ptr) < 0) return -1;

    g_nip = 0;
    g_na = g_naaaa = g_ncname = 0;
    LARGE_INTEGER start;
    QueryPerformanceCounter(&start);

    if (type == DNS_TYPE_PTR && is_ip_literal(host)) {
        return reverse_lookup(host, server);
    }

    if (type != 0) {
        print_query_header(host, server);
        int grouped = (type == DNS_TYPE_A || type == DNS_TYPE_AAAA || type == DNS_TYPE_CNAME);
        g_defer = grouped;
        DNS_STATUS st;
        int count = fetch_records(host, type, srv_ptr, 0, &st);
        g_defer = 0;
        long long ms = elapsed_ms(start);
        if (count < 0) {
            print_lookup_failed(st);
            return -1;
        }
        if (count == 0) {
            fprintf(stderr, C_YELLOW "  [!] no %s records returned" C_RESET "\n",
                    name_from_type(type));
        }
        if (grouped) print_sections();
        if (type == DNS_TYPE_A || type == DNS_TYPE_AAAA) print_reverse_dns(srv_ptr);
        if (type == DNS_TYPE_A || type == DNS_TYPE_AAAA) {
            print_time_split(ms, g_na, g_naaaa);
        } else {
            print_time_count(ms, count);
        }
        return 0;
    }

    if (is_ip_literal(host)) {
        type = default_type_for(host, DNS_TYPE_A);
        print_query_header(host, server);
        g_defer = 1;
        DNS_STATUS st;
        int count = fetch_records(host, type, srv_ptr, 0, &st);
        g_defer = 0;
        long long ms = elapsed_ms(start);
        if (count < 0) {
            print_lookup_failed(st);
            return -1;
        }
        if (count == 0) {
            fprintf(stderr, C_YELLOW "  [!] no %s records returned" C_RESET "\n",
                    name_from_type(type));
        }
        print_sections();
        print_reverse_dns(srv_ptr);
        print_time_split(ms, g_na, g_naaaa);
        return 0;
    }

    print_query_header(host, server);
    DNS_STATUS st_a, st_aaaa;
    g_defer = 1;
    int a = fetch_records(host, DNS_TYPE_A, srv_ptr, 0, &st_a);
    int aaaa = fetch_records(host, DNS_TYPE_AAAA, srv_ptr, a > 0, &st_aaaa);
    g_defer = 0;
    long long ms = elapsed_ms(start);
    if (a < 0 && aaaa < 0) {
        print_lookup_failed(st_a != 0 ? st_a : st_aaaa);
        return -1;
    }
    if (a <= 0 && aaaa <= 0) {
        fprintf(stderr, C_YELLOW "  [!] no A or AAAA records returned" C_RESET "\n");
    }
    print_sections();
    print_reverse_dns(srv_ptr);
    print_time_split(ms, g_na, g_naaaa);
    return 0;
}

static int reverse_lookup(const char* ip, const char* server) {
    struct in_addr a4;
    struct in6_addr a6;
    char arpa[80];

    if (inet_pton(AF_INET, ip, &a4) == 1) {
        const unsigned char* b = (const unsigned char*)&a4;
        snprintf(arpa, sizeof(arpa), "%u.%u.%u.%u.in-addr.arpa", b[3], b[2], b[1], b[0]);
    } else if (inet_pton(AF_INET6, ip, &a6) == 1) {
        reverse_name(ip, 1, arpa, sizeof(arpa));
    } else {
        fprintf(stderr, C_RED "[!] invalid ip address for reverse lookup" C_RESET "\n");
        return -1;
    }
    return do_query(arpa, DNS_TYPE_PTR, server);
}

static void print_usage(const char* prog) {
    printf(C_BOLD "Usage:" C_RESET "\n");
    printf("  %s " C_DIM "[options] " C_RESET "<host>" C_DIM " [server]" C_RESET "\n", prog);
    printf("  %s " C_DIM "(no args = interactive mode, like real nslookup)" C_RESET "\n\n", prog);
    printf(C_BOLD "Options:" C_RESET "\n");
    printf("  " C_CYAN "-t <type>" C_RESET "    record type: A, AAAA, MX, NS, TXT, CNAME, SOA, PTR, SRV (default A and AAAA)\n");
    printf("  " C_CYAN "-s <server>" C_RESET "  custom dns server (default: system)\n");
    printf("  " C_CYAN "-x <ip>" C_RESET "      reverse lookup (PTR) for an ipv4 or ipv6 address\n");
    printf("  " C_CYAN "-h" C_RESET "           this help\n\n");
    printf(C_BOLD "Interactive commands:" C_RESET "\n");
    printf("  " C_CYAN "set type=<TYPE>" C_RESET "  change record type for next queries\n");
    printf("  " C_CYAN "server <ip>" C_RESET "      change dns server\n");
    printf("  " C_CYAN "exit" C_RESET " / " C_CYAN "quit" C_RESET "  leave the prompt\n\n");
    printf(C_DIM "Examples:\n");
    printf("  %s google.com\n", prog);
    printf("  %s https://google.com/search?q=test\n", prog);
    printf("  %s -t MX rhino.gg\n", prog);
    printf("  %s -t TXT -s 1.1.1.1 cloudflare.com\n", prog);
    printf("  %s -x 8.8.8.8\n" C_RESET, prog);
}

static void interactive(WORD start_type, const char* start_server) {
    char line[512];
    WORD cur_type = start_type;
    char cur_server[64] = {0};
    if (start_server) strncpy(cur_server, start_server, sizeof(cur_server) - 1);

    printf(C_DIM "  interactive mode. type 'exit' to quit, '?' for help.\n\n" C_RESET);

    for (;;) {
        printf(C_BOLD C_GREEN "rhino" C_RESET C_GRAY "@" C_RESET
               C_BOLD C_BLUE "nslookup" C_RESET C_GRAY " > " C_RESET);
        if (!fgets(line, sizeof(line), stdin)) break;
        line[strcspn(line, "\r\n")] = 0;

        char* p = line;
        while (*p == ' ' || *p == '\t') p++;
        if (!*p) continue;

        if (_stricmp(p, "exit") == 0 || _stricmp(p, "quit") == 0) break;
        if (strcmp(p, "?") == 0 || _stricmp(p, "help") == 0) {
            printf(C_DIM "  set type=A|AAAA|MX|NS|TXT|CNAME|SOA|PTR|SRV\n"
                          "  server <ip>\n"
                          "  <hostname>      query the current type\n"
                          "  exit / quit\n\n" C_RESET);
            continue;
        }

        if (_strnicmp(p, "set type=", 9) == 0) {
            char tname[32];
            const char* tv = p + 9;
            size_t tn;
            while (*tv == ' ' || *tv == '\t') tv++;
            snprintf(tname, sizeof(tname), "%s", tv);
            tn = strlen(tname);
            while (tn > 0 && (tname[tn-1] == ' ' || tname[tn-1] == '\t')) tname[--tn] = 0;
            WORD t = type_from_name(tname);
            if (t == 0) {
                fprintf(stderr, C_RED "  [!] unknown type: %s" C_RESET "\n", tname);
            } else {
                cur_type = t;
                printf(C_DIM "  type set to " C_RESET C_BOLD "%s" C_RESET "\n",
                       name_from_type(cur_type));
            }
            continue;
        }

        if (_strnicmp(p, "server ", 7) == 0) {
            const char* s = p + 7;
            char server_buf[64];
            size_t sn;
            IP4_ARRAY srv_check;
            PIP4_ARRAY srv_out = NULL;
            while (*s == ' ' || *s == '\t') s++;
            snprintf(server_buf, sizeof(server_buf), "%s", s);
            sn = strlen(server_buf);
            while (sn > 0 && (server_buf[sn-1] == ' ' || server_buf[sn-1] == '\t')) server_buf[--sn] = 0;
            if (!server_buf[0]) {
                fprintf(stderr, C_RED "  [!] missing dns server" C_RESET "\n");
            } else if (server_list(server_buf, &srv_check, &srv_out) == 0) {
                snprintf(cur_server, sizeof(cur_server), "%s", server_buf);
                printf(C_DIM "  server set to " C_RESET C_BOLD "%s" C_RESET "\n", cur_server);
            }
            continue;
        }

        char target[512];
        normalize_target(p, target, sizeof(target));
        if (*target) do_query(target, cur_type, *cur_server ? cur_server : NULL);
    }
}

static void standalone_loop(WORD type, const char* server) {
    if (!launched_standalone()) return;
    char line[512];
    for (;;) {
        printf("\n" C_GRAY "Enter new IP: " C_RESET);
        fflush(stdout);
        if (!fgets(line, sizeof(line), stdin)) break;
        line[strcspn(line, "\r\n")] = 0;
        char* p = line;
        while (*p == ' ' || *p == '\t') p++;
        if (!*p) continue;
        if (_stricmp(p, "exit") == 0 || _stricmp(p, "quit") == 0 || _stricmp(p, "q") == 0) break;
        char target[512];
        normalize_target(p, target, sizeof(target));
        if (*target) {
            do_query(target, type, server);
        }
    }
}

int main(int argc, char* argv[]) {
    SetConsoleTitleA("Rhino is a God");
    SetConsoleOutputCP(CP_UTF8);
    enable_vt_mode();

    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        fprintf(stderr, C_RED "[!] WSAStartup failed" C_RESET "\n");
        return 1;
    }

    print_title_border("Rhino's NSLookup Tool");

    WORD        type   = 0;
    const char* server = NULL;
    const char* host   = NULL;
    int         do_reverse = 0;
    const char* reverse_ip = NULL;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-t") == 0 && i + 1 < argc) {
            WORD t = type_from_name(argv[++i]);
            if (t == 0) {
                fprintf(stderr, C_RED "[!] unknown type: %s" C_RESET "\n", argv[i]);
                pause_if_standalone();
                WSACleanup();
                return 1;
            }
            type = t;
        }
        else if (strcmp(argv[i], "-s") == 0 && i + 1 < argc) {
            server = argv[++i];
        }
        else if (strcmp(argv[i], "-x") == 0 && i + 1 < argc) {
            do_reverse = 1;
            reverse_ip = argv[++i];
        }
        else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            print_usage(argv[0]);
            pause_if_standalone();
            WSACleanup();
            return 0;
        }
        else if (argv[i][0] != '-') {
            if (!host)        host   = argv[i];
            else if (!server) server = argv[i];
        }
        else {
            fprintf(stderr, C_RED "[!] unknown option: %s" C_RESET "\n", argv[i]);
            print_usage(argv[0]);
            pause_if_standalone();
            WSACleanup();
            return 1;
        }
    }

    char target[512];

    int rc = 0;
    if (do_reverse) {
        normalize_target(reverse_ip, target, sizeof(target));
        rc = reverse_lookup(target, server);
        standalone_loop(type, server);
    } else if (host) {
        normalize_target(host, target, sizeof(target));
        if (!*target) {
            fprintf(stderr, C_RED "[!] no host found in: %s" C_RESET "\n", host);
            rc = -1;
        } else {
            rc = do_query(target, type, server);
        }
        standalone_loop(type, server);
    } else {
        interactive(type, server);
    }

    WSACleanup();
    return rc < 0 ? 1 : 0;
}
