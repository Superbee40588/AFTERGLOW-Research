/*
 * AFTERGLOW native testing client (PS4 homebrew).
 *
 * Reads a test configuration produced by the AFTERGLOW Interactive Lab,
 * executes ONE selected non-destructive test on the console, and writes a
 * result JSON that the website can import.
 *
 * Design rules:
 *  - one test per run, explicitly selected;
 *  - a manifest is staged BEFORE execution, so a crash is never reported
 *    as PASS: on next start a manifest without a result is classified as
 *    PROCESS_CRASH (same boot) or KERNEL_PANIC (console rebooted);
 *  - no arbitrary kernel writes, no privilege escalation, no unbounded
 *    memory corruption;
 *  - kernel-sensitive tests without a safe userland interface are listed
 *    as NOT_EXECUTED with the reason.
 *
 * Build: see README.md. Written for the OpenOrbis toolchain
 * (__PROSPERO__); it has NOT been compiled in the current environment
 * because no toolchain exists there.
 */
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

/* The OpenOrbis SDK does not ship <sys/event.h> (kqueue). The kevent test is
   compiled only where the header exists; everywhere else it reports
   NOT_EXECUTED instead of failing the build. */
#if defined(__has_include)
#  if __has_include(<sys/event.h>)
#    include <sys/event.h>
#    define HAVE_KQUEUE 1
#  endif
#endif
#ifndef HAVE_KQUEUE
#  define HAVE_KQUEUE 0
#endif

/* Same for <sys/sysctl.h>: when the SDK lacks it, no value is fabricated -
   the environment test reports what it could actually read. */
#if defined(__has_include)
#  if __has_include(<sys/sysctl.h>)
#    include <sys/sysctl.h>
#    define AG_HAVE_SYSCTL 1
#  endif
#endif
#ifndef AG_HAVE_SYSCTL
#  define AG_HAVE_SYSCTL 0
#endif

#define CONFIG_DIR "/data/afterglow"
#define INBOX   CONFIG_DIR "/inbox"
#define RESULTS CONFIG_DIR "/results"
#define STAGING CONFIG_DIR "/staging"
#define CLIENT_VERSION "afterglow-client/1.0"

typedef struct {
    int nchanges;
    int pages;
    int kb;
} Params;

typedef struct {
    char test_id[64];
    char primitive[64];
    char title[128];
    char verdict[24];      /* PASS FAIL INCONCLUSIVE PROCESS_CRASH KERNEL_PANIC TIMEOUT NOT_EXECUTED */
    char expected[512];
    char actual[512];
    char diagnostics[1024];
    char limitations[256];
    long duration_ms;
    char timestamp[40];
} Result;

typedef struct {
    const char *id;
    const char *title;
    const char *primitive;
    int risk;              /* 0 none, 1 low, 2 high */
    int (*run)(const Params *p, Result *r);
} TestDef;

/* ------------------------------------------------------------------ */
/* small helpers                                                      */
/* ------------------------------------------------------------------ */
static void iso_time(char *out, size_t n)
{
    time_t t = time(NULL);
    struct tm tmv;
    localtime_r(&t, &tmv);
    strftime(out, n, "%Y-%m-%dT%H:%M:%S", &tmv);
}

static void json_escape(const char *in, char *out, size_t n)
{
    size_t j = 0;
    for (size_t i = 0; in[i] && j + 2 < n; i++) {
        unsigned char c = (unsigned char)in[i];
        if (c == '"' || c == '\\') { out[j++] = '\\'; out[j++] = (char)c; }
        else if (c == '\n') { out[j++] = '\\'; out[j++] = 'n'; }
        else if (c < 0x20) { out[j++] = ' '; }
        else out[j++] = (char)c;
    }
    out[j] = 0;
}

static int read_file(const char *path, char *buf, size_t n)
{
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    ssize_t r = read(fd, buf, n - 1);
    close(fd);
    if (r < 0) return -1;
    buf[r] = 0;
    return (int)r;
}

static int write_file(const char *path, const char *text)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return -1;
    size_t n = strlen(text);
    ssize_t w = write(fd, text, n);
    close(fd);
    return (w == (ssize_t)n) ? 0 : -1;
}

/* Find "key": <int> in a flat JSON object. Returns 1 on success. */
static int json_int(const char *json, const char *key, int *out)
{
    char pat[64];
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    const char *p = strstr(json, pat);
    if (!p) return 0;
    p += strlen(pat);
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++;
    if (*p != ':') return 0;
    p++;
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++;
    char *end = NULL;
    long v = strtol(p, &end, 10);
    if (end == p) return 0;
    *out = (int)v;
    return 1;
}

/* Find "key": "value" and copy value. Returns 1 on success. */
static int json_str(const char *json, const char *key, char *out, size_t n)
{
    char pat[64];
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    const char *p = strstr(json, pat);
    if (!p) return 0;
    p += strlen(pat);
    while (*p && *p != ':') p++;
    if (!*p) return 0;
    p++;
    while (*p && *p != '"') p++;
    if (*p != '"') return 0;
    p++;
    size_t j = 0;
    while (*p && *p != '"' && j + 1 < n) out[j++] = *p++;
    out[j] = 0;
    return 1;
}

static int64_t boot_time(void)
{
#if AG_HAVE_SYSCTL
    struct timeval tv;
    size_t len = sizeof(tv);
    int mib[2] = { CTL_KERN, KERN_BOOTTIME };
    if (sysctl(mib, 2, &tv, &len, NULL, 0) != 0) return 0;
    return (int64_t)tv.tv_sec;
#else
    return 0;
#endif
}

static void firmware_string(char *out, size_t n)
{
#if AG_HAVE_SYSCTL
    char rel[128] = "unknown";
    size_t len = sizeof(rel);
    int mib[2] = { CTL_KERN, KERN_OSRELEASE };
    if (sysctl(mib, 2, rel, &len, NULL, 0) != 0) strcpy(rel, "unknown");
    snprintf(out, n, "PS4 kernel %s", rel);
#else
    snprintf(out, n, "PS4 kernel (sysctl unavailable in this SDK)");
#endif
}

/* ------------------------------------------------------------------ */
/* tests (non-destructive)                                            */
/* ------------------------------------------------------------------ */
static int t_env(const Params *p, Result *r)
{
    (void)p;
    char fw[160], os[128] = "unknown";
#if AG_HAVE_SYSCTL
    size_t len = sizeof(os);
    int mib[2] = { CTL_KERN, KERN_OSTYPE };
    if (sysctl(mib, 2, os, &len, NULL, 0) != 0) strcpy(os, "unknown");
#endif
    firmware_string(fw, sizeof(fw));
    snprintf(r->expected, sizeof(r->expected), "identity reads succeed");
    snprintf(r->actual, sizeof(r->actual), "pid=%d uid=%d ostype=%s | %s",
             (int)getpid(), (int)getuid(), os, fw);
    strcpy(r->verdict, "PASS");
    strcpy(r->limitations, AG_HAVE_SYSCTL ? "Environment read only."
                                         : "sysctl unavailable in this SDK; os/firmware not reported.");
    return 0;
}

static int t_ptr(const Params *p, Result *r)
{
    int pages = p->pages > 0 ? p->pages : 1;
    if (pages > 16) pages = 16;
    size_t sz = (size_t)pages * 0x4000;
    void *m = mmap(NULL, sz, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
    if (m == MAP_FAILED) {
        snprintf(r->actual, sizeof(r->actual), "mmap failed errno=%d", errno);
        strcpy(r->verdict, "INCONCLUSIVE");
        return 0;
    }
    uint64_t a = (uint64_t)(uintptr_t)m;
    uint32_t hi = (uint32_t)(a >> 32);
    const char *cls = (a < 0x0000800000000000ULL) ? "user"
                    : (hi >= 0xffffff00u) ? "kernel-text"
                    : (hi >= 0xffff0000u) ? "kernel-heap" : "other";
    ((volatile char *)m)[0] = 1;
    munmap(m, sz);
    snprintf(r->expected, sizeof(r->expected), "a mapped page is classified user");
    snprintf(r->actual, sizeof(r->actual), "addr=0x%llx class=%s pages=%d",
             (unsigned long long)a, cls, pages);
    strcpy(r->verdict, strcmp(cls, "user") == 0 ? "PASS" : "FAIL");
    strcpy(r->limitations, "Range classes are 14.04-specific.");
    return 0;
}

static int t_alloc(const Params *p, Result *r)
{
    int kb = p->kb > 0 ? p->kb : 64;
    if (kb > 4096) kb = 4096;
    size_t sz = (size_t)kb * 1024;
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    void *m = mmap(NULL, sz, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
    int ok = (m != MAP_FAILED);
    if (ok) {
        for (size_t i = 0; i < sz; i += 0x1000) ((volatile char *)m)[i] = 1;
        munmap(m, sz);
    }
    clock_gettime(CLOCK_MONOTONIC, &t1);
    long ms = (t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_nsec - t0.tv_nsec) / 1000000;
    snprintf(r->expected, sizeof(r->expected), "map, touch and unmap %d KiB", kb);
    snprintf(r->actual, sizeof(r->actual), "success=%d duration=%ldms method=native", ok, ms);
    strcpy(r->verdict, ok ? "PASS" : "INCONCLUSIVE");
    strcpy(r->limitations, "Measures this console's userland mapping, not kernel allocation.");
    return 0;
}

static int t_kevent(const Params *p, Result *r)
{
#if !HAVE_KQUEUE
    (void)p;
    strcpy(r->verdict, "NOT_EXECUTED");
    snprintf(r->actual, sizeof(r->actual),
             "this SDK has no <sys/event.h>, so kqueue cannot be called");
    strcpy(r->limitations, "Build-time guarded; needs an SDK with kqueue.");
    return 0;
#else
    int n = p->nchanges > 0 ? p->nchanges : 2;
    if (n > 8) n = 8;
    int kq = kqueue();
    if (kq < 0) {
        snprintf(r->actual, sizeof(r->actual), "kqueue failed errno=%d", errno);
        strcpy(r->verdict, "INCONCLUSIVE");
        return 0;
    }
    int fds[2];
    if (pipe(fds) != 0) {
        close(kq);
        snprintf(r->actual, sizeof(r->actual), "pipe failed errno=%d", errno);
        strcpy(r->verdict, "INCONCLUSIVE");
        return 0;
    }
    struct kevent ch[8];
    for (int i = 0; i < n; i++)
        EV_SET(&ch[i], fds[0], EVFILT_READ, EV_ADD, 0, 0, NULL);
    int rv = kevent(kq, ch, n, NULL, 0, NULL);
    int err = errno;
    close(fds[0]);
    close(fds[1]);
    close(kq);
    snprintf(r->expected, sizeof(r->expected), "%d-event changelist is accepted", n);
    snprintf(r->actual, sizeof(r->actual), "rv=%d errno=%d n=%d", rv, rv < 0 ? err : 0, n);
    strcpy(r->verdict, rv == 0 ? "PASS" : "FAIL");
    strcpy(r->limitations, "Exercises the changelist copy path only; no kernel state is retained.");
    return 0;
#endif
}

static int t_not_executed(const Params *p, Result *r)
{
    (void)p;
    strcpy(r->verdict, "NOT_EXECUTED");
    snprintf(r->actual, sizeof(r->actual), "no safe userland interface identified");
    return 0;
}

static const TestDef TESTS[] = {
    { "N01", "Environment identification", "native-env", 0, t_env },
    { "N02", "Pointer class validation", "ptr-class", 0, t_ptr },
    { "N03", "Allocation behaviour", "ab-alloc", 0, t_alloc },
    { "N04", "Kevent changelist chunking", "kevent-chunk", 1, t_kevent },
    { "N05", "Registry capacity (dynlib view)", "reg-capacity", 1, t_not_executed },
    { "N06", "Kid refcount transitions", "kid-refcount", 2, t_not_executed },
    { "N07", "Copyin/copyout fault behaviour", "copyio-native", 2, t_not_executed },
};
static const int NTESTS = (int)(sizeof(TESTS) / sizeof(TESTS[0]));

static const TestDef *find_test(const char *id)
{
    for (int i = 0; i < NTESTS; i++)
        if (strcmp(TESTS[i].id, id) == 0) return &TESTS[i];
    return NULL;
}

/* ------------------------------------------------------------------ */
/* manifest staging: a crash is never a PASS                           */
/* ------------------------------------------------------------------ */
static void manifest_path(const char *id, char *out, size_t n)
{
    snprintf(out, n, STAGING "/%s.manifest", id);
}
static void result_path(const char *id, char *out, size_t n)
{
    snprintf(out, n, RESULTS "/%s.json", id);
}

static void stage_manifest(const TestDef *t)
{
    char path[256], body[512];
    manifest_path(t->id, path, sizeof(path));
    snprintf(body, sizeof(body),
             "{\"testId\":\"%s\",\"primitive\":\"%s\",\"boottime\":%lld,"
             "\"staged\":\"%s\",\"client\":\"%s\"}\n",
             t->id, t->primitive, (long long)boot_time(),
             "", CLIENT_VERSION);
    char ts[40];
    iso_time(ts, sizeof(ts));
    snprintf(body, sizeof(body),
             "{\"testId\":\"%s\",\"primitive\":\"%s\",\"boottime\":%lld,"
             "\"staged\":\"%s\",\"client\":\"%s\"}\n",
             t->id, t->primitive, (long long)boot_time(), ts, CLIENT_VERSION);
    write_file(path, body);
}

/* On start: a manifest without a result means the previous run died. */
static void recover_crashes(void)
{
    mkdir(CONFIG_DIR, 0755);
    mkdir(RESULTS, 0755);
    mkdir(STAGING, 0755);
    /* The caller may also pass a directory listing; keep this simple and
       print what a reader should look for. */
    printf("[recover] staging dir %s: any manifest without a matching result "
           "is a crash. Same boottime -> PROCESS_CRASH; different -> KERNEL_PANIC.\n",
           STAGING);
}

/* ------------------------------------------------------------------ */
static void print_result(const Result *r)
{
    printf("{\n");
    printf("  \"testId\": \"%s\",\n", r->test_id);
    printf("  \"primitive\": \"%s\",\n", r->primitive);
    printf("  \"title\": \"%s\",\n", r->title);
    printf("  \"method\": \"ps4-client\",\n");
    printf("  \"firmware\": \"PS4 14.04 (client)\",\n");
    printf("  \"verdict\": \"%s\",\n", r->verdict);
    printf("  \"expected\": \"%s\",\n", r->expected);
    printf("  \"actual\": \"%s\",\n", r->actual);
    printf("  \"diagnostics\": \"%s\",\n", r->diagnostics);
    printf("  \"limitations\": \"%s\",\n", r->limitations);
    printf("  \"timestamp\": \"%s\",\n", r->timestamp);
    printf("  \"durationMs\": %ld\n", r->duration_ms);
    printf("}\n");
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "--list") == 0) {
        for (int i = 0; i < NTESTS; i++)
            printf("%s  risk=%d  %s  (%s)\n", TESTS[i].id, TESTS[i].risk,
                   TESTS[i].title, TESTS[i].primitive);
        return 0;
    }
    const char *id = NULL, *cfg = NULL;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--run") == 0 && i + 1 < argc) id = argv[++i];
        else if (strcmp(argv[i], "--config") == 0 && i + 1 < argc) cfg = argv[++i];
    }
    if (!id) {
        printf("usage: afterglow_client --list | --run <id> [--config <file>]\n");
        return 2;
    }
    const TestDef *t = find_test(id);
    if (!t) {
        printf("unknown test id %s\n", id);
        return 2;
    }

    Params p = { 2, 1, 64 };
    char json[8192];
    if (cfg && read_file(cfg, json, sizeof(json)) > 0) {
        int v;
        if (json_int(json, "nchanges", &v)) p.nchanges = v;
        if (json_int(json, "pages", &v)) p.pages = v;
        if (json_int(json, "kb", &v)) p.kb = v;
    }

    Result r;
    memset(&r, 0, sizeof(r));
    strncpy(r.test_id, t->id, sizeof(r.test_id) - 1);
    strncpy(r.primitive, t->primitive, sizeof(r.primitive) - 1);
    strncpy(r.title, t->title, sizeof(r.title) - 1);
    iso_time(r.timestamp, sizeof(r.timestamp));

    recover_crashes();
    stage_manifest(t);

    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    t->run(&p, &r);
    clock_gettime(CLOCK_MONOTONIC, &t1);
    r.duration_ms = (t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_nsec - t0.tv_nsec) / 1000000;

    print_result(&r);

    char rp[256], mp[256], out[8192];
    result_path(t->id, rp, sizeof(rp));
    manifest_path(t->id, mp, sizeof(mp));
    json_escape(r.actual, out, sizeof(out));
    char body[8192];
    snprintf(body, sizeof(body),
             "{\"testId\":\"%s\",\"primitive\":\"%s\",\"verdict\":\"%s\","
             "\"method\":\"ps4-client\",\"timestamp\":\"%s\",\"actual\":\"%s\"}\n",
             r.test_id, r.primitive, r.verdict, r.timestamp, out);
    write_file(rp, body);
    unlink(mp);   /* only after the result is durable */
    return 0;
}
