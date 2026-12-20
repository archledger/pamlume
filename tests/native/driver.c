// SPDX-License-Identifier: GPL-3.0-or-later
#define _GNU_SOURCE
#include <assert.h>
#include <dlfcn.h>
#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <linux/magic.h>
#include <security/pam_appl.h>
#include <security/pam_modules.h>
#include <sha2.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/statvfs.h>
#include <unistd.h>

#ifdef NDEBUG
#error The native oracle requires assertions
#endif

#define MODULE "/fixture.so"
#define SERVICE "pamlume-test"
#define POLICY "/policy/" SERVICE
#define LENGTH(a) (sizeof(a) / sizeof((a)[0]))

static struct stat mounted;

static void verify_file(const char *path, const char *expected)
{
    char actual[SHA256_DIGEST_STRING_LENGTH];
    assert(SHA256File(path, actual) && strcmp(actual, expected) == 0);
}

static void verify_sandbox(const char *case_name)
{
    assert(getuid() && getuid() == geteuid() && getgid() && getgid() == getegid());
    assert(getpid() == 2 && getppid() == 1 && getsid(0) == 1);
    assert(prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) == 1);
    assert(environ[0] && !strcmp(environ[0], "PWD=/") && !environ[1]);
    char self[16];
    assert(readlink("/proc/self", self, sizeof(self)) == 1 && self[0] == '2');
    FILE *status = fopen("/proc/self/status", "r");
    assert(status);
    char line[256];
    int caps = 0;
    while (fgets(line, sizeof(line), status)) {
        if (!strncmp(line, "Cap", 3)) {
            unsigned long long bits;
            assert(sscanf(line, "%*s %llx", &bits) == 1 && !bits);
            ++caps;
        }
    }
    assert(caps == 5 && fclose(status) == 0);

    const char *blocked[] = {"/etc",           "/home",      "/root",
                             "/run",           "/var",       "/sys",
                             "/usr/share",     "/usr/bin",   "/usr/lib/security",
                             "/usr/lib/pam.d", "/usr/local", "/lib/security",
                             "/dev/log"};
    struct stat st;
    for (size_t i = 0; i < LENGTH(blocked); ++i)
        assert(lstat(blocked[i], &st) == -1 && errno == ENOENT);
    struct statfs fs;
    assert(statfs("/dev", &fs) == 0 && fs.f_type == TMPFS_MAGIC);
    assert(statfs("/tmp", &fs) == 0 && fs.f_type == TMPFS_MAGIC);
    const char *readonly[] = {"/", "/proof", "/driver", MODULE, POLICY};
    for (size_t i = 0; i < LENGTH(readonly); ++i) {
        struct statvfs mount;
        assert(statvfs(readonly[i], &mount) == 0 && (mount.f_flag & ST_RDONLY));
        assert(stat(readonly[i], &st) == 0 && (!i || S_ISREG(st.st_mode)));
    }

    FILE *proof = fopen("/proof", "r");
    assert(proof);
    const char *namespaces[] = {"user", "pid", "ipc", "net", "mnt"};
    for (size_t i = 0; i < LENGTH(namespaces); ++i) {
        uintmax_t host;
        char path[64];
        snprintf(path, sizeof(path), "/proc/self/ns/%s", namespaces[i]);
        assert(fscanf(proof, "%ju", &host) == 1 && host);
        assert(stat(path, &st) == 0 && st.st_ino != host);
    }
    char digest[65], policy[65];
    uintmax_t invocation;
    assert(fscanf(proof, "%64s %64s %ju", digest, policy, &invocation) == 3 && fclose(proof) == 0);
    verify_file(MODULE, digest);
    verify_file(POLICY, policy);
    FILE *service = fopen(POLICY, "r");
    assert(service && fgets(line, sizeof(line), service));
    assert(!strcmp(line, "session required " MODULE "\n"));
    assert(fgetc(service) == EOF && !ferror(service) && fclose(service) == 0);
    assert(stat(MODULE, &mounted) == 0);
    printf("identity %s %s %ju:%ju %ju\n", case_name, digest, (uintmax_t)mounted.st_dev,
           (uintmax_t)mounted.st_ino, invocation);
}

static bool owned(const void *address)
{
    Dl_info info;
    struct stat st;
    return dladdr(address, &info) && info.dli_fname && stat(info.dli_fname, &st) == 0 &&
           st.st_dev == mounted.st_dev && st.st_ino == mounted.st_ino;
}

typedef __typeof__(pam_sm_authenticate) callback;
#define ENTRY(name) _Generic(&(name), callback *: #name)
enum operation { AUTH, CRED, ACCOUNT, OPEN, CLOSE, TOKEN, COUNT };
static const char *const names[COUNT] = {ENTRY(pam_sm_authenticate),  ENTRY(pam_sm_setcred),
                                         ENTRY(pam_sm_acct_mgmt),     ENTRY(pam_sm_open_session),
                                         ENTRY(pam_sm_close_session), ENTRY(pam_sm_chauthtok)};
static callback *entries[COUNT];

static void resolve(void *handle, bool session)
{
    // A successful lookup can still resolve in a dependency.
    dlerror();
    void *foreign = dlsym(handle, "free");
    assert(!dlerror() && foreign && !owned(foreign));
    for (int i = 0; i < COUNT; ++i) {
        dlerror();
        void *address = dlsym(handle, names[i]);
        const char *error = dlerror();
        if (session && i != OPEN && i != CLOSE) {
            assert(!address && error);
        } else {
            assert(!error && address && owned(address));
            entries[i] = (callback *)address;
        }
    }
}

enum { PANIC = -1, PANIC_DROP = -2, DISCONNECTED = -3 };
static _Thread_local int script = DISCONNECTED;
static _Thread_local int calls, prompts;
struct observation {
    int op, bits, unknown, silent, detail, args, items;
    bool owner;
};
static _Thread_local struct observation event;

// The test module has a required import of this driver-only symbol.
int pamlume_test_event(const void *origin, int op, int bits, int unknown, int silent, int detail,
                       int args, int items)
{
    ++calls;
    event = (struct observation){op, bits, unknown, silent, detail, args, items, owned(origin)};
    return event.owner && args >= 0 && items == 1 ? script : DISCONNECTED;
}

static int reject_prompt(int n, const struct pam_message **msg, struct pam_response **response,
                         void *data)
{
    (void)n;
    (void)msg;
    (void)response;
    (void)data;
    ++prompts;
    return PAM_CONV_ERR;
}

static const int selectors[] = {PAM_ESTABLISH_CRED, PAM_DELETE_CRED, PAM_REINITIALIZE_CRED,
                                PAM_REFRESH_CRED};
static const int phases[] = {PAM_PRELIM_CHECK, PAM_UPDATE_AUTHTOK};

static void check_flags(int op, int bits)
{
    int mask = PAM_SILENT, detail = 0;
    if (op == AUTH || op == ACCOUNT) {
        mask |= PAM_DISALLOW_NULL_AUTHTOK;
        detail = !!(bits & PAM_DISALLOW_NULL_AUTHTOK);
    } else if (op == CRED) {
        for (size_t i = 0; i < LENGTH(selectors); ++i) {
            mask |= selectors[i];
            if (bits & selectors[i])
                detail = (int)i + 1;
        }
    } else if (op == TOKEN) {
        mask |= PAM_CHANGE_EXPIRED_AUTHTOK | PAM_PRELIM_CHECK | PAM_UPDATE_AUTHTOK;
        detail = (bits & PAM_PRELIM_CHECK ? 1 : 2) + (bits & PAM_CHANGE_EXPIRED_AUTHTOK ? 4 : 0);
    }
    assert(event.bits == bits && event.unknown == (bits & ~mask));
    assert(event.silent == !!(bits & PAM_SILENT) && event.detail == detail);
}

struct result {
    int status, calls;
};

static struct result invoke(int op, int bits, int argc, const char **argv, int action,
                            bool null_handle)
{
    const struct pam_conv conversation = {reject_prompt, NULL};
    pam_handle_t *handle = NULL;
    assert(!calls && entries[op]);
    int start = pam_start_confdir(SERVICE, "probe-user-42", &conversation, "/policy", &handle);
    assert(start == PAM_SUCCESS && handle);
    int unexpected = calls;
    script = action;
    int status = entries[op](null_handle ? NULL : handle, bits, argc, argv);
    script = DISCONNECTED;
    struct result result = {status, calls};
    assert(pam_end(handle, status) == PAM_SUCCESS);
    assert(!unexpected && !prompts && result.calls == calls);
    if (calls) {
        assert(calls == 1 && event.owner && event.op == op);
        assert(event.args == (argc != 0) && event.items == 1);
        check_flags(op, bits);
    }
    printf("%s %d %d\n", names[op], status, calls);
    calls = 0;
    return result;
}

static const char *args[] = {"probe-first", "", "\xffprobe", "probe-first", "uncounted"};
static const int extra = INT_MIN | 0x100000 | (int)PAM_SILENT;

static void valid(int op, int bits, int status)
{
    struct result r = invoke(op, bits, 4, args, status, false);
    assert(r.status == status && r.calls == 1);
}

static void malformed(int op, int bits, int argc, const char **argv, bool null_handle)
{
    struct result r = invoke(op, bits, argc, argv, PAM_IGNORE, null_handle);
    assert(r.status == PAM_SERVICE_ERR && r.calls == 0);
}

static void flags(int op)
{
    const bool cred = op == CRED;
    const int *choices = cred ? selectors : phases;
    const int both = choices[0] | choices[1];
    const int other = extra | (cred ? PAM_PRELIM_CHECK : PAM_CHANGE_EXPIRED_AUTHTOK);
    const int invalid[] = {0, both, other, both | other};
    for (size_t i = 0; i < LENGTH(invalid); ++i) {
        if (cred) {
            struct result bad_selector = invoke(op, invalid[i], 4, args, PAM_IGNORE, false);
            assert(bad_selector.status == PAM_CRED_ERR && bad_selector.calls == 0);
        } else {
            struct result bad_phase = invoke(op, invalid[i], 4, args, PAM_IGNORE, false);
            assert(bad_phase.status == PAM_SERVICE_ERR && bad_phase.calls == 0);
        }
    }
    malformed(op, both | other, 1, NULL, false);
    for (size_t i = 0; i < (cred ? LENGTH(selectors) : LENGTH(phases)); ++i) {
        valid(op, choices[i], PAM_IGNORE);
        valid(op, choices[i] | other, PAM_IGNORE);
    }
}

static void direct(int op)
{
    int bits = op == CRED ? PAM_ESTABLISH_CRED : op == TOKEN ? PAM_PRELIM_CHECK : 0;
    const char *broken[] = {"probe-first", NULL, "last"};
    struct result zero_args = invoke(op, bits, 0, NULL, PAM_IGNORE, false);
    assert(zero_args.status == PAM_IGNORE && zero_args.calls == 1);
    struct result empty = invoke(op, bits, 0, broken, PAM_IGNORE, false);
    assert(empty.status == PAM_IGNORE && empty.calls == 1);
    malformed(op, bits, 4, args, true);
    malformed(op, bits, -1, args, false);
    malformed(op, bits, 1, NULL, false);
    struct result null_element = invoke(op, bits, 3, broken, PAM_IGNORE, false);
    assert(null_element.status == PAM_SERVICE_ERR && null_element.calls == 0);
    valid(op, bits | PAM_SILENT, PAM_IGNORE);
    valid(op, bits | INT_MIN | PAM_DISALLOW_NULL_AUTHTOK, PAM_IGNORE);
    valid(op, bits | extra | PAM_DISALLOW_NULL_AUTHTOK, PAM_IGNORE);
    if (op == CRED || op == TOKEN)
        flags(op);
    if (op == AUTH) {
        struct result disconnected = invoke(op, 0, 4, args, DISCONNECTED, false);
        assert(disconnected.status == PAM_SERVICE_ERR && disconnected.calls == 1);
        const int codes[] = {PAM_SUCCESS,
                             PAM_OPEN_ERR,
                             PAM_SYMBOL_ERR,
                             PAM_SERVICE_ERR,
                             PAM_SYSTEM_ERR,
                             PAM_BUF_ERR,
                             PAM_PERM_DENIED,
                             PAM_AUTH_ERR,
                             PAM_CRED_INSUFFICIENT,
                             PAM_AUTHINFO_UNAVAIL,
                             PAM_USER_UNKNOWN,
                             PAM_MAXTRIES,
                             PAM_NEW_AUTHTOK_REQD,
                             PAM_ACCT_EXPIRED,
                             PAM_SESSION_ERR,
                             PAM_CRED_UNAVAIL,
                             PAM_CRED_EXPIRED,
                             PAM_CRED_ERR,
                             PAM_NO_MODULE_DATA,
                             PAM_CONV_ERR,
                             PAM_AUTHTOK_ERR,
                             PAM_AUTHTOK_RECOVERY_ERR,
                             PAM_AUTHTOK_LOCK_BUSY,
                             PAM_AUTHTOK_DISABLE_AGING,
                             PAM_TRY_AGAIN,
                             PAM_IGNORE,
                             PAM_ABORT,
                             PAM_AUTHTOK_EXPIRED,
                             PAM_MODULE_UNKNOWN,
                             PAM_BAD_ITEM,
                             PAM_CONV_AGAIN,
                             PAM_INCOMPLETE};
        _Static_assert(LENGTH(codes) == _PAM_RETURN_VALUES, "incomplete status table");
        for (size_t i = 0; i < LENGTH(codes); ++i) {
            struct result r = invoke(op, 0, 4, args, (int)i, false);
            assert(r.status == codes[i] && r.calls == 1);
        }
    }
}

static void survival(int action)
{
    struct result panic_drop = invoke(AUTH, extra, 4, args, action, false);
    assert(panic_drop.status == PAM_SYSTEM_ERR && panic_drop.calls == 1);
    struct result next_call = invoke(AUTH, 0, 4, args, PAM_IGNORE, false);
    assert(next_call.status == PAM_IGNORE && next_call.calls == 1);
}

int main(int argc, char **argv)
{
    assert(setrlimit(RLIMIT_CORE, &(struct rlimit){0, 0}) == 0);
    assert(argc == 2);
    const char *name = argv[1];
    verify_sandbox(name);
    bool session = !strncmp(name, "session-", 8);
    void *handle = dlopen(MODULE, RTLD_NOW | RTLD_LOCAL);
    assert(handle);
    resolve(handle, session);
    if (!strcmp(name, "panic") || !strcmp(name, "panic-drop")) {
        survival(!strcmp(name, "panic") ? PANIC : PANIC_DROP);
    } else {
        if (session)
            name += 8;
        int op = 0;
        while (op < COUNT && strcmp(name, names[op]))
            ++op;
        assert(op < COUNT && entries[op]);
        direct(op);
    }
    assert(dlclose(handle) == 0 && !calls && !prompts);
    return 0;
}
