// SPDX-License-Identifier: MIT OR Apache-2.0
#define _GNU_SOURCE
#include <assert.h>
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <linux/magic.h>
#include <pthread.h>
#include <security/pam_appl.h>
#include <security/pam_ext.h>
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
#define LENGTH(a) (sizeof(a) / sizeof((a)[0]))

static struct stat mounted;

static void verify_file(const char *path, const char *expected)
{
    char actual[SHA256_DIGEST_STRING_LENGTH];
    assert(SHA256File(path, actual) && strcmp(actual, expected) == 0);
}

static void expect_bytes(FILE *file, const char *expected)
{
    for (; *expected; ++expected)
        assert(fgetc(file) == *expected);
}

static void expect_rule(FILE *file, const char *control, const char *service)
{
    expect_bytes(file, control);
    expect_bytes(file, service);
    expect_bytes(file, "\n");
}

static void verify_policy(const char *path, const char *service)
{
    DIR *dir = opendir("/policy");
    assert(dir);
    int files = 0;
    struct dirent *entry;
    errno = 0;
    while ((entry = readdir(dir))) {
        if (strcmp(entry->d_name, ".") && strcmp(entry->d_name, "..")) {
            assert(!strcmp(entry->d_name, service));
            ++files;
        }
    }
    assert(!errno && files == 1 && closedir(dir) == 0);

    FILE *file = fopen(path, "r");
    assert(file);
    if (!strcmp(service, SERVICE)) {
        expect_bytes(file, "session required " MODULE "\n");
    } else if (!strcmp(service, "stack-full")) {
        expect_rule(file, "auth required " MODULE " A ", service);
        expect_rule(file, "account required " MODULE " A ", service);
        expect_rule(file, "session required " MODULE " A ", service);
        expect_rule(file, "password required " MODULE " A ", service);
    } else if (!strcmp(service, "stack-session")) {
        expect_rule(file, "session required " MODULE " A ", service);
    } else if (!strcmp(service, "stack-user")) {
        expect_rule(file, "auth required " MODULE " A ", service);
        expect_rule(file, "password required " MODULE " A ", service);
    } else if (!strcmp(service, "stack-message") || !strcmp(service, "stack-token") ||
               !strcmp(service, "stack-reply") || !strcmp(service, "stack-prompt") ||
               !strcmp(service, "stack-conversation")) {
        expect_rule(file, "auth required " MODULE " A ", service);
    } else if (!strcmp(service, "stack-first")) {
        expect_bytes(file, "auth required " MODULE " A stack-first use_first_pass\n");
    } else if (!strcmp(service, "stack-password") || !strcmp(service, "stack-authtok")) {
        expect_bytes(file, "password requisite " MODULE " A ");
        expect_bytes(file, service);
        if (!strcmp(service, "stack-authtok"))
            expect_bytes(file, " use_authtok");
        expect_bytes(file, "\npassword requisite " MODULE " B ");
        expect_bytes(file, service);
        expect_bytes(file, " use_first_pass\n");
    } else if (!strcmp(service, "stack-prelim-stop")) {
        expect_rule(file, "password required " MODULE " A ", service);
    } else if (!strcmp(service, "stack-required") || !strcmp(service, "stack-sufficient") ||
               !strcmp(service, "stack-optional")) {
        expect_bytes(file, "account ");
        expect_bytes(file, service + strlen("stack-"));
        expect_rule(file, " " MODULE " A ", service);
        expect_rule(file, "account required " MODULE " B ", service);
    } else {
        assert(!strcmp(service, "stack-repeat") || !strcmp(service, "stack-missing") ||
               !strcmp(service, "stack-empty") || !strcmp(service, "stack-parallel") ||
               !strcmp(service, "stack-env") || !strcmp(service, "stack-data"));
        expect_rule(file, "account required " MODULE " A ", service);
    }
    assert(fgetc(file) == EOF && !ferror(file) && fclose(file) == 0);
}

static void verify_process_environment(void)
{
    const char *expected = "PWD=/";
    assert(environ[0] && !strcmp(environ[0], expected) && !environ[1]);
}

static void verify_sandbox(const char *case_name, const char *service)
{
    assert(getuid() && getuid() == geteuid() && getgid() && getgid() == getegid());
    assert(getpid() == 2 && getppid() == 1 && getsid(0) == 1);
    assert(prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) == 1);
    verify_process_environment();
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
    char policy_path[64];
    int length = snprintf(policy_path, sizeof(policy_path), "/policy/%s", service);
    assert(length > 0 && (size_t)length < sizeof(policy_path));
    const char *readonly[] = {"/", "/proof", "/driver", MODULE, policy_path};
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
    verify_file(policy_path, policy);
    verify_policy(policy_path, service);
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

#ifdef PAMLUME_MUSL
// Probe only after pam_end. Never keep an extra reference across a transaction.
static void check_resident(void)
{
    void *module = dlopen(MODULE, RTLD_NOLOAD | RTLD_NOW);
    void *pam = dlopen("libpam.so.0", RTLD_NOLOAD | RTLD_NOW);
    assert(module && pam);
    resolve(module, false);
    const char *symbols[] = {"malloc", "calloc", "free", "pam_start_confdir"};
    for (size_t i = 0; i < LENGTH(symbols); ++i) {
        void *address = dlsym(RTLD_DEFAULT, symbols[i]);
        assert(address && dlsym(module, symbols[i]) == address && dlsym(pam, symbols[i]) == address);
    }
    assert(dlclose(pam) == 0 && dlclose(module) == 0);
}
#endif

enum { PANIC = -1, PANIC_DROP = -2, DISCONNECTED = -3, CHECK_TOKEN = 400 };
static _Thread_local int script = DISCONNECTED;
static _Thread_local int calls, prompts;
static _Thread_local int handle_id, returns;
static _Thread_local int user_selector;
static _Thread_local int password_selector, password_step, password_last;
static _Thread_local int message_selector;
static _Thread_local bool parallel, env_case, data_case;
static pthread_barrier_t rendezvous;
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
    if (handle_id) {
        assert(event.owner && calls == returns + 1 && script >= 0);
        assert(op >= AUTH && op < COUNT && (args == 'A' || args == 'B'));
        assert(items >= 0);
        if (password_selector) {
            assert(op == TOKEN && items == 1 && password_step <= password_last);
            assert(args == (password_step % 2 ? 'B' : 'A'));
            assert((bits & (PAM_PRELIM_CHECK | PAM_UPDATE_AUTHTOK)) ==
                   (password_step < 2 ? PAM_PRELIM_CHECK : PAM_UPDATE_AUTHTOK));
            return password_selector;
        }
        if (user_selector) {
            assert(args == 'A' && (op == AUTH || op == TOKEN));
            return user_selector;
        }
        if (message_selector) {
            assert(args == 'A' && op == AUTH && items == 1);
            return message_selector;
        }
        if (parallel) {
            // Both independent transactions must be inside callbacks together.
            int rc = pthread_barrier_wait(&rendezvous);
            assert(rc == 0 || rc == PTHREAD_BARRIER_SERIAL_THREAD);
        }
        if (env_case || data_case) {
            bool first_user = handle_id == 1;
            if (data_case && calls == 3)
                first_user = !first_user;
            assert(op == ACCOUNT && args == 'A' && items == (first_user ? 1 : 3));
            return data_case ? 300 + handle_id : DISCONNECTED; // Neither is a scripted PAM status.
        }
        return args == 'B' ? PAM_SUCCESS : script;
    }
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

void pamlume_test_return(int status)
{
    if (!handle_id)
        return;
    bool preliminary = user_selector && event.op == TOKEN && (event.bits & PAM_PRELIM_CHECK);
    int expected = event.args == 'B' || preliminary ? PAM_SUCCESS : script;
    if (password_selector)
        expected = password_step++ == password_last ? script : PAM_SUCCESS;
    if (script == CHECK_TOKEN) {
        assert(event.op == AUTH && event.args == 'A' && event.items == 1);
        expected = PAM_PERM_DENIED;
    }
    assert(calls == returns + 1 && status == expected);
    check_flags(event.op, event.bits);
    ++returns;
    if (env_case || data_case)
        printf("%d event %d %d %d %d %d %d\n", handle_id, event.op, event.args, event.bits,
               event.detail, event.items, status);
    else
        printf("%d event %s %c %d %d %d %d\n", handle_id, names[event.op], event.args, event.bits,
               event.detail, event.items, status);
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
    const int results[COUNT] = {PAM_IGNORE,      PAM_CRED_ERR,    PAM_PERM_DENIED,
                                PAM_SESSION_ERR, PAM_SESSION_ERR, PAM_AUTHTOK_ERR};
    valid(op, bits | PAM_SILENT, results[op]);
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

static int step(pam_handle_t *handle, int op, int flags, int action)
{
    static int (*const functions[COUNT])(pam_handle_t *, int) = {
        pam_authenticate, pam_setcred,       pam_acct_mgmt,
        pam_open_session, pam_close_session, pam_chauthtok};
    static const char *const operations[COUNT] = {"pam_authenticate",  "pam_setcred",
                                                  "pam_acct_mgmt",     "pam_open_session",
                                                  "pam_close_session", "pam_chauthtok"};
    script = action;
    int result = functions[op](handle, flags);
    script = DISCONNECTED;
    assert(returns == calls);
    if (env_case || data_case)
        printf("%d result %d %d %d\n", handle_id, op, flags, result);
    else
        printf("%d result %s %d %d\n", handle_id, operations[op], flags, result);
    return result;
}

#include "user.h"
#include "message.h"
#include "token.h"
#include "reply.h"
#include "prompt.h"
#include "password.h"
#include "conversation.h"

static void expect_env(pam_handle_t *handle, const char *key, const char *expected)
{
    const char *actual = pam_getenv(handle, key);
    assert(expected ? actual && !strcmp(actual, expected) : !actual);
}

static int environment_stack(pam_handle_t *handle)
{
    const char *seed =
        handle_id == 1 ? "PAMLUME_PROBE_MORE=first\xff" : "PAMLUME_PROBE_MORE=second\xfe";
    const char *key = "PAMLUME_PROBE";
    const struct {
        int bits;
        const char *value;
    } plan[] = {
        {0, ""},
        {PAM_SILENT, handle_id == 1 ? "=one =\xfe" : "=two =\xff"},
        {PAM_SILENT | PAM_DISALLOW_NULL_AUTHTOK, NULL},
    };
    assert(pam_putenv(handle, seed) == PAM_SUCCESS);
    expect_env(handle, key, NULL);
    expect_env(handle, "PWD", NULL);
    int result;
    for (size_t i = 0; i < LENGTH(plan); ++i) {
        result = step(handle, ACCOUNT, plan[i].bits, PAM_PERM_DENIED);
        assert(calls == (int)i + 1 && event.bits == plan[i].bits && result == PAM_PERM_DENIED);
        expect_env(handle, key, plan[i].value);
        expect_env(handle, "PAMLUME_PROBE_MORE", handle_id == 1 ? "first\xff" : "second\xfe");
        verify_process_environment();
    }
    return result;
}

// Keep the observer in the executable, independent of module unloading.
// Each transaction and all its cleanups stay on the same thread.
static _Thread_local int drops[3];

void pamlume_test_drop(int transaction, int generation)
{
    assert(data_case && transaction == handle_id && generation >= 1 && generation <= 3);
    ++drops[generation - 1];
}

static void check_drops(int first, int second, int third)
{
    assert(drops[0] == first && drops[1] == second && drops[2] == third);
    printf("%d drops %d %d %d\n", handle_id, drops[0], drops[1], drops[2]);
}

static int data_stack(pam_handle_t *handle)
{
    const int plan[] = {0, PAM_SILENT, PAM_SILENT | PAM_DISALLOW_NULL_AUTHTOK};
    int result;
    for (size_t i = 0; i < LENGTH(plan); ++i) {
        if (i == 2) {
            const char *next_user = handle_id == 1 ? "probe-user-84" : "probe-user-42";
            assert(pam_set_item(handle, PAM_USER, next_user) == PAM_SUCCESS);
        }
        result = step(handle, ACCOUNT, plan[i], PAM_PERM_DENIED);
        assert(calls == (int)i + 1 && event.bits == plan[i] && result == PAM_PERM_DENIED);
        check_drops(i >= 1, i >= 2, 0);
        verify_process_environment();
    }
    return result;
}

struct transaction {
    const char *service;
    int id;
};

static void set_items(pam_handle_t *handle, const char *requester, const char *host,
                      const char *tty, const char *display)
{
    assert(pam_set_item(handle, PAM_RUSER, requester) == PAM_SUCCESS);
    assert(pam_set_item(handle, PAM_RHOST, host) == PAM_SUCCESS);
    assert(pam_set_item(handle, PAM_TTY, tty) == PAM_SUCCESS);
    assert(pam_set_item(handle, PAM_XDISPLAY, display) == PAM_SUCCESS);
}

static void *stack(void *arg)
{
    const struct transaction *tx = arg;
    const char *name = tx->service;
    handle_id = tx->id;
    env_case = !strcmp(name, "stack-env");
    data_case = !strcmp(name, "stack-data");
    parallel = env_case || (data_case && handle_id != 3) || !strcmp(name, "stack-parallel");
    const char *user = handle_id == 1 ? "probe-user-42" : "probe-user-84";
    if (!strcmp(name, "stack-missing"))
        user = NULL;
    if (!strcmp(name, "stack-empty"))
        user = "";
    const struct pam_conv conversation = {reject_prompt, NULL};
    pam_handle_t *handle = NULL;
    assert(pam_start_confdir(name, user, &conversation, "/policy", &handle) == PAM_SUCCESS);
    assert(handle && !calls && !prompts);
    if (!strcmp(name, "stack-empty"))
        set_items(handle, "", "", "", "");
    int result;
    if (!strcmp(name, "stack-full")) {
        assert(step(handle, AUTH, PAM_SILENT, PAM_SUCCESS) == PAM_SUCCESS);
        assert(step(handle, CRED, 0, PAM_SUCCESS) == PAM_SUCCESS);
        assert(step(handle, ACCOUNT, 0, PAM_SUCCESS) == PAM_SUCCESS);
        assert(step(handle, OPEN, 0, PAM_SUCCESS) == PAM_SUCCESS);
        assert(step(handle, CLOSE, PAM_SILENT, PAM_SUCCESS) == PAM_SUCCESS);
        assert(step(handle, CRED, PAM_DELETE_CRED, PAM_SUCCESS) == PAM_SUCCESS);
        result = step(handle, TOKEN, PAM_CHANGE_EXPIRED_AUTHTOK, PAM_SUCCESS);
    } else if (!strcmp(name, "stack-session")) {
        assert(step(handle, OPEN, 0, PAM_SUCCESS) == PAM_SUCCESS);
        result = step(handle, CLOSE, PAM_SILENT, PAM_SUCCESS);
    } else if (!strcmp(name, "stack-prelim-stop")) {
        result = step(handle, TOKEN, 0, PAM_TRY_AGAIN);
    } else if (!strcmp(name, "stack-repeat")) {
        set_items(handle, "requester\xfc", "host\xff", "tty\xfe", "x\xfd");
        step(handle, ACCOUNT, 0, PAM_PERM_DENIED);
        set_items(handle, NULL, NULL, ":7", NULL);
        result = step(handle, ACCOUNT, PAM_SILENT, PAM_SUCCESS);
    } else if (env_case) {
        result = environment_stack(handle);
    } else if (data_case) {
        result = data_stack(handle);
    } else if (parallel) {
        if (handle_id == 1)
            set_items(handle, "req1", "one", "/dev/tty1", ":1");
        else
            set_items(handle, "req2", "two", "/dev/tty2", ":2");
        step(handle, ACCOUNT, 0, PAM_SUCCESS);
        if (handle_id == 1)
            set_items(handle, "req3", "three", NULL, ":3");
        else
            set_items(handle, "req4", "four", ":4", ":5");
        result = step(handle, ACCOUNT, PAM_SILENT, handle_id == 1 ? PAM_SUCCESS : PAM_PERM_DENIED);
    } else {
        int action = PAM_SUCCESS;
        if (!strcmp(name, "stack-required"))
            action = PAM_PERM_DENIED;
        if (!strcmp(name, "stack-optional"))
            action = PAM_IGNORE;
        result = step(handle, ACCOUNT, 0, action);
    }
    if (data_case && handle_id == 3)
        result |= PAM_DATA_SILENT;
    assert(pam_end(handle, result) == PAM_SUCCESS);
    if (data_case) {
        check_drops(1, 1, 1);
        verify_process_environment();
    }
    printf("%d prompts %d\n", handle_id, prompts);
    assert(!prompts && calls && returns == calls);
    return NULL;
}

int main(int argc, char **argv)
{
    assert(setrlimit(RLIMIT_CORE, &(struct rlimit){0, 0}) == 0);
    assert(argc == 2);
    const char *name = argv[1];
    bool private_stack = !strncmp(name, "stack-", 6);
    verify_sandbox(name, private_stack ? name : SERVICE);
    if (private_stack) {
        struct transaction first = {name, 1}, second = {name, 2};
        if (!strcmp(name, "stack-user")) {
            user_stack();
        } else if (!strcmp(name, "stack-message")) {
            message_stack();
        } else if (!strcmp(name, "stack-token") || !strcmp(name, "stack-first")) {
            token_stack(name);
        } else if (!strcmp(name, "stack-password") || !strcmp(name, "stack-authtok")) {
            password_stack(name);
        } else if (!strcmp(name, "stack-conversation")) {
            conversation_stack(name);
        } else if (!strcmp(name, "stack-reply")) {
            reply_stack(name);
        } else if (!strcmp(name, "stack-prompt")) {
            prompt_stack(name);
        } else if (!strcmp(name, "stack-parallel") || !strcmp(name, "stack-env") ||
                   !strcmp(name, "stack-data")) {
#ifdef PAMLUME_MUSL
            if (!strcmp(name, "stack-data")) {
                assert(!dlopen(MODULE, RTLD_NOLOAD | RTLD_NOW) && dlerror());
            }
#endif
            pthread_t thread;
            assert(pthread_barrier_init(&rendezvous, NULL, 2) == 0);
            assert(pthread_create(&thread, NULL, stack, &second) == 0);
            stack(&first);
            assert(pthread_join(thread, NULL) == 0);
            assert(pthread_barrier_destroy(&rendezvous) == 0);
            if (data_case) {
#ifdef PAMLUME_MUSL
                check_resident();
                puts("resident after pair");
#endif
                // Fresh transaction after both ended, same key and last user as handle 1.
                struct transaction third = {name, 3};
                calls = returns = 0;
                memset(drops, 0, sizeof(drops));
                stack(&third);
#ifdef PAMLUME_MUSL
                check_resident();
                puts("resident after fresh");
#endif
            }
        } else {
            stack(&first);
        }
        return 0;
    }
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
