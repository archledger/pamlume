// SPDX-License-Identifier: MIT OR Apache-2.0
// Shared observation only. Neither the module nor the workers choose
// application-level statuses here. Every wrapped call goes to libpam.
#define _GNU_SOURCE
#include <assert.h>
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <inttypes.h>
#include <security/pam_appl.h>
#include <sha2.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <unistd.h>

#ifdef NDEBUG
#error The private worker requires assertions
#endif

#define POLICY "/etc/pam.d/pamlume-probe"

static pam_handle_t *live;
static struct pam_conv initial;
static struct stat fixture;
static char scenario[40];

static void check_digest(FILE *proof, const char *path)
{
    char expected[65], actual[SHA256_DIGEST_STRING_LENGTH];
    struct statvfs mount;
    assert(statvfs(path, &mount) == 0 && (mount.f_flag & ST_RDONLY));
    assert(fscanf(proof, "%64s", expected) == 1);
    assert(SHA256File(path, actual));
    if (strcmp(actual, expected))
        _Exit(76); // Dedicated substitution signal, before pam_start.
}

void client_init(const char *name)
{
    assert(setrlimit(RLIMIT_CORE, &(struct rlimit){0, 0}) == 0);
    assert(setvbuf(stdout, NULL, _IONBF, 0) == 0);
    assert(!scenario[0] && *name && strlen(name) < sizeof(scenario));
    strcpy(scenario, name);
    assert(getuid() && getuid() == geteuid() && getgid() && getgid() == getegid());
    assert(getpid() == 2 && getppid() == 1 && getsid(0) == 1);
    assert(prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) == 1);
    assert(environ[0] && !strcmp(environ[0], "PWD=/") && !environ[1]);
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
    assert(caps == 5 && !ferror(status) && fclose(status) == 0);
    struct stat st;
    struct statvfs mount;
    assert(statvfs("/", &mount) == 0 && (mount.f_flag & ST_RDONLY));
    assert(statvfs("/proof", &mount) == 0 && (mount.f_flag & ST_RDONLY));
    FILE *proof = fopen("/proof", "r");
    assert(proof);
    const char *namespaces[] = {"user", "pid", "ipc", "net", "mnt", NULL};
    for (int i = 0; namespaces[i]; ++i) {
        uintmax_t parent;
        char path[64];
        snprintf(path, sizeof(path), "/proc/self/ns/%s", namespaces[i]);
        assert(fscanf(proof, "%ju", &parent) == 1 && parent);
        assert(stat(path, &st) == 0 && st.st_ino != parent);
    }
    check_digest(proof, "/driver");
    check_digest(proof, "/fixture.so");
    check_digest(proof, POLICY);
    assert(fclose(proof) == 0 && stat("/fixture.so", &fixture) == 0);

    const char *blocked[] = {"/etc/pam.conf", "/usr/lib/pam.d", "/usr/lib/security",
                             "/usr/lib/pam.conf", "/usr/share", "/usr/local", "/lib/security",
                             "/home", "/root", "/run", "/var", "/dev/log", NULL};
    for (int i = 0; blocked[i]; ++i)
        assert(lstat(blocked[i], &st) == -1 && errno == ENOENT);

    DIR *dir = opendir("/etc/pam.d");
    assert(dir);
    struct dirent *entry;
    int count = 0;
    errno = 0;
    while ((entry = readdir(dir))) {
        if (strcmp(entry->d_name, ".") && strcmp(entry->d_name, "..")) {
            assert(!strcmp(entry->d_name, "pamlume-probe"));
            ++count;
        }
    }
    assert(!errno && count == 1 && closedir(dir) == 0);
    FILE *file = fopen(POLICY, "r");
    assert(file);
    const char *policy = "auth required /fixture.so\naccount required /fixture.so\n"
                         "password required /fixture.so\nsession required /fixture.so\n";
    for (; *policy; ++policy)
        assert(fgetc(file) == *policy);
    assert(fgetc(file) == EOF && !ferror(file) && fclose(file) == 0);
}

static void check_handle(pam_handle_t *handle)
{
    const void *item = NULL;
    assert(handle && handle == live);
    assert(pam_get_item(handle, PAM_CONV, &item) == PAM_SUCCESS && item);
    const struct pam_conv *copy = item;
    assert(copy->conv == initial.conv && copy->appdata_ptr == initial.appdata_ptr);
}

// Called by the fixture on dispatch and during pam_end's data cleanup.
const char *client_scenario(pam_handle_t *handle, const void *origin)
{
    Dl_info info;
    struct stat st;
    assert(dladdr(origin, &info) && info.dli_fname && stat(info.dli_fname, &st) == 0);
    assert(st.st_ino == fixture.st_ino && st.st_dev == fixture.st_dev);
    check_handle(handle);
    return scenario;
}

extern __typeof__(pam_start) __real_pam_start;
int __wrap_pam_start(const char *service, const char *user, const struct pam_conv *conv,
                     pam_handle_t **output)
{
    assert(scenario[0] && !initial.conv && !strcmp(service, "pamlume-probe"));
    assert(user && !strcmp(user, "probe-only"));
    assert(conv->conv && conv->appdata_ptr);
    initial = *conv;
    int rc = __real_pam_start(service, user, conv, output);
    printf("start %d\n", rc);
    if (rc == PAM_SUCCESS) {
        live = *output;
        check_handle(live);
    }
    return rc;
}

#define OBSERVE(symbol, label)                                      \
    extern __typeof__(symbol) __real_##symbol;                      \
    int __wrap_##symbol(pam_handle_t *handle, int arg)              \
    {                                                               \
        check_handle(handle);                                       \
        int rc = __real_##symbol(handle, arg);                      \
        printf(label " %d %d\n", arg, rc);                          \
        return rc;                                                  \
    }

OBSERVE(pam_authenticate, "auth")
OBSERVE(pam_acct_mgmt, "account")
OBSERVE(pam_chauthtok, "change")
OBSERVE(pam_setcred, "setcred")
OBSERVE(pam_open_session, "open")
OBSERVE(pam_close_session, "close")

extern __typeof__(pam_end) __real_pam_end;
int __wrap_pam_end(pam_handle_t *handle, int arg)
{
    check_handle(handle);
    int rc = __real_pam_end(handle, arg);
    live = NULL;
    printf("end %d %d\n", arg, rc);
    return rc;
}
