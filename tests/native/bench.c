// SPDX-License-Identifier: MIT OR Apache-2.0
#ifdef BENCH_REFERENCE
#include <security/pam_modules.h>
#include <string.h>

int pam_sm_authenticate(pam_handle_t *handle, int flags, int argc, const char **argv)
{
    (void)argv;
    if (!argc)
        return PAM_PERM_DENIED;
    const char *name = NULL;
    if (flags & PAM_SILENT) {
        const void *item = NULL;
        if (pam_get_item(handle, PAM_USER, &item) != PAM_SUCCESS)
            return PAM_SERVICE_ERR;
        if (!item)
            return PAM_AUTHINFO_UNAVAIL;
        name = item;
    } else if (pam_get_user(handle, &name, "Probe: ") != PAM_SUCCESS) {
        return PAM_SERVICE_ERR;
    }
    return name && !strcmp(name, "probe-user") ? PAM_PERM_DENIED : PAM_SERVICE_ERR;
}

int pam_sm_setcred(pam_handle_t *handle, int flags, int argc, const char **argv)
{
    (void)handle;
    (void)flags;
    (void)argc;
    (void)argv;
    return PAM_CRED_UNAVAIL;
}
#else
// Use the native suite's independent sandbox, policy and loaded-file checks.
#define main native_suite_main
#include "driver.c"
#undef main
#include <time.h>

#define BENCH_SERVICE "stack-message"

static uint64_t ns(struct timespec stamp)
{
    return (uint64_t)stamp.tv_sec * 1000000000 + stamp.tv_nsec;
}

static uint64_t now(void)
{
    struct timespec stamp;
    assert(clock_gettime(CLOCK_MONOTONIC, &stamp) == 0);
    return ns(stamp);
}

static void report(const char *name, int count, int status, uint64_t start)
{
    uint64_t end = now();
    assert(end > start);
    printf("%s %d %d %d %" PRIu64 "\n", name, count, status, prompts, end - start);
    prompts = 0;
}

static int synthetic(int n, const struct pam_message **messages, struct pam_response **out,
                     void *data)
{
    assert(!data && n == 1 && messages && messages[0] && out);
    assert(messages[0]->msg_style == PAM_PROMPT_ECHO_ON && !strcmp(messages[0]->msg, "Probe: "));
    *out = calloc(1, sizeof(**out));
    assert(*out && ((*out)->resp = strdup("probe-user")));
    ++prompts;
    return PAM_SUCCESS;
}

static pam_handle_t *transaction_start(const char *user)
{
    const struct pam_conv conversation = {synthetic, NULL};
    pam_handle_t *handle = NULL;
    assert(pam_start_confdir(BENCH_SERVICE, user, &conversation, "/policy", &handle) ==
           PAM_SUCCESS);
    assert(handle);
    return handle;
}

static void batch(callback *authenticate, const char *name, int count, int argc, int flags,
                  const char *user, bool prompt)
{
    const char *options[] = {"A", BENCH_SERVICE};
    pam_handle_t *handle = transaction_start(user);
    int status = PAM_SERVICE_ERR;
    int expected = flags & PAM_SILENT ? PAM_AUTHINFO_UNAVAIL : PAM_PERM_DENIED;
    assert(!prompts);
    assert(authenticate(handle, flags, argc, argc ? options : NULL) == expected);
    assert(prompts == (int)prompt);
    prompts = 0;
    uint64_t start = now();
    for (int i = 0; i < count; ++i) {
        if (prompt)
            assert(pam_set_item(handle, PAM_USER, NULL) == PAM_SUCCESS);
        status = authenticate(handle, flags, argc, argc ? options : NULL);
        assert(status == expected && prompts == (prompt ? i + 1 : 0));
    }
    report(name, count, status, start);
    assert(pam_end(handle, status) == PAM_SUCCESS && !prompts);
}

static void full_stack(void)
{
    int status = PAM_SERVICE_ERR;
    uint64_t start = now();
    for (int i = 0; i < 8; ++i) {
        pam_handle_t *handle = transaction_start(NULL);
        status = pam_authenticate(handle, 0);
        assert(status == PAM_PERM_DENIED && prompts == i + 1);
        assert(pam_end(handle, status) == PAM_SUCCESS);
    }
    report("stack", 8, status, start);
}

int main(int argc, char **argv)
{
    assert(setrlimit(RLIMIT_CORE, &(struct rlimit){0, 0}) == 0);
    assert(argc == 2 && !strcmp(argv[1], BENCH_SERVICE));
    verify_sandbox(argv[1], BENCH_SERVICE);
    struct timespec resolution;
    assert(clock_getres(CLOCK_MONOTONIC, &resolution) == 0);
    printf("resolution %" PRIu64 "\n", ns(resolution));

    uint64_t start = now();
    void *library = dlopen(MODULE, RTLD_NOW | RTLD_LOCAL);
    assert(library);
    report("load", 1, 0, start);
    callback *authenticate = dlsym(library, "pam_sm_authenticate");
    assert(authenticate && owned(authenticate));
    batch(authenticate, "dispatch", 8192, 0, 0, NULL, false);
    batch(authenticate, "cached", 8192, 2, 0, "probe-user", false);
    batch(authenticate, "silent", 8192, 2, PAM_SILENT, NULL, false);
    batch(authenticate, "prompt", 512, 2, 0, NULL, true);
    assert(dlclose(library) == 0);
    full_stack();
    return 0;
}
#endif
