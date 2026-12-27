// SPDX-License-Identifier: MIT OR Apache-2.0
// The driver and the standalone C reference share only scenario identifiers and markers.

enum password_case {
    PW_NORMAL = 700, PW_SILENT, PW_MISSING_OLD, PW_STOP, PW_MISMATCH, PW_CANCEL_OLD,
    PW_CANCEL_NEW, PW_AGAIN, PW_EMPTY, PW_PAUSE, PW_RESUME, PW_MISSING_NEW, PW_AUTHTOK
};
#define OLD_PROMPT "Prior %s %%: "
#define NEW_PROMPT "Next %s %%: "
#define OLD_MARKER "\xffold-marker"
#define NEW_MARKER "\xfenew-marker"

#ifdef PASSWORD_REFERENCE
#include <assert.h>
#include <security/pam_ext.h>
#include <security/pam_modules.h>
#include <stdbool.h>
#include <string.h>

extern int pamlume_test_event(const void *, int, int, int, int, int, int, int);
extern void pamlume_test_return(int);

static int reference(pam_handle_t *pamh, int flags, bool second, int scenario)
{
    bool prelim = flags & PAM_PRELIM_CHECK;
    bool empty = scenario == PW_EMPTY;
    int item = prelim ? PAM_OLDAUTHTOK : PAM_AUTHTOK;
    const void *cached = NULL;
    assert(pam_get_item(pamh, item, &cached) == PAM_SUCCESS);
    if (flags & PAM_SILENT) {
        assert(!cached);
    } else {
        if (!second && scenario == (prelim ? PW_MISSING_OLD : PW_MISSING_NEW))
            return PAM_SUCCESS;
        const char *value = NULL;
        const char *prompt = empty ? NULL : (prelim ? OLD_PROMPT : NEW_PROMPT);
        int status = pam_get_authtok(pamh, item, &value, prompt);
        if (status != PAM_SUCCESS)
            return status;
        assert(value && !strcmp(value, empty ? "" : (prelim ? OLD_MARKER : NEW_MARKER)));
        assert(second ? value == cached : !cached);
    }
    if (prelim)
        return scenario == PW_STOP ? PAM_TRY_AGAIN : PAM_SUCCESS;
    if (!second)
        return PAM_SUCCESS;
    return scenario == PW_PAUSE ? PAM_INCOMPLETE : PAM_PERM_DENIED;
}

int pam_sm_chauthtok(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
    assert(argc >= 2 && (!strcmp(argv[0], "A") || !strcmp(argv[0], "B")));
    int mask = PAM_SILENT | PAM_PRELIM_CHECK | PAM_UPDATE_AUTHTOK | PAM_CHANGE_EXPIRED_AUTHTOK;
    int detail = (flags & PAM_PRELIM_CHECK ? 1 : 2) + (flags & PAM_CHANGE_EXPIRED_AUTHTOK ? 4 : 0);
    int scenario = pamlume_test_event(pam_sm_chauthtok, 5, flags, flags & ~mask,
                                      !!(flags & PAM_SILENT), detail, argv[0][0], 1);
    int result = reference(pamh, flags, argv[0][0] == 'B', scenario);
    pamlume_test_return(result);
    return result;
}

#else

static int password_conversation(int n, const struct pam_message **msg, struct pam_response **out,
                                 void *data)
{
    (void)data;
    assert(n == 1 && msg && msg[0] && msg[0]->msg && out);
    assert(calls == returns + 1 && event.op == TOKEN && !event.silent && event.args == 'A');
    *out = NULL;
    ++prompts;
    if (msg[0]->msg_style == PAM_ERROR_MSG) {
        bool mismatch = password_selector == PW_MISMATCH;
        assert(mismatch || password_selector == PW_CANCEL_NEW || password_selector == PW_AGAIN);
        assert(prompts == (password_selector == PW_AGAIN ? 3 : 4));
        assert(!strcmp(msg[0]->msg, mismatch ? "Sorry, passwords do not match."
                                             : "Password change has been aborted."));
        *out = calloc(1, sizeof(**out));
        assert(*out);
        return PAM_SUCCESS;
    }
    assert(msg[0]->msg_style == PAM_PROMPT_ECHO_OFF && prompts <= 3);
    assert(password_step == (prompts == 1 ? 0 : 2));
    const char *literal[] = {OLD_PROMPT, NEW_PROMPT, "Retype " NEW_PROMPT};
    const char *defaults[] = {"Current password: ", "New password: ", "Retype new password: "};
    bool empty = password_selector == PW_EMPTY;
    assert(!strcmp(msg[0]->msg, (empty ? defaults : literal)[prompts - 1]));
    if ((password_selector == PW_CANCEL_OLD && prompts == 1) ||
        (password_selector == PW_CANCEL_NEW && prompts == 3))
        return PAM_CONV_ERR;
    if (password_selector == PW_AGAIN && prompts == 2)
        return PAM_CONV_AGAIN;
    const char *value = prompts == 1 ? OLD_MARKER : NEW_MARKER;
    if (password_selector == PW_MISMATCH && prompts == 3)
        value = "different-marker";
    *out = calloc(1, sizeof(**out));
    assert(*out);
    (*out)->resp = strdup(empty ? "" : value);
    assert((*out)->resp);
    return PAM_SUCCESS;
}

static void check_password_log(int receiver)
{
    char packet[1024];
    ssize_t size;
    while ((size = recv(receiver, packet, sizeof(packet), MSG_DONTWAIT | MSG_TRUNC)) >= 0) {
        assert((size_t)size <= sizeof(packet));
        assert(!memmem(packet, (size_t)size, "-marker", 7));
    }
    assert(errno == EAGAIN || errno == EWOULDBLOCK);
}

static void password_stack(const char *service)
{
    const struct attempt {
        int scenario, flags, last, status, conversations;
    } plan[] = {
        {PW_SILENT, PAM_SILENT, 3, PAM_PERM_DENIED, 0},
        {PW_MISSING_OLD, 0, 1, PAM_AUTH_ERR, 0},
        {PW_STOP, 0, 0, PAM_TRY_AGAIN, 1},
        {PW_MISMATCH, 0, 2, PAM_TRY_AGAIN, 4},
        {PW_CANCEL_OLD, 0, 0, PAM_AUTHTOK_ERR, 1},
        {PW_CANCEL_NEW, 0, 2, PAM_AUTHTOK_ERR, 4},
        {PW_AGAIN, 0, 2, PAM_AUTHTOK_ERR, 3},
        {PW_MISSING_NEW, 0, 3, PAM_AUTHTOK_ERR, 1},
        {PW_EMPTY, 0, 3, PAM_PERM_DENIED, 3},
        {PW_PAUSE, PAM_CHANGE_EXPIRED_AUTHTOK, 3, PAM_INCOMPLETE, 3},
        {PW_RESUME, PAM_CHANGE_EXPIRED_AUTHTOK, 3, PAM_PERM_DENIED, 0},
        {PW_NORMAL, 0x100000, 3, PAM_PERM_DENIED, 3},
    };
    const struct attempt reuse = {PW_AUTHTOK, 0, 2, PAM_AUTHTOK_ERR, 1};
    bool authtok = !strcmp(service, "stack-authtok");
    const struct sockaddr_un address = {.sun_family = AF_UNIX, .sun_path = "/dev/log"};
    int receiver = socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    assert(receiver >= 0 && bind(receiver, (const struct sockaddr *)&address, sizeof(address)) == 0);
    handle_id = 1;
    pam_handle_t *handle = NULL;
    const struct pam_conv conv = {password_conversation, NULL};
    assert(pam_start_confdir(service, "probe-user-42", &conv, "/policy", &handle) == PAM_SUCCESS);
    int result;
    for (size_t i = 0; i < (authtok ? 1 : LENGTH(plan)); ++i) {
        const struct attempt *test = authtok ? &reuse : &plan[i];
        password_selector = test->scenario;
        password_step = password_selector == PW_RESUME ? 3 : 0;
        password_last = test->last;
        prompts = 0;
        result = step(handle, TOKEN, test->flags, test->status);
        assert(result == test->status && password_step == password_last + 1);
        assert(prompts == test->conversations);
        check_password_log(receiver);
        printf("%d prompts %d\n", handle_id, prompts);
    }
    assert(pam_end(handle, result) == PAM_SUCCESS);
    check_password_log(receiver);
    assert(close(receiver) == 0 && unlink(address.sun_path) == 0);
}
#endif
