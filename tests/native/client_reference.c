// SPDX-License-Identifier: MIT OR Apache-2.0
// Independent single-attempt Linux-PAM application for the private fixture.
#include <assert.h>
#include <security/pam_appl.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef int start_call(const char *, const char *, const struct pam_conv *, pam_handle_t **);
typedef int operation(pam_handle_t *, int);
#define CHECK(fn, type) _Static_assert(_Generic(&(fn), type *: 1, default: 0), #fn)
CHECK(pam_start, start_call);
CHECK(pam_authenticate, operation);
CHECK(pam_acct_mgmt, operation);
CHECK(pam_chauthtok, operation);
CHECK(pam_setcred, operation);
CHECK(pam_open_session, operation);
CHECK(pam_close_session, operation);
CHECK(pam_end, operation);
_Static_assert(PAM_MAX_RESP_SIZE == 512, "response limit");

extern void client_init(const char *name);

struct attempt {
    const char *scenario;
    int requests;
    bool waiting, refused, disabled;
};

static bool is(const struct attempt *state, const char *name)
{
    return !strcmp(state->scenario, name);
}

static void dispose(struct attempt *state)
{
    free(state);
    puts("dispose");
}

static int respond(int count, const struct pam_message **messages, struct pam_response **out,
                   void *context)
{
    struct attempt *state = context;
    assert(state && count == 4);
    if (state->disabled)
        return PAM_CONV_ERR;
    const int styles[] = {PAM_TEXT_INFO, PAM_PROMPT_ECHO_ON, PAM_ERROR_MSG, PAM_PROMPT_ECHO_OFF};
    const char *text[] = {"one", "two", "three", "\xff"};
    for (int i = 0; i < count; ++i)
        if (messages[i]->msg_style != styles[i] || strcmp(messages[i]->msg, text[i]))
            return PAM_CONV_ERR;
    if (!state->waiting) {
        puts("request");
        if (++state->requests > 1 || is(state, "refuse")) {
            state->refused = true;
            return PAM_CONV_ERR;
        }
        if (is(state, "resume") || is(state, "changed") || is(state, "missing") ||
            is(state, "cancel") || is(state, "drop-pending")) {
            state->waiting = true;
            return PAM_CONV_AGAIN;
        }
    }
    state->waiting = false;
    struct pam_response *answers = calloc(4, sizeof(*answers));
    assert(answers);
    answers[1].resp = malloc(1);
    answers[3].resp = malloc(2);
    assert(answers[1].resp && answers[3].resp);
    answers[1].resp[0] = '\0';
    memcpy(answers[3].resp, "\xfe", 2);
    *out = answers;
    return PAM_SUCCESS;
}

int main(int argc, char **argv)
{
    assert(argc == 2);
    client_init(argv[1]);
    struct attempt *state = calloc(1, sizeof(*state));
    assert(state);
    state->scenario = argv[1];
    pam_handle_t *handle;
    const struct pam_conv conv = {respond, state};
    int status = pam_start("pamlume-probe", "probe-only", &conv, &handle);
    if (status != PAM_SUCCESS) {
        // Failed start leaves the output slot undefined and no live callbacks.
        dispose(state);
        return 1;
    }
    if (is(state, "drop-ready"))
        goto finish;
    status = pam_authenticate(handle, 0);
    if (status == PAM_INCOMPLETE && state->waiting && !is(state, "cancel") &&
        !is(state, "drop-pending"))
        status = pam_authenticate(handle, 0);
    if (status != PAM_SUCCESS || state->waiting || is(state, "drop-auth"))
        goto finish;
    status = pam_acct_mgmt(handle, 0);
    if (status == PAM_NEW_AUTHTOK_REQD && !is(state, "decline") && !is(state, "drop-change")) {
        status = pam_chauthtok(handle, PAM_CHANGE_EXPIRED_AUTHTOK);
        if (status != PAM_SUCCESS || is(state, "drop-recheck"))
            goto finish;
        status = pam_acct_mgmt(handle, 0);
    }
    if (status != PAM_SUCCESS || is(state, "drop-approved"))
        goto finish;
    status = pam_setcred(handle, PAM_ESTABLISH_CRED);
    if (status != PAM_SUCCESS)
        goto finish;
    if (!is(state, "drop-held") && !state->refused) {
        status = pam_open_session(handle, 0);
        if (status == PAM_SUCCESS)
            status = pam_close_session(handle, 0);
        if (status != PAM_SUCCESS && status != PAM_SESSION_ERR)
            goto finish;
    }
    status = pam_setcred(handle, PAM_DELETE_CRED);
finish:
    state->disabled = true;
    if (pam_end(handle, status) != PAM_SUCCESS)
        return 1; // The copied descriptor may remain live. Retain state until exit.
    dispose(state);
    return 0;
}
