// SPDX-License-Identifier: MIT OR Apache-2.0
// One worker, one handle. All effects are counters in this module.
#include <assert.h>
#include <security/pam_modules.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern const char *client_scenario(pam_handle_t *, const void *);
static int auth, account, credentials, sessions;
static const char *scenario;

static bool is(const char *name)
{
    return !strcmp(scenario, name);
}

static void cleanup(pam_handle_t *handle, void *data, int status)
{
    assert(data == &auth && client_scenario(handle, &auth) == scenario);
    printf("cleanup %d %d %d\n", status, credentials, sessions);
}

static int result(const char *name, int flags, int status)
{
    printf("module %s %d %d\n", name, flags, status);
    return status;
}

static int request(pam_handle_t *handle)
{
    const void *item;
    assert(pam_get_item(handle, PAM_CONV, &item) == PAM_SUCCESS && item);
    const struct pam_conv *conv = item;
    const struct pam_message batch[] = {
        {PAM_TEXT_INFO, "one"}, {PAM_PROMPT_ECHO_ON, "two"},
        {PAM_ERROR_MSG, "three"}, {PAM_PROMPT_ECHO_OFF, auth == 2 && is("changed") ? "x" : "\xff"},
    };
    const struct pam_message *messages[] = {batch, batch + 1, batch + 2, batch + 3};
    struct pam_response untouched = {0}, *reply = &untouched;
    int status = conv->conv(4, messages, &reply, conv->appdata_ptr);
    printf("callback %d\n", status);
    if (status != PAM_SUCCESS) {
        assert(reply == &untouched);
        return status == PAM_CONV_AGAIN ? PAM_INCOMPLETE : status;
    }
    assert(reply && reply != &untouched);
    for (int i = 0; i < 4; ++i)
        assert(reply[i].resp_retcode == 0);
    assert(!reply[0].resp && !reply[2].resp);
    assert(reply[1].resp && reply[3].resp && reply[1].resp != reply[3].resp);
    assert(!strcmp(reply[1].resp, "") && !strcmp(reply[3].resp, "\xfe"));
    puts("transfer 3");
    free(reply[1].resp);
    free(reply[3].resp);
    free(reply);
    puts("release 3");
    return PAM_SUCCESS;
}

#define ENTRY(fn) int fn(pam_handle_t *handle, int flags, int argc, const char **argv)
#define CHECK() do { \
    assert(!argc && client_scenario(handle, &auth) == scenario); \
    (void)argv; \
} while (0)

ENTRY(pam_sm_authenticate)
{
    if (++auth == 1) {
        scenario = client_scenario(handle, &auth);
        assert(pam_set_data(handle, "private", &auth, cleanup) == PAM_SUCCESS);
    }
    CHECK();
    int status = auth == 2 && is("missing") ? PAM_SUCCESS : request(handle);
    if (is("auth-abort"))
        status = PAM_ABORT;
    return result("auth", flags, is("auth") ? PAM_AUTH_ERR : status);
}

ENTRY(pam_sm_acct_mgmt)
{
    CHECK();
    ++account;
    bool expired = is("expired") || is("prelim") || is("update") || is("drop-change") ||
                   is("drop-recheck") || is("decline");
    int status = (account == 1 && expired) || is("repeat") ? PAM_NEW_AUTHTOK_REQD : PAM_SUCCESS;
    return result("account", flags, is("account") ? PAM_PERM_DENIED : status);
}

ENTRY(pam_sm_chauthtok)
{
    CHECK();
    const char *phase = flags & PAM_PRELIM_CHECK ? "prelim" : "update";
    return result(phase, flags, is(phase) ? PAM_AUTHTOK_ERR : PAM_SUCCESS);
}

ENTRY(pam_sm_setcred)
{
    CHECK();
    int status = PAM_SUCCESS;
    if (flags == PAM_ESTABLISH_CRED) {
        assert(!credentials);
        if (is("masked-establish"))
            assert(request(handle) == PAM_CONV_ERR);
        if (is("establish"))
            status = PAM_CRED_ERR;
        else
            ++credentials;
    } else {
        assert(flags == PAM_DELETE_CRED && credentials == 1 && !sessions);
        if (is("delete-abort"))
            status = PAM_ABORT;
        else if (is("double") || is("delete"))
            status = PAM_CRED_ERR;
        else
            --credentials;
    }
    return result("setcred", flags, status);
}

ENTRY(pam_sm_open_session)
{
    CHECK();
    assert(credentials == 1 && !sessions);
    if (is("masked-open"))
        assert(request(handle) == PAM_CONV_ERR);
    int status = PAM_SUCCESS;
    if (is("open") || is("double") || is("drop-stopped"))
        status = PAM_SESSION_ERR;
    else if (is("open-system"))
        status = PAM_SYSTEM_ERR;
    else if (is("open-incomplete"))
        status = PAM_INCOMPLETE;
    else
        ++sessions;
    return result("open", flags, status);
}

ENTRY(pam_sm_close_session)
{
    CHECK();
    assert(credentials == 1 && sessions == 1);
    --sessions; // Even ordinary session failure leaves deletion safe.
    int status = is("close") || is("close-auto") ? PAM_SESSION_ERR : PAM_SUCCESS;
    if (is("close-incomplete"))
        status = PAM_INCOMPLETE;
    return result("close", flags, is("drop-abort") ? PAM_ABORT : status);
}
