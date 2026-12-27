// SPDX-License-Identifier: MIT OR Apache-2.0
// Inspect declarations without calling PAM or opening a module.
#include <limits.h>
#include <security/pam_appl.h>
#include <security/pam_ext.h>
#include <security/pam_modules.h>
#include <stddef.h>
#include <stdio.h>

typedef int (*entry)(pam_handle_t *, int, int, const char **);
typedef void (*cleanup)(pam_handle_t *, void *, int);
typedef int (*conversation)(int, const struct pam_message **, struct pam_response **, void *);

_Static_assert(PAM_MAX_NUM_MSG == 32 && PAM_MAX_MSG_SIZE == 512, "batch limits");

#define CHECK(expr, type) _Static_assert(_Generic((expr), type: 1, default: 0), #expr)
CHECK(&pam_sm_authenticate, entry);
CHECK(&pam_sm_setcred, entry);
CHECK(&pam_sm_acct_mgmt, entry);
CHECK(&pam_sm_open_session, entry);
CHECK(&pam_sm_close_session, entry);
CHECK(&pam_sm_chauthtok, entry);
CHECK(((struct pam_conv *)0)->conv, conversation);
CHECK(((struct pam_conv *)0)->appdata_ptr, void *);
CHECK(((struct pam_message *)0)->msg_style, int);
CHECK(((struct pam_message *)0)->msg, const char *);
CHECK(((struct pam_response *)0)->resp, char *);
CHECK(((struct pam_response *)0)->resp_retcode, int);

CHECK(&pam_get_data, int (*)(const pam_handle_t *, const char *, const void **));
CHECK(&pam_set_data, int (*)(pam_handle_t *, const char *, void *, cleanup));
CHECK(&pam_get_item, int (*)(const pam_handle_t *, int, const void **));
CHECK(&pam_set_item, int (*)(pam_handle_t *, int, const void *));
CHECK(&pam_get_authtok, int (*)(pam_handle_t *, int, const char **, const char *));
CHECK(&pam_getenv, const char *(*)(pam_handle_t *, const char *));
CHECK(&pam_putenv, int (*)(pam_handle_t *, const char *));
CHECK(&pam_get_user, int (*)(pam_handle_t *, const char **, const char *));
CHECK(&pam_prompt, int (*)(pam_handle_t *, int, char **, const char *, ...));
CHECK(&pam_syslog, void (*)(const pam_handle_t *, int, const char *, ...));

#define LAYOUT(label, type) printf(label " %zu %zu\n", sizeof(type), _Alignof(type))
#define FIELDS(type, a, b)                                                                         \
    printf(#type " %zu %zu %zu %zu\n", sizeof(struct type), _Alignof(struct type),                  \
           offsetof(struct type, a), offsetof(struct type, b))

int main(void)
{
    LAYOUT("int", int);
    LAYOUT("char", char);
    LAYOUT("handle", pam_handle_t *);
    LAYOUT("argv", const char **);
    LAYOUT("entry", entry);
    LAYOUT("cleanup", cleanup);
    LAYOUT("conversation", conversation);
    FIELDS(pam_message, msg_style, msg);
    FIELDS(pam_response, resp, resp_retcode);
    FIELDS(pam_conv, conv, appdata_ptr);
    printf("char_signed %d\n", CHAR_MIN < 0);
    const int statuses[] = {
        PAM_SUCCESS, PAM_OPEN_ERR, PAM_SYMBOL_ERR, PAM_SERVICE_ERR, PAM_SYSTEM_ERR, PAM_BUF_ERR,
        PAM_PERM_DENIED, PAM_AUTH_ERR, PAM_CRED_INSUFFICIENT, PAM_AUTHINFO_UNAVAIL,
        PAM_USER_UNKNOWN, PAM_MAXTRIES, PAM_NEW_AUTHTOK_REQD, PAM_ACCT_EXPIRED, PAM_SESSION_ERR,
        PAM_CRED_UNAVAIL, PAM_CRED_EXPIRED, PAM_CRED_ERR, PAM_NO_MODULE_DATA, PAM_CONV_ERR,
        PAM_AUTHTOK_ERR, PAM_AUTHTOK_RECOVERY_ERR, PAM_AUTHTOK_LOCK_BUSY, PAM_AUTHTOK_DISABLE_AGING,
        PAM_TRY_AGAIN, PAM_IGNORE, PAM_ABORT, PAM_AUTHTOK_EXPIRED, PAM_MODULE_UNKNOWN,
        PAM_BAD_ITEM, PAM_CONV_AGAIN, PAM_INCOMPLETE,
    };
    for (size_t i = 0; i < sizeof(statuses) / sizeof(statuses[0]); ++i)
        printf("status %d\n", statuses[i]);
    printf("items %d %d %d %d %d %d %d %d %d\n", PAM_SERVICE, PAM_USER, PAM_TTY, PAM_RHOST, PAM_CONV,
           PAM_AUTHTOK, PAM_OLDAUTHTOK, PAM_RUSER, PAM_XDISPLAY);
    printf("styles %d %d %d %d\n", PAM_PROMPT_ECHO_OFF, PAM_PROMPT_ECHO_ON, PAM_ERROR_MSG,
           PAM_TEXT_INFO);
    printf("batch %d %d\n", PAM_MAX_NUM_MSG, PAM_MAX_MSG_SIZE);
    printf("cleanup %d %d\n", PAM_DATA_REPLACE, PAM_DATA_SILENT);
    printf("silent %u null %u\n", PAM_SILENT, PAM_DISALLOW_NULL_AUTHTOK);
    const unsigned int operations[] = {
        PAM_ESTABLISH_CRED, PAM_DELETE_CRED, PAM_REINITIALIZE_CRED, PAM_REFRESH_CRED,
    };
    for (size_t i = 0; i < sizeof(operations) / sizeof(operations[0]); ++i)
        printf("credential %u %u\n", operations[i], operations[i] | PAM_SILENT);
    const unsigned int phases[] = {PAM_PRELIM_CHECK, PAM_UPDATE_AUTHTOK};
    for (size_t i = 0; i < sizeof(phases) / sizeof(phases[0]); ++i)
        printf("phase %u %u %u\n", phases[i], phases[i] | PAM_CHANGE_EXPIRED_AUTHTOK,
               phases[i] | PAM_CHANGE_EXPIRED_AUTHTOK | PAM_SILENT);
    return 0;
}
