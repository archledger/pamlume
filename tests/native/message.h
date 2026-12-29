// SPDX-License-Identifier: MIT OR Apache-2.0

#include <sys/socket.h>
#include <sys/un.h>

struct display_message {
    int selector, style;
    const char *text, *reply;
};

struct message_call {
    int id;
    const struct display_message *message;
    int bits, response, expected;
};

struct message_app {
    const struct message_call *next, *pending;
    int visible;
};

static int message_conversation(int n, const struct pam_message **msg, struct pam_response **out,
                                void *data)
{
    struct message_app *app = data;
    assert(app && app->next && n == 1 && msg && msg[0] && msg[0]->msg && out);
    const struct message_call *call = app->next;
    app->next = NULL; // A second callback in this operation must fail.
    assert(calls == returns + 1 && event.op == AUTH && !event.silent);
    assert(msg[0]->msg_style == call->message->style);
    assert(!strcmp(msg[0]->msg, call->message->text));
    ++prompts;
    if (app->pending) {
        assert(app->pending->message == call->message && app->pending->bits == call->bits);
    } else if (call->response == PAM_SUCCESS || call->response == PAM_CONV_AGAIN) {
        ++app->visible;
    }
    app->pending = call->response == PAM_CONV_AGAIN ? call : NULL;
    *out = NULL;
    if (call->response != PAM_SUCCESS)
        return call->response;

    struct pam_response *response = calloc(1, sizeof(*response));
    if (!response)
        return PAM_BUF_ERR;
    if (call->message->reply) {
        response->resp = strdup(call->message->reply);
        if (!response->resp) {
            free(response);
            return PAM_BUF_ERR;
        }
    }
    *out = response;
    return PAM_SUCCESS;
}

static void check_log(int receiver, const char *priority, const char *suffix)
{
    char packet[1024];
    const int flags = MSG_DONTWAIT | MSG_TRUNC;
    if (priority) {
        const size_t priority_len = strlen(priority), suffix_len = strlen(suffix);
        ssize_t n = recv(receiver, packet, sizeof(packet), flags);
        assert(n >= 0 && (size_t)n <= sizeof(packet));
#ifdef PAMLUME_MUSL
        // musl's vsyslog appends a newline to this datagram.
        assert(n && packet[n - 1] == '\n');
        --n;
#endif
        assert((size_t)n >= priority_len + suffix_len);
        assert(!memcmp(packet, priority, priority_len));
        assert(!memcmp(packet + n - suffix_len, suffix, suffix_len));
    }
    assert(recv(receiver, packet, sizeof(packet), flags) == -1 &&
           (errno == EAGAIN || errno == EWOULDBLOCK));
}

static void diagnostics(pam_handle_t *handle, int receiver)
{
    const struct {
        int selector;
        const char *priority, *suffix;
    } cases[] = {
        {204, "<83>", " fixture(stack-message:auth): error %s %% %m \xff"},
        {205, "<84>", " fixture(stack-message:auth): warning %s %% %m \xff"},
        {206, "<86>", " fixture(stack-message:auth): info %s %% %m \xff"},
    };
    const int bits[] = {0, PAM_SILENT};
    const int before = prompts;
    for (size_t i = 0; i < LENGTH(cases); ++i) {
        message_selector = cases[i].selector;
        printf("%d diagnostic %d receiver %d\n", handle_id, message_selector, receiver >= 0);
        for (size_t j = 0; j < LENGTH(bits); ++j) {
            int previous = calls;
            assert(step(handle, AUTH, bits[j], PAM_PERM_DENIED) == PAM_PERM_DENIED);
            assert(calls == previous + 1 && event.bits == bits[j] && prompts == before);
            if (receiver >= 0)
                check_log(receiver, cases[i].priority, cases[i].suffix);
        }
    }
}

static void message_stack(void)
{
    char long_text[PAM_MAX_MSG_SIZE + 2];
    memset(long_text, 'x', sizeof(long_text) - 1);
    long_text[sizeof(long_text) - 1] = '\0';
    const struct display_message info = {200, PAM_TEXT_INFO, "100% %s %%", NULL};
    const struct display_message error = {201, PAM_ERROR_MSG, "\xffprobe", NULL};
    const struct display_message empty = {202, PAM_TEXT_INFO, "", "discard"};
    const struct display_message large = {203, PAM_ERROR_MSG, long_text, NULL};
    const struct message_call plan[] = {
        {1, &info, PAM_SILENT, PAM_SUCCESS, PAM_AUTHINFO_UNAVAIL},
        {1, &info, 0, PAM_SUCCESS, PAM_PERM_DENIED},
        {1, &error, PAM_SILENT | PAM_DISALLOW_NULL_AUTHTOK, PAM_SUCCESS, PAM_AUTHINFO_UNAVAIL},
        {1, &error, 0, PAM_SUCCESS, PAM_PERM_DENIED},
        {1, &empty, 0, PAM_SUCCESS, PAM_PERM_DENIED},
        {1, &large, 0, PAM_SUCCESS, PAM_PERM_DENIED},
        {1, &info, 0, PAM_SUCCESS, PAM_PERM_DENIED},
        {2, &info, PAM_DISALLOW_NULL_AUTHTOK, PAM_CONV_AGAIN, PAM_INCOMPLETE},
        {2, &info, PAM_DISALLOW_NULL_AUTHTOK, PAM_SUCCESS, PAM_PERM_DENIED},
        {3, &error, 0, PAM_CONV_AGAIN, PAM_INCOMPLETE},
        {4, &error, 0, PAM_CONV_ERR, PAM_CONV_ERR},
        {4, &error, 0, PAM_SUCCESS, PAM_PERM_DENIED},
        {4, &info, 0, PAM_BUF_ERR, PAM_BUF_ERR},
        {4, &info, 0, PAM_INCOMPLETE, PAM_AUTH_ERR},
        {4, &info, 0, PAM_SUCCESS, PAM_PERM_DENIED},
        {4, &info, 0, PAM_ABORT, PAM_ABORT},
    };
    for (size_t i = 0; i < LENGTH(plan);) {
        handle_id = plan[i].id;
        calls = returns = prompts = 0;
        struct message_app app = {0};
        const struct pam_conv conversation = {message_conversation, &app};
        pam_handle_t *handle = NULL;
        assert(pam_start_confdir("stack-message", "probe-user-42", &conversation, "/policy",
                                 &handle) == PAM_SUCCESS);
        assert(handle && !calls && !prompts);
        const struct sockaddr_un address = {.sun_family = AF_UNIX, .sun_path = "/dev/log"};
        int receiver = -1;
        if (handle_id == 1) {
            receiver = socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
            assert(receiver >= 0);
            assert(bind(receiver, (const struct sockaddr *)&address, sizeof(address)) == 0);
        }
        int result;
        do {
            const struct message_call *call = &plan[i++];
            message_selector = call->message->selector;
            app.next = call->bits & PAM_SILENT ? NULL : call;
            int before = calls;
            result = step(handle, AUTH, call->bits, call->expected);
            assert(calls == before + 1 && event.bits == call->bits && !app.next);
            assert(result == call->expected);
            if (receiver >= 0)
                check_log(receiver, call->message == &info ? "<84>" : NULL,
                          " fixture(stack-message:auth): probe %s %% %m \xff");
        } while (i < LENGTH(plan) && plan[i].id == handle_id);
        // Later conversation failures can generate libpam's own diagnostics.
        if (receiver >= 0) {
            diagnostics(handle, receiver);
            assert(close(receiver) == 0);
            assert(unlink(address.sun_path) == 0);
            diagnostics(handle, -1);
        }
        assert(pam_end(handle, result) == PAM_SUCCESS);
        assert(calls && calls == returns);
        printf("%d visible %d\n%d prompts %d\n", handle_id, app.visible, handle_id, prompts);
    }
}
