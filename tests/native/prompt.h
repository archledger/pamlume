// SPDX-License-Identifier: MIT OR Apache-2.0

struct prompt_case {
    int selector, style;
    const char *message, *reply;
};

struct prompt_app {
    pam_handle_t *handle;
    const struct prompt_case *next, *pending;
    int flags, response, count;
    bool reference;
};

static int prompt_conversation(int n, const struct pam_message **msg, struct pam_response **out,
                               void *data)
{
    struct prompt_app *app = data;
    assert(app && app->next && n == 1 && msg && msg[0] && msg[0]->msg && out);
    const struct prompt_case *input = app->next;
    app->next = NULL; // Reject a second invocation in the same operation.
    if (!app->reference)
        assert(calls == returns + 1 && event.op == AUTH && !event.silent);
    assert(msg[0]->msg_style == input->style && !strcmp(msg[0]->msg, input->message));
    ++app->count;
    app->pending = app->response == PAM_CONV_AGAIN ? input : NULL;
    *out = NULL;
    if (app->response != PAM_SUCCESS)
        return app->response;

    struct pam_response *response = calloc(1, sizeof(*response));
    assert(response);
    if (input->reply) {
        response->resp = strdup(input->reply);
        assert(response->resp);
    }
    *out = response;
    return PAM_SUCCESS;
}

static void prompt_stack(const char *service)
{
    const struct prompt_case hidden = {500, PAM_PROMPT_ECHO_OFF, "\xfe%s %%", "\xffhidden-marker"};
    const struct prompt_case visible = {501, PAM_PROMPT_ECHO_ON, "100% %s", "\xffvisible-marker"};
    const struct prompt_case empty = {502, PAM_PROMPT_ECHO_OFF, "", ""};
    const struct prompt_case missing = {502, PAM_PROMPT_ECHO_OFF, "", NULL};
    const struct {
        int id;
        const struct prompt_case *input;
        int flags, response, expected;
    } plan[] = {
        {1, &hidden, PAM_SILENT, PAM_SUCCESS, PAM_AUTHINFO_UNAVAIL},
        {1, &hidden, PAM_DISALLOW_NULL_AUTHTOK, PAM_CONV_AGAIN, PAM_INCOMPLETE},
        {2, &visible, PAM_SILENT, PAM_SUCCESS, PAM_AUTHINFO_UNAVAIL},
        {2, &visible, 0, PAM_SUCCESS, PAM_PERM_DENIED},
        {2, &empty, 0, PAM_SUCCESS, PAM_PERM_DENIED},
        {2, &missing, 0, PAM_SUCCESS, PAM_SYSTEM_ERR},
        {2, &visible, 0, PAM_CONV_ERR, PAM_CONV_ERR},
        {2, &hidden, 0, PAM_INCOMPLETE, PAM_AUTH_ERR},
        {2, &visible, 0, 99, PAM_BUF_ERR},
        {2, &visible, 0, PAM_CONV_AGAIN, PAM_INCOMPLETE},
        {1, &hidden, PAM_DISALLOW_NULL_AUTHTOK, PAM_SUCCESS, PAM_PERM_DENIED},
    };
    const struct sockaddr_un address = {.sun_family = AF_UNIX, .sun_path = "/dev/log"};
    int receiver = socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    assert(receiver >= 0);
    assert(bind(receiver, (const struct sockaddr *)&address, sizeof(address)) == 0);

    // Two independent transactions, each paired with a direct C reference.
    struct prompt_app module[2] = {0}, reference[2] = {0};
    for (size_t i = 0; i < LENGTH(plan); ++i) {
        handle_id = plan[i].id;
        struct prompt_app *rust = &module[handle_id - 1], *c = &reference[handle_id - 1];
        c->reference = true;
        const struct prompt_case *input = plan[i].input;
        for (int j = 0; j < 2; ++j) {
            struct prompt_app *app = j ? rust : c;
            if (!app->handle) {
                const struct pam_conv conv = {prompt_conversation, app};
                assert(pam_start_confdir(service, "probe-user-42", &conv, "/policy", &app->handle)
                       == PAM_SUCCESS);
            }
            if (app->pending)
                assert(app->pending == input && app->flags == plan[i].flags);
            app->flags = plan[i].flags;
            app->response = plan[i].response;
            app->next = app->flags & PAM_SILENT ? NULL : input;
        }

        if (c->next) {
            char *reply = NULL;
            int result = pam_prompt(c->handle, input->style, &reply, "%s", input->message);
            assert(result == c->response && !c->next);
            if (result == PAM_SUCCESS) {
                assert(input->reply ? reply && !strcmp(reply, input->reply) : !reply);
                free(reply);
            }
        }
        message_selector = input->selector;
        int before = calls;
        int result = step(rust->handle, AUTH, rust->flags, plan[i].expected);
        assert(result == plan[i].expected && calls == before + 1 && event.bits == rust->flags);
        assert(!rust->next && rust->count == c->count && rust->pending == c->pending);

        if (i + 1 == LENGTH(plan) || (handle_id == 2 && rust->pending)) {
            // End handle 2 while pending. Handle 1 resumes only on explicit re-entry.
            assert(pam_end(rust->handle, result) == PAM_SUCCESS);
            assert(pam_end(c->handle, c->response) == PAM_SUCCESS);
            printf("%d prompts %d reference %d\n", handle_id, rust->count, c->count);
        }
        // libpam may log generic conversation failures. Never print these packets.
        char packet[1024];
        ssize_t size;
        while ((size = recv(receiver, packet, sizeof(packet), MSG_DONTWAIT | MSG_TRUNC)) >= 0) {
            assert((size_t)size <= sizeof(packet));
            assert(!memmem(packet, (size_t)size, "-marker", 7));
        }
        assert(errno == EAGAIN || errno == EWOULDBLOCK);
    }
    assert(close(receiver) == 0);
    assert(unlink(address.sun_path) == 0);
}
