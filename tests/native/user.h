// SPDX-License-Identifier: GPL-3.0-or-later
// Private stack-user application. Selectors are outside the status table.
enum { LITERAL = 100, NATIVE_PROMPT, EMPTY_PROMPT };

struct user_app {
    pam_handle_t *handle;
    int op, result, response, visible;
    const char *message, *reply;
    bool waiting;
};

static int user_conversation(int n, const struct pam_message **msg, struct pam_response **out,
                             void *data)
{
    struct user_app *app = data;
    assert(app && app->message && n == 1 && msg && msg[0] && msg[0]->msg && out);
    assert(msg[0]->msg_style == PAM_PROMPT_ECHO_ON && !strcmp(msg[0]->msg, app->message));
    assert(calls == returns + 1 && event.op == app->op && !event.silent);
    assert(event.op == AUTH || event.detail == 2);
    app->message = NULL; // A second callback in this operation must fail.
    ++prompts;
    if (!app->waiting)
        ++app->visible;
    app->waiting = app->response == PAM_CONV_AGAIN;
    if (app->response != PAM_SUCCESS)
        return app->response;

    assert(app->reply);
    struct pam_response *response = calloc(1, sizeof(*response));
    if (!response)
        return PAM_BUF_ERR;
    response->resp = strdup(app->reply);
    if (!response->resp) {
        free(response);
        return PAM_BUF_ERR;
    }
    *out = response;
    return PAM_SUCCESS;
}

static void user_step(struct user_app *app, int selector, int bits, const char *message,
                      int expected, const char *cached)
{
    user_selector = selector;
    app->message = message;
    app->reply = cached;
    app->result = step(app->handle, app->op, bits, expected);
    assert(app->result == expected && !app->message);
    const void *actual = NULL;
    assert(pam_get_item(app->handle, PAM_USER, &actual) == PAM_SUCCESS);
    assert(cached ? actual && !strcmp(actual, cached) : !actual);
}

static void user_stack(void)
{
    enum { CACHED = 1, SILENT_FIRST, ITEM_PROMPT, EMPTY, CANCEL, RESUME, ABANDON, CHANGE, UPDATE };
    const char *literal = "Probe %s: ", *custom = "From item: ", *fallback = "login:";
    const char *first = "probe-user-42", *bytes = "\xffprobe";
    for (int id = CACHED; id <= UPDATE; ++id) {
        handle_id = id;
        calls = returns = prompts = 0;
        struct user_app app = {.op = id == UPDATE ? TOKEN : AUTH};
        const struct pam_conv conversation = {user_conversation, &app};
        const char *initial = id == CACHED ? first : NULL;
        assert(pam_start_confdir("stack-user", initial, &conversation, "/policy", &app.handle) ==
               PAM_SUCCESS);
        assert(app.handle && !calls && !prompts);
        if (id == SILENT_FIRST || id == ITEM_PROMPT || id == EMPTY)
            assert(pam_set_item(app.handle, PAM_USER_PROMPT, custom) == PAM_SUCCESS);

        switch (id) {
        case CACHED:
            user_step(&app, NATIVE_PROMPT, 0, NULL, PAM_PERM_DENIED, first);
            assert(pam_set_item(app.handle, PAM_USER, "") == PAM_SUCCESS);
            user_step(&app, EMPTY_PROMPT, PAM_SILENT, NULL, PAM_PERM_DENIED, "");
            user_step(&app, EMPTY_PROMPT, 0, NULL, PAM_PERM_DENIED, "");
            break;
        case SILENT_FIRST:
            user_step(&app, LITERAL, PAM_SILENT, NULL, PAM_AUTHINFO_UNAVAIL, NULL);
            user_step(&app, LITERAL, 0, literal, PAM_PERM_DENIED, bytes);
            user_step(&app, LITERAL, PAM_SILENT, NULL, PAM_PERM_DENIED, bytes);
            break;
        case ITEM_PROMPT:
            user_step(&app, NATIVE_PROMPT, 0, custom, PAM_PERM_DENIED, first);
            break;
        case EMPTY:
            user_step(&app, EMPTY_PROMPT, 0, "", PAM_PERM_DENIED, "");
            break;
        case CANCEL:
            app.response = PAM_CONV_ERR;
            user_step(&app, NATIVE_PROMPT, 0, fallback, PAM_CONV_ERR, NULL);
            break;
        case RESUME:
        case ABANDON:
        case CHANGE:
        case UPDATE: {
            int selector = id == UPDATE ? NATIVE_PROMPT : LITERAL;
            const char *message = id == UPDATE ? fallback : literal;
            app.response = PAM_CONV_AGAIN;
            user_step(&app, selector, 0, message, PAM_INCOMPLETE, NULL);
            assert(app.waiting && prompts == 1 && app.visible == 1);
            app.response = PAM_SUCCESS;
            if (id == CHANGE)
                user_step(&app, EMPTY_PROMPT, 0, NULL, PAM_ABORT, NULL);
            else if (id != ABANDON)
                user_step(&app, selector, 0, message, PAM_PERM_DENIED, id == UPDATE ? first : bytes);
            break;
        }
        }
        assert(pam_end(app.handle, app.result) == PAM_SUCCESS);
        assert(calls && returns == calls);
        printf("%d visible %d\n%d prompts %d\n", id, app.visible, id, prompts);
    }
}
