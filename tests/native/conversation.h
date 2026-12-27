// SPDX-License-Identifier: MIT OR Apache-2.0

// The application accepts exactly one complete Linux-PAM pointer vector.
// Malformed successes still transfer valid, writable C allocations.
enum batch_shape { COMPLETE, NO_ARRAY, NO_INPUT, DISPLAY_REPLY, BAD_CODE, MAXIMUM };
struct batch_case {
    int flags, status;
    enum batch_shape shape;
    int expected;
};
struct batch_app {
    const struct batch_case *next;
    int count;
    bool reference;
};

static const struct pam_message mixed[] = {
    {PAM_TEXT_INFO, "100% %s"}, {PAM_PROMPT_ECHO_ON, ""},
    {PAM_ERROR_MSG, "\xfe%%"}, {PAM_PROMPT_ECHO_OFF, "Second"},
};
static const char batch_marker[] = "\xff" "batch-marker";
static const struct pam_message field = {PAM_PROMPT_ECHO_OFF, "Field"};

static int batch_conversation(int n, const struct pam_message **msg, struct pam_response **out,
                              void *data)
{
    struct batch_app *app = data;
    assert(app && app->next && msg && out);
    const struct batch_case *test = app->next;
    app->next = NULL;
    ++app->count;
    if (!app->reference)
        assert(calls == returns + 1 && event.op == AUTH && event.bits == test->flags);
    bool maximum = test->shape == MAXIMUM;
    assert(n == (maximum ? PAM_MAX_NUM_MSG : (int)LENGTH(mixed)));
    for (int i = 0; i < n; ++i) {
        const struct pam_message *expected = maximum ? &field : &mixed[i];
        assert(msg[i] && msg[i]->msg && msg[i]->msg_style == expected->msg_style);
        assert(!strcmp(msg[i]->msg, expected->msg));
    }
    *out = NULL;
    if (test->status != PAM_SUCCESS || test->shape == NO_ARRAY)
        return test->status;
    struct pam_response *array = calloc((size_t)n, sizeof(*array));
    assert(array);
    if (maximum) {
        for (int i = 0; i < n; ++i) {
            const char value[] = {(char)(i + 1), 0};
            array[i].resp = strdup(value);
            assert(array[i].resp);
        }
    } else {
        if (test->shape == DISPLAY_REPLY) {
            array[0].resp = strdup("unexpected");
            assert(array[0].resp);
        }
        array[1].resp = strdup("");
        assert(array[1].resp);
        if (test->shape == BAD_CODE)
            array[2].resp_retcode = -1;
        if (test->shape != NO_INPUT) {
            array[3].resp = strdup(batch_marker);
            assert(array[3].resp);
        }
    }
    *out = array;
    return PAM_SUCCESS;
}

// Independent caller using only installed headers. Keep a separate PAM
// transaction so that the application state and callback count cannot alias.
static int batch_reference(pam_handle_t *handle, struct batch_app *app, int *reads)
{
    if (!app->next)
        return PAM_AUTHINFO_UNAVAIL;
    const void *item = NULL;
    assert(pam_get_item(handle, PAM_CONV, &item) == PAM_SUCCESS && item);
    const struct pam_conv *conv = item;
    assert(conv->conv && conv->appdata_ptr == app);
    bool maximum = app->next->shape == MAXIMUM;
    int n = maximum ? PAM_MAX_NUM_MSG : (int)LENGTH(mixed);
    const struct pam_message *vector[PAM_MAX_NUM_MSG];
    for (int i = 0; i < n; ++i)
        vector[i] = maximum ? &field : &mixed[i];
    struct pam_response *array = NULL;
    int code = conv->conv(n, vector, &array, conv->appdata_ptr);
    switch (code) {
    case PAM_CONV_AGAIN: return PAM_INCOMPLETE;
    case PAM_CONV_ERR: return PAM_CONV_ERR;
    case PAM_INCOMPLETE: return PAM_AUTH_ERR;
    case 99: return PAM_BUF_ERR;
    default: assert(code == PAM_SUCCESS);
    }
    if (!array)
        return PAM_SYSTEM_ERR;
    bool valid = true;
    for (int i = 0; i < n; ++i) {
        bool input = maximum || i == 1 || i == 3;
        if (array[i].resp_retcode || (array[i].resp != NULL) != input)
            valid = false;
    }
    if (valid) {
        ++*reads;
        if (maximum) {
            for (int i = 0; i < n; ++i)
                assert(array[i].resp[0] == i + 1 && !array[i].resp[1]);
        } else {
            assert(!array[1].resp[0] && !strcmp(array[3].resp, batch_marker));
        }
    }
    for (int i = 0; i < n; ++i) {
        if (array[i].resp) {
            explicit_bzero(array[i].resp, strlen(array[i].resp));
            free(array[i].resp);
        }
    }
    explicit_bzero(array, (size_t)n * sizeof(*array));
    free(array);
    return valid ? PAM_PERM_DENIED : PAM_SYSTEM_ERR;
}

static void conversation_stack(const char *service)
{
    const struct batch_case plan[] = {
        {PAM_SILENT, PAM_SUCCESS, COMPLETE, PAM_AUTHINFO_UNAVAIL},
        {0, PAM_SUCCESS, COMPLETE, PAM_PERM_DENIED},
        {0, PAM_CONV_ERR, COMPLETE, PAM_CONV_ERR},
        {0, PAM_SUCCESS, NO_ARRAY, PAM_SYSTEM_ERR},
        {0, PAM_SUCCESS, NO_INPUT, PAM_SYSTEM_ERR},
        {0, PAM_SUCCESS, DISPLAY_REPLY, PAM_SYSTEM_ERR},
        {0, PAM_SUCCESS, BAD_CODE, PAM_SYSTEM_ERR},
        {0, PAM_INCOMPLETE, COMPLETE, PAM_AUTH_ERR},
        {0, 99, COMPLETE, PAM_BUF_ERR},
        {PAM_DISALLOW_NULL_AUTHTOK, PAM_CONV_AGAIN, COMPLETE, PAM_INCOMPLETE},
        {PAM_DISALLOW_NULL_AUTHTOK, PAM_SUCCESS, COMPLETE, PAM_PERM_DENIED},
        {0, PAM_SUCCESS, MAXIMUM, PAM_PERM_DENIED},
    };
    struct batch_app rust = {0}, c = {.reference = true};
    const struct pam_conv module_conv = {batch_conversation, &rust};
    const struct pam_conv reference_conv = {batch_conversation, &c};
    pam_handle_t *module = NULL, *reference = NULL;
    handle_id = 1;
    assert(pam_start_confdir(service, "probe-user-42", &module_conv, "/policy", &module)
           == PAM_SUCCESS);
    assert(pam_start_confdir(service, "probe-user-42", &reference_conv, "/policy", &reference)
           == PAM_SUCCESS);
    int reads = 0, result = 0;
    for (size_t i = 0; i < LENGTH(plan); ++i) {
        const struct batch_case *test = &plan[i];
        rust.next = c.next = test->flags & PAM_SILENT ? NULL : test;
        int expected = batch_reference(reference, &c, &reads);
        assert(expected == test->expected && !c.next);
        message_selector = test->shape == MAXIMUM ? 601 : 600;
        result = step(module, AUTH, test->flags, expected);
        assert(result == expected && calls == (int)i + 1 && event.bits == test->flags);
        assert(!rust.next && rust.count == c.count);
    }
    assert(pam_end(module, result) == PAM_SUCCESS);
    assert(pam_end(reference, result) == PAM_SUCCESS);
    printf("%d batches %d reference %d reads %d\n", handle_id, rust.count, c.count, reads);
}
