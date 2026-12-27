// SPDX-License-Identifier: MIT OR Apache-2.0

struct token_call {
    int bits;
    const char *prompt;
    int response;
};

static int token_conversation(int n, const struct pam_message **msg, struct pam_response **out,
                              void *data)
{
    const struct token_call **next = data;
    assert(next && *next && n == 1 && msg && msg[0] && msg[0]->msg && out);
    const struct token_call *call = *next;
    *next = NULL; // Only one conversation is permitted in this operation.
    assert(calls == returns + 1 && event.op == AUTH && !event.silent && event.bits == call->bits);
    assert(msg[0]->msg_style == PAM_PROMPT_ECHO_OFF && !strcmp(msg[0]->msg, call->prompt));
    ++prompts;
    *out = NULL;
    if (call->response != PAM_SUCCESS)
        return call->response;

    struct pam_response *response = calloc(1, sizeof(*response));
    if (!response)
        return PAM_BUF_ERR;
    response->resp = malloc(3);
    if (!response->resp) {
        free(response);
        return PAM_BUF_ERR;
    }
    // Generate a distinct non-UTF-8 marker directly in the transferred allocation.
    response->resp[0] = (char)0xff;
    response->resp[1] = (char)calls;
    response->resp[2] = '\0';
    *out = response;
    return PAM_SUCCESS;
}

static void token_stack(const char *service)
{
    const char *literal = "Probe %s %%: ";
    const struct token_call plan[] = {
        {PAM_SILENT, NULL, PAM_SUCCESS},
        {0, literal, PAM_SUCCESS},
        {PAM_DISALLOW_NULL_AUTHTOK, literal, PAM_CONV_ERR},
        {0x100000, literal, PAM_CONV_AGAIN},
        {0x100000 | PAM_DISALLOW_NULL_AUTHTOK, "Password: ", PAM_SUCCESS},
    };
    const struct token_call first = {0, NULL, PAM_SUCCESS};
    const bool reuse_only = !strcmp(service, "stack-first");
    const size_t count = reuse_only ? 1 : LENGTH(plan);
    const struct token_call *next = NULL;
    const struct pam_conv conversation = {token_conversation, &next};
    pam_handle_t *handle = NULL;
    handle_id = 1;
    assert(pam_start_confdir(service, "probe-user-42", &conversation, "/policy", &handle) ==
           PAM_SUCCESS);
    assert(handle && !calls && !returns && !prompts);
    int result;
    for (size_t i = 0; i < count; ++i) {
        const struct token_call *call = reuse_only ? &first : &plan[i];
        next = call->prompt ? call : NULL;
        int before = prompts;
        result = step(handle, AUTH, call->bits, CHECK_TOKEN);
        assert(result == PAM_PERM_DENIED && calls == (int)i + 1 && calls == returns);
        assert(event.bits == call->bits && !next && prompts == before + (call->prompt != NULL));
    }
    assert(pam_end(handle, result) == PAM_SUCCESS);
    assert(calls == (int)count && returns == calls && prompts == (reuse_only ? 0 : 4));
    printf("%d prompts %d\n", handle_id, prompts);
}
