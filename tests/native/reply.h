// SPDX-License-Identifier: MIT OR Apache-2.0

// Independent C check of libpam's single-response transfer. The application
// owns partial results until success. No reply content goes in the transcript.
struct reply_plan {
    int status;
    bool empty;
    uintptr_t address;
    int discarded;
};

static int reply_conversation(int n, const struct pam_message **msg, struct pam_response **out,
                              void *data)
{
    struct reply_plan *plan = data;
    assert(n == 1 && msg && msg[0] && msg[0]->msg && out && plan);
    assert(msg[0]->msg_style == PAM_PROMPT_ECHO_OFF && !strcmp(msg[0]->msg, "Probe %s %%: "));
    ++prompts;
    *out = NULL;
    struct pam_response *array = calloc(1, sizeof(*array));
    assert(array);
    array->resp = strdup(plan->empty ? "" : "\xffprobe");
    assert(array->resp);
    if (plan->status != PAM_SUCCESS) {
        free(array->resp);
        free(array);
        ++plan->discarded;
        return plan->status;
    }
    plan->address = (uintptr_t)array->resp;
    *out = array;
    return PAM_SUCCESS;
}

static void reply_stack(const char *service)
{
    struct reply_plan plan = {0};
    const struct pam_conv conv = {reply_conversation, &plan};
    pam_handle_t *handle = NULL;
    handle_id = 1;
    assert(pam_start_confdir(service, "probe-user-42", &conv, "/policy", &handle) == PAM_SUCCESS);
    // Exercise the verified fixture on this handle before the C comparison.
    int result = step(handle, AUTH, 0, PAM_PERM_DENIED);
    assert(result == PAM_PERM_DENIED && calls == 1 && returns == 1 && !prompts);

    const int statuses[] = {PAM_SUCCESS, PAM_SUCCESS, PAM_CONV_ERR, PAM_CONV_AGAIN};
    int transferred = 0;
    for (size_t i = 0; i < LENGTH(statuses); ++i) {
        plan.status = statuses[i];
        plan.empty = i == 1;
        plan.address = 0;
        char *reply = NULL;
        int status = pam_prompt(handle, PAM_PROMPT_ECHO_OFF, &reply, "%s", "Probe %s %%: ");
        assert(status == statuses[i] && prompts == (int)i + 1);
        if (status == PAM_SUCCESS) {
            assert(reply && (uintptr_t)reply == plan.address);
            assert(!strcmp(reply, i == 1 ? "" : "\xffprobe"));
            free(reply);
            ++transferred;
        }
        printf("%d reply %zu %d\n", handle_id, i, status);
    }
    assert(pam_end(handle, result) == PAM_SUCCESS);
    assert(calls == 1 && returns == 1 && prompts == 4 && transferred == 2 && plan.discarded == 2);
    printf("%d transferred %d discarded %d\n", handle_id, transferred, plan.discarded);
    printf("%d prompts %d\n", handle_id, prompts);
}
