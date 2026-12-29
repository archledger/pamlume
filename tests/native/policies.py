# SPDX-License-Identifier: MIT OR Apache-2.0
"""Independent expectations for private Linux-PAM 1.7.3 services."""

import re


CASES = (
    "stack-full", "stack-repeat", "stack-missing", "stack-empty", "stack-parallel",
    "stack-required", "stack-sufficient", "stack-optional", "stack-prelim-stop",
    "stack-session", "stack-user", "stack-message", "stack-env", "stack-data",
    "stack-password", "stack-authtok",
    "stack-token", "stack-first", "stack-reply", "stack-prompt", "stack-conversation",
)


def policy(case):
    if case not in CASES:
        raise ValueError(f"unknown private service: {case}")
    if case in ("stack-password", "stack-authtok"):
        option = " use_authtok" if case == "stack-authtok" else ""
        return (f"password requisite /fixture.so A {case}{option}\n"
                f"password requisite /fixture.so B {case} use_first_pass\n")
    if case == "stack-first":
        return "auth required /fixture.so A stack-first use_first_pass\n"
    if case in ("stack-required", "stack-sufficient", "stack-optional"):
        control = case.removeprefix("stack-")
        return (f"account {control} /fixture.so A {case}\n"
                f"account required /fixture.so B {case}\n")
    groups = {
        "stack-full": ("auth", "account", "session", "password"),
        "stack-session": ("session",),
        "stack-user": ("auth", "password"),
        "stack-message": ("auth",),
        "stack-token": ("auth",),
        "stack-reply": ("auth",),
        "stack-prompt": ("auth",),
        "stack-conversation": ("auth",),
        "stack-prelim-stop": ("password",),
    }.get(case, ("account",))
    return "".join(f"{group} required /fixture.so A {case}\n" for group in groups)


def operation(name, flags=0, result=0, *, user=1, native=None, detail=0):
    bits = flags if native is None else native
    return [f"event pam_sm_{name} A {bits} {detail} {user} {result}",
            f"result pam_{name} {flags} {result}"]


def password_attempt(statuses, result, prompts, flags=0, *, resumed=False):
    # Four ordered callbacks unless a requisite rule fails or the stack resumes.
    slots = [("A", 0x4000, 1), ("B", 0x4000, 1), ("A", 0x2000, 2), ("B", 0x2000, 2)]
    events = []
    for index, status in enumerate(statuses, start=3 if resumed else 0):
        tag, phase, detail = slots[index]
        if flags & 32:
            detail += 4
        events.append(f"event pam_sm_chauthtok {tag} {flags | phase} {detail} 1 {status}")
    return [*events, f"result pam_chauthtok {flags} {result}", f"prompts {prompts}"]


SESSION = operation("open_session") + operation("close_session", 0x8000)
DIAGNOSTICS = [
    row for receiver in (1, 0) for selector in (204, 205, 206)
    for row in (f"diagnostic {selector} receiver {receiver}",
                *operation("authenticate", 0, 6), *operation("authenticate", 32768, 6))
]
ACCOUNT = operation("acct_mgmt")
EXPECTED = {
    "stack-required": ["event pam_sm_acct_mgmt A 0 0 1 6", "event pam_sm_acct_mgmt B 0 0 1 0",
                       "result pam_acct_mgmt 0 6"],
    "stack-sufficient": ACCOUNT,
    "stack-optional": ["event pam_sm_acct_mgmt A 0 0 1 25", "event pam_sm_acct_mgmt B 0 0 1 0",
                       "result pam_acct_mgmt 0 0"],
    "stack-full": [
        *operation("authenticate", 0x8000),
        *operation("setcred", 0, native=2, detail=1),
        *ACCOUNT, *SESSION, *operation("setcred", 4, detail=2),
        "event pam_sm_chauthtok A 16416 5 1 0",
        "event pam_sm_chauthtok A 8224 6 1 0",
        "result pam_chauthtok 32 0",
    ],
    "stack-session": SESSION,
    "stack-repeat": operation("acct_mgmt", result=6) + operation("acct_mgmt", 0x8000),
    "stack-missing": operation("acct_mgmt", user=0),
    "stack-empty": operation("acct_mgmt", user=2),
    "stack-parallel": ACCOUNT + operation("acct_mgmt", 0x8000),
    "stack-conversation": {
        "1": [*operation("authenticate", 32768, 9), *operation("authenticate", 0, 6),
              *operation("authenticate", 0, 19), *operation("authenticate", 0, 4),
              *operation("authenticate", 0, 4), *operation("authenticate", 0, 4),
              *operation("authenticate", 0, 4), *operation("authenticate", 0, 7),
              *operation("authenticate", 0, 5), *operation("authenticate", 1, 31, detail=1),
              *operation("authenticate", 1, 6, detail=1), *operation("authenticate", 0, 6),
              "batches 11 reference 11 reads 3"],
    },
    "stack-prompt": {
        "1": [*operation("authenticate", 32768, 9), *operation("authenticate", 1, 31, detail=1),
              *operation("authenticate", 1, 6, detail=1), "prompts 2 reference 2"],
        "2": [*operation("authenticate", 32768, 9), *operation("authenticate", 0, 6),
              *operation("authenticate", 0, 6), *operation("authenticate", 0, 4),
              *operation("authenticate", 0, 19), *operation("authenticate", 0, 7),
              *operation("authenticate", 0, 5), *operation("authenticate", 0, 31),
              "prompts 7 reference 7"],
    },
    "stack-reply": {
        "1": [*operation("authenticate", 0, 6), "reply 0 0", "reply 1 0", "reply 2 19",
              "reply 3 30", "transferred 2 discarded 2", "prompts 4"],
    },
    "stack-password": {
        "1": [
            *password_attempt([0, 0, 0, 6], 6, 0, 32768),
            *password_attempt([0, 7], 7, 0),
            *password_attempt([24], 24, 1),
            *password_attempt([0, 0, 24], 24, 4),
            *password_attempt([20], 20, 1),
            *password_attempt([0, 0, 20], 20, 4),
            *password_attempt([0, 0, 20], 20, 3),
            *password_attempt([0, 0, 0, 20], 20, 1),
            *password_attempt([0, 0, 0, 6], 6, 3),
            *password_attempt([0, 0, 0, 31], 31, 3, 32),
            *password_attempt([6], 6, 0, 32, resumed=True),
            *password_attempt([0, 0, 0, 6], 6, 3, 0x100000),
        ],
    },
    "stack-authtok": {"1": password_attempt([0, 0, 20], 20, 1)},
    "stack-token": {
        "1": [*operation("authenticate", 32768, 6), *operation("authenticate", 0, 6),
              *operation("authenticate", 1, 6, detail=1), *operation("authenticate", 1048576, 6),
              *operation("authenticate", 1048577, 6, detail=1), "prompts 4"],
    },
    "stack-first": {"1": [*operation("authenticate", 0, 6), "prompts 0"]},
    "stack-env": {
        handle: [
            f"event 2 65 0 0 {user} 6", "result 2 0 6",
            f"event 2 65 32768 0 {user} 6", "result 2 32768 6",
            f"event 2 65 32769 1 {user} 6", "result 2 32769 6",
            "prompts 0",
        ]
        for handle, user in [("1", 1), ("2", 3)]
    },
    "stack-data": {
        handle: [
            f"event 2 65 0 0 {user} 6", "result 2 0 6", "drops 0 0 0",
            f"event 2 65 32768 0 {user} 6", "result 2 32768 6", "drops 1 0 0",
            f"event 2 65 32769 1 {next_user} 6", "result 2 32769 6", "drops 1 1 0",
            "drops 1 1 1", "prompts 0",
        ]
        for handle, user, next_user in [("1", 1, 3), ("2", 3, 1), ("3", 3, 1)]
    },
    "stack-prelim-stop": operation("chauthtok", result=24, native=0x4000, detail=1),
    "stack-user": {
        "1": [*operation("authenticate", 0, 6), *operation("authenticate", 32768, 6, user=2),
              *operation("authenticate", 0, 6, user=2), "visible 0", "prompts 0"],
        "2": [*operation("authenticate", 32768, 9, user=0), *operation("authenticate", 0, 6, user=0),
              *operation("authenticate", 32768, 6, user=4), "visible 1", "prompts 1"],
        "3": [*operation("authenticate", 0, 6, user=0), "visible 1", "prompts 1"],
        "4": [*operation("authenticate", 0, 6, user=0), "visible 1", "prompts 1"],
        "5": [*operation("authenticate", 0, 19, user=0), "visible 1", "prompts 1"],
        "6": [*operation("authenticate", 0, 31, user=0), *operation("authenticate", 0, 6, user=0),
              "visible 1", "prompts 2"],
        "7": [*operation("authenticate", 0, 31, user=0), "visible 1", "prompts 1"],
        "8": [*operation("authenticate", 0, 31, user=0), *operation("authenticate", 0, 26, user=0),
              "visible 1", "prompts 1"],
        "9": ["event pam_sm_chauthtok A 16384 1 0 0",
              "event pam_sm_chauthtok A 8192 2 0 31", "result pam_chauthtok 0 31",
              "event pam_sm_chauthtok A 8192 2 0 6", "result pam_chauthtok 0 6",
              "visible 1", "prompts 2"],
        "10": [*operation("authenticate", 0, 19, user=0), "visible 1", "prompts 1"],
    },
    "stack-message": {
        "1": [*operation("authenticate", 32768, 9), *operation("authenticate", 0, 6),
              *operation("authenticate", 32769, 9, detail=1), *operation("authenticate", 0, 6),
              *operation("authenticate", 0, 6), *operation("authenticate", 0, 6),
              *operation("authenticate", 0, 6), *DIAGNOSTICS, "visible 5", "prompts 5"],
        "2": [*operation("authenticate", 1, 31, detail=1), *operation("authenticate", 1, 6, detail=1),
              "visible 1", "prompts 2"],
        "3": [*operation("authenticate", 0, 31), "visible 1", "prompts 1"],
        "4": [*operation("authenticate", 0, 19), *operation("authenticate", 0, 6),
              *operation("authenticate", 0, 5), *operation("authenticate", 0, 7),
              *operation("authenticate", 0, 6), *operation("authenticate", 0, 26),
              "visible 2", "prompts 6"],
    },
}


def check_stack(case, selected_digest, stdout, stderr, *, musl=False):
    header, _, rows = stdout.partition("\n")
    match = re.fullmatch(r"identity (\S+) ([a-f0-9]{64}) \d+:[1-9]\d* \d+", header)
    if case not in EXPECTED or not match or match[1] != case or match[2] != selected_digest:
        raise ValueError(f"{case}: missing or incorrect stack identity")
    if stderr or not rows.endswith("\n"):
        raise ValueError(f"{case}: unexpected diagnostics or truncated report")
    if case == "stack-data" and musl:
        fresh = "".join(f"3 {row}\n" for row in EXPECTED[case]["3"])
        suffix = "resident after pair\n" + fresh + "resident after fresh\n"
        if not rows.endswith(suffix):
            raise ValueError("missing or misplaced musl residency checks")
        rows = rows.removesuffix(suffix) + fresh
    handles = {}
    for line in rows[:-1].split("\n"):
        handle, _, row = line.partition(" ")
        handles.setdefault(handle, []).append(row)
    if case in ("stack-password", "stack-authtok", "stack-message",
                "stack-token", "stack-first", "stack-reply", "stack-conversation"):
        ordered = "".join(f"{handle} {row}\n" for handle, events in EXPECTED[case].items()
                          for row in events)
        if rows != ordered:
            raise ValueError(f"{case}: unexpected conversation transcript")
        return match[2], handles
    if case == "stack-prompt":
        # Finish the second handle while the first awaits input.
        order = [line.partition(" ")[0] for line in rows[:-1].split("\n")]
        if handles != EXPECTED[case] or order != ["1"] * 4 + ["2"] * 17 + ["1"] * 3:
            raise ValueError(f"{case}: unexpected prompt transcript")
        return match[2], handles
    if case == "stack-user":
        # Transaction 10 must start and finish between deferral and resumption.
        order = [line.partition(" ")[0] for line in rows.splitlines()]
        pair = [handle for handle in order if handle in ("6", "10")]
        if handles != EXPECTED[case] or pair != ["6"] * 2 + ["10"] * 4 + ["6"] * 4:
            raise ValueError(f"{case}: unexpected username acquisition transcript")
        return match[2], handles
    if case == "stack-env":
        if handles != EXPECTED[case]:
            raise ValueError(f"{case}: unexpected environment transcript")
        return match[2], handles
    if case == "stack-data":
        # Both concurrent handles must end before the independent transaction.
        final = "".join(f"3 {row}\n" for row in EXPECTED[case]["3"])
        if handles != EXPECTED[case] or not rows.endswith(final):
            raise ValueError(f"{case}: unexpected module data transcript")
        return match[2], handles
    expected = {"1": EXPECTED[case] + ["prompts 0"]}
    if case == "stack-parallel":
        expected["2"] = [*operation("acct_mgmt", user=3), *operation("acct_mgmt", 0x8000, 6, user=3),
                         "prompts 0"]
    if handles != expected:
        raise ValueError(f"{case}: unexpected stack transcript")
    return match[2], handles
