
from secureclaw.core import Principal, Policy
from secureclaw.supervisor import (
    Action,
    WorkflowBaseline,
    Supervisor,
)

# 1. Create an example authenticated agent.
DIGEST = "a" * 64

principal = Principal(
    "agent",
    "model",
    DIGEST,
    9999999999,
)

# 2. Configure independent permissions.
policy = Policy({
    "agents": {
        "agent": {
            "model_id": "model",
            "model_digest": DIGEST,
            "capabilities": {
                "filesystem.read": ["/safe"],
                "network.connect": ["https://allowed.test"]
            }
        }
    }
})

# 3. Define the approved workflow.
baseline = WorkflowBaseline({
    "workflows": {
        "inspect": {
            "tenant": "acme",
            "steps": [
                {
                    "action": "filesystem.read",
                    "resource": "/safe"
                }
            ],
            "forbidden_argument_keys": ["shell"]
        }
    }
})

# 4. Create both supervisor modes.
enforce = Supervisor(policy, baseline, mode="enforce")
shadow = Supervisor(policy, baseline, mode="shadow")


def test(name, supervisor, action):
    decision = supervisor.review(
        principal,
        "inspect",
        [],
        action
    )

    print(f"\n{name}")
    print("-" * 45)
    print("Allowed:", decision.allowed)
    print("Mode:", decision.mode)
    print("Reason:", decision.reason)
    print("Risk:", decision.risk)
    print("Evidence:", decision.evidence)


# 5. Test approved workflow.
test(
    "TEST 1: Approved file access",
    enforce,
    Action("filesystem.read", "/safe", {}, "acme")
)

# 6. Test unexpected transition.
network_action = Action(
    "network.connect",
    "https://allowed.test",
    {},
    "acme"
)

test(
    "TEST 2: Unexpected network access - ENFORCE",
    enforce,
    network_action
)

test(
    "TEST 3: Unexpected network access - SHADOW",
    shadow,
    network_action
)

# 7. Test independent policy denial.
test(
    "TEST 4: Unauthorized shell access - SHADOW",
    shadow,
    Action("shell.exec", "/bin/sh", {}, "acme")
)

# 8. Test forbidden argument.
test(
    "TEST 5: Forbidden argument - ENFORCE",
    enforce,
    Action("filesystem.read", "/safe", {"shell": "bad"}, "acme")
)

# 9. Test tenant mismatch.
test(
    "TEST 6: Tenant mismatch - ENFORCE",
    enforce,
    Action("filesystem.read", "/safe", {}, "other")
)

print("\nSUPERVISOR DEMONSTRATION COMPLETED")
