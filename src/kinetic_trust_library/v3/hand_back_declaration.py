"""Keep installed hand-back policies within the deployment's declaration.

Hand-back section 7 places the reissue minimum, escalation cap, window, ledger
owner, acknowledgment ceiling, default endpoint and recipients in the deployment
profile. A policy may be stricter than its declaration, never looser. The
declared ledger retention is not compared here: the specification does not say
whether it is a floor or a limit.
"""
from kinetic_trust_library.errors import ValidationError


def check_declared_hand_back(deployment, *, classes=None, window_seconds=None, ledger_owner=None,
                             default_endpoint=None):
    """Compare only the settings this policy selects; an absent section declares none.

    ``classes`` maps each consequence class to any of ``minimum_reissue_seconds``,
    ``ack_sla_seconds`` and ``escalation_cap``.
    """
    declared = deployment.get("hand_back")
    if declared is None:
        return
    for kind, selected in (classes or {}).items():
        terms = declared["classes"][kind.lower()]
        if (selected.get("minimum_reissue_seconds", terms["reissue_min_seconds"]) < terms["reissue_min_seconds"]
                or selected.get("ack_sla_seconds", 0) > terms["ack_sla_seconds"]
                or selected.get("escalation_cap", 0) > terms["escalation_cap"]):
            raise ValidationError(f"{kind} policy is looser than the declared hand-back class")
    if window_seconds is not None and window_seconds < max(c["window_seconds"] for c in declared["classes"].values()):
        raise ValidationError("hysteresis window is shorter than the declared hand-back window")
    if ledger_owner is not None and ledger_owner != declared["ledger"]["owner"]:
        raise ValidationError("ledger owner differs from the declared hand-back ledger")
    if default_endpoint is not None and default_endpoint != declared["default_endpoint"]:
        raise ValidationError("default endpoint differs from the declared hand-back endpoint")


def check_declared_capacity_binding(deployment, recipient, binding):
    """Capacity evidence must come from the source declared for this recipient.

    A bootstrap refusal may go to an endpoint that is not a listed recipient. The
    profile then names no binding for it, so there is nothing to compare.
    """
    recipients = deployment.get("hand_back", {}).get("recipients", ())
    declared = {item["capacity_binding"] for item in recipients if item["recipient"] == recipient}
    if declared and binding not in declared:
        raise ValidationError("capacity binding differs from the one declared for this recipient")


def recipient_is_declared(deployment, recipient):
    declared = deployment.get("hand_back")
    return declared is None or any(item["recipient"] == recipient for item in declared["recipients"])
