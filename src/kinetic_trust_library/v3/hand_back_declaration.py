"""Keep installed hand-back policies within the deployment's declaration.

Hand-back section 7 places the reissue minimum, escalation cap, window, ledger
owner, acknowledgment ceiling, default endpoint, recipients and decision-review
schedule in the deployment profile. An implementation that claims the capability
must declare them, so installing a policy without that complete section fails,
even when the policy itself does not use the missing part. A policy may be
stricter than its declaration, never looser. The declared ledger retention is
not compared here: the specification does not say whether it is a floor or a
limit.
"""
from fractions import Fraction

from kinetic_trust_library.errors import ValidationError
from .deployment_declaration import validate_hand_back_declaration


def check_declared_hand_back(deployment, *, classes=None, window_seconds=None, ledger_owner=None,
                             default_endpoint=None, decision_review=None):
    """Require the complete declaration, then compare the settings this policy selects.

    ``classes`` maps each consequence class to any of ``minimum_reissue_seconds``,
    ``ack_sla_seconds`` and ``escalation_cap``.
    """
    validate_hand_back_declaration(deployment)
    declared = deployment["hand_back"]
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
    if decision_review is not None:
        terms, rate = declared["decision_review"], decision_review["sampling_rate"]
        if (Fraction(rate["numerator"], rate["denominator"]) < Fraction(str(terms["sampling_rate"]))
                or not set(terms["triggers"]) <= set(decision_review["outcome_triggers"])
                or decision_review["uniform_approval_threshold"] > terms["uniform_approval_threshold"]):
            raise ValidationError("decision review is looser than the declared hand-back schedule")


def check_declared_capacity_binding(deployment, recipient, binding):
    """Capacity evidence must come from the source declared for this recipient.

    A bootstrap refusal may go to an endpoint that is not a listed recipient. The
    profile then names no binding for it, so there is nothing to compare.
    """
    declared = {item["capacity_binding"] for item in deployment["hand_back"]["recipients"]
                if item["recipient"] == recipient}
    if declared and binding not in declared:
        raise ValidationError("capacity binding differs from the one declared for this recipient")


def recipient_is_declared(deployment, recipient):
    return any(item["recipient"] == recipient for item in deployment["hand_back"]["recipients"])
