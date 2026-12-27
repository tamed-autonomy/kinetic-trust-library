"""The hand_back section that every fixture deployment with hand-back policies declares."""
TERMS = dict(reissue_min_seconds=10, escalation_cap=2, window_seconds=100, ack_sla_seconds=60)
DECLARED = dict(
    default_endpoint="channel:default",
    recipients=[dict(recipient="channel:delegator", capacity_binding="capacity:declared")],
    classes={name: dict(TERMS) for name in ("logistics", "coordination", "relational")},
    decision_review=dict(sampling_rate=0.5, triggers=["harm"], uniform_approval_threshold=3),
    ledger=dict(owner="authority:ledger", retention_days=30),
)
