"""Learning profile configuration — stage 2 of disegno-apprendimento.

A profile exposes the three levers of LearningDB._calculate_weight as
configuration so the same machinery serves two workflows:

    * BOUNTY_PROFILE (default — one-shot targets, fast turnover)
        Shares evidence liberally across targets, forgets quickly.
        Matches the historical hard-coded constants (1.0 / 0.3 / 0.03).

    * CLIENT_PROFILE (recurrent pentest on the same scope)
        Keeps long memory on the same target, discounts cross-target
        observations heavily. Half-life ≈ 230 days.

A profile is also the scoping identity: the `label` is a user-facing name
(the "engagement") that is NEVER mixed into prior_keys or target hashes,
and so cannot leak the client's identity into the prior database. Only
the numerical parameters influence the math.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class ProfileConfig:
    """Numeric knobs for LearningDB._calculate_weight.

    name:
        Short identifier ('bounty', 'client', or a custom name). Used for
        logging and profile selection; never mixed into prior keys.

    target_similarity_self:
        Weight applied to observations from the same target_hash.
        Conventionally 1.0 and effectively never changed.

    target_similarity_other:
        Weight applied to observations from a different target_hash.
        Higher value = more cross-target sharing (useful for bug-bounty
        hunters probing one-shot programs). Lower value = stricter
        isolation (useful for recurrent client engagements where "what
        changed on THIS target since last scan" is the question).

    decay_lambda:
        Exponential time-decay rate in exp(-λ * age_days).
        0.03  → half-life ≈ 23 days   (bounty default)
        0.003 → half-life ≈ 230 days  (client default, long memory)

    Invariants:
        * 0.0 <= target_similarity_other <= target_similarity_self <= 1.0
        * decay_lambda > 0 (0 would make the DB immortal)
    """
    name: str
    target_similarity_self: float = 1.0
    target_similarity_other: float = 0.3
    decay_lambda: float = 0.03

    def __post_init__(self):
        if not (0.0 <= self.target_similarity_other
                <= self.target_similarity_self <= 1.0):
            raise ValueError(
                f"target_similarity constraints violated in profile {self.name!r}: "
                f"other={self.target_similarity_other}, "
                f"self={self.target_similarity_self}"
            )
        if self.decay_lambda <= 0:
            raise ValueError(
                f"decay_lambda must be > 0 in profile {self.name!r}, "
                f"got {self.decay_lambda}"
            )


# Historical defaults (bounty hunter on one-shot targets).
BOUNTY_PROFILE = ProfileConfig(
    name='bounty',
    target_similarity_self=1.0,
    target_similarity_other=0.3,
    decay_lambda=0.03,          # half-life ≈ 23 days
)

# Recurrent client engagement on a stable scope.
CLIENT_PROFILE = ProfileConfig(
    name='client',
    target_similarity_self=1.0,
    target_similarity_other=0.1,  # cross-target obs count 3x less
    decay_lambda=0.003,            # half-life ≈ 230 days
)

# Registry for by-name lookup from CLI or config files.
PROFILES = {
    'bounty': BOUNTY_PROFILE,
    'client': CLIENT_PROFILE,
}

# The default must preserve the pre-stage-2 behaviour of LearningDB:
# tests and existing scans use the bounty profile unless the user asks
# for something else. Never change this reference without a migration.
DEFAULT_PROFILE = BOUNTY_PROFILE


def get_profile(name_or_profile) -> ProfileConfig:
    """Resolve a profile from either a name or a ProfileConfig instance.

    Lets callers accept either form uniformly:

        get_profile('client')        -> CLIENT_PROFILE
        get_profile(CLIENT_PROFILE)  -> CLIENT_PROFILE
        get_profile(None)            -> DEFAULT_PROFILE

    Raises KeyError for an unknown name.
    """
    if name_or_profile is None:
        return DEFAULT_PROFILE
    if isinstance(name_or_profile, ProfileConfig):
        return name_or_profile
    return PROFILES[name_or_profile]
