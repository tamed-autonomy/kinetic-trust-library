# Kinetic Trust Library

An informative Python library for the
[Kinetic Trust Protocol (KTP)](https://github.com/nmcitra/ktp-rfc) v3.0.0. It
checks, calculates and signs the protocol's own values: identity roots and
standing, environmental risk, action demand, Trust Proofs, the kinetic envelope
and the evidence around one decision.

The current build is the prerelease `3.0.0.dev0`. It is pinned to KTP `v3.0.0`
at commit `34408d4a77834fa32fec87c9dc5ce484b06401ba`, and the interface can
still change before 3.0.0. The 2.1 interface is gone: there is no conversion and
no fallback. Its last release is the
[`v2.1.0` tag](https://github.com/tamed-autonomy/kinetic-trust-library/tree/v2.1.0).

This library is an independent implementation. It is not an official KTP SDK, a
complete KTP deployment, an enforcement point or a certification. NMCITRA does
not certify, maintain or endorse it.

## Library, Service or your own code

[Kinetic Trust Service](https://github.com/tamed-autonomy/kinetic-trust-service)
is an optional Python package of synchronous helpers built on this library.
Despite its name, it is not a server or a daemon.

| You need | Use |
|---|---|
| To check, calculate or sign KTP values | Library |
| Help with joining an installed policy to one request, in the right order | Library and Service |
| Networking, storage, retries, sensors, key handling, human workflows, carrying out an action or stopping it | Your own code around them. Neither package supplies this. |

Start with Library. Add Service when it removes code that you would otherwise
write. Service never changes what a KTP result means.

## Install

The library is tested on CPython 3.11 through 3.15. The base package has no
dependencies. The `v3-proofs` extra adds the packages that signatures, canonical
JSON and the bundled schemas need. Almost every use needs it:

```console
python3 -m venv .venv
.venv/bin/python -m pip install 'kinetic-trust-library[v3-proofs]'
```

Until a 3.0.0 build is on the
[PyPI project page](https://pypi.org/project/kinetic-trust-library/), install
from the root of a source checkout instead, with `'.[v3-proofs]'` in place of the
package name. On Windows the interpreter is `.\.venv\Scripts\python.exe`.

## How it works

You install your policy once. After that, each request goes through checkers that
hold that policy, so a request can never choose its own rules.

```text
your sources: registries, sensors, keys, histories
        |  each returns an Authenticated... value
        v
installed checkers: root, standing, environment, Soul, demand, ...
        |
        v
Core and envelope  ->  Trust Proof issuer and verifier
        |
        v
InstalledNativeEvaluationVerifier  ->  a result with one reason code
        |
        v
your code decides whether to act, acts, and records what happened
```

- **An `Installed...` class** takes your canonical deployment declaration, its own
  profile and your sources. It keeps immutable copies of the policy bytes.
- **An `Authenticated...` value** is what your source returns after it has checked
  where the facts came from. Wrapping a value that a requester supplied does not
  make it authentic.
- **A result** says what was found. Every `action_permitted` is `False`, because a
  library result never gives permission by itself.

Missing, stale or unreadable input never turns into permission. If a source is
down, the check reports that it could not decide.

The library does no networking, reads no environment variables or clocks, starts
no threads and never retries. You pass in the time of each evaluation.

## Use it

Import everything from `kinetic_trust_library`, or from
`kinetic_trust_library.v3.api`, which holds the same names:

```python
from kinetic_trust_library import (
    KTP_SPEC_TAG, NativeEnvelopeThresholds, project_comparable_envelope,
)

assert KTP_SPEC_TAG == "v3.0.0"
result = project_comparable_envelope(
    demand="30", decision_capacity="50", capacity_known=True,
    thresholds=NativeEnvelopeThresholds("0", "0.15", "0.33", "0.5"),
)
print(result.margin, result.supervision)   # 0.4 metacognitive
```

A module below `kinetic_trust_library.v3` can still change, so import from one
only where the guides name it.

- [Sample program](examples/evaluate_one_action.py): a complete evaluator for one
  software action, with modeled sources. Start here to see what you must supply.
- [Usage guide](docs/native-v3-usage.md): what to install, what each source must
  supply, and how to move from 2.1.
- [Evaluation guide](docs/native-v3-evaluation.md): how one request is evaluated,
  gate by gate.
- [Contract table](docs/traceability/library-contracts.md): which part of the RFC
  each group of names implements, with its tests and limits.

### Errors

| Error | Meaning |
|---|---|
| `ValidationError` | A value, declaration or source answer is not acceptable. |
| `ProofFormatError` | A signed token is not well formed. |
| `KTPError` | The base class of both. |

A check that runs to the end returns a result with a reason code and does not
raise. Sources can raise the `...Unavailable` and `...Failure` types of the same
interface to say that they have no answer.

## Who does what

| Owner | Responsibility |
|---|---|
| Library | What the RFC says about a value: evidence, standing, risk, demand, proofs, the envelope and the records of a decision. |
| Service | The order of calls between an installed policy and one request. |
| Your application | Configuration, credentials, authentic and complete sources, sensors, key life cycle, storage and retention, transport, retries, human workflows, carrying out actions and stopping them. |

You also set the limits on what comes in: request size, nesting depth, number of
items, concurrency and deadlines. The library bounds some of its own inputs, but
that does not replace your limits.

## Conformance

KTP's Basic, Standard and Full levels describe a whole deployment, never a
library. Under
[Component Conformance Profiles](https://github.com/nmcitra/ktp-rfc/blob/v3.0.0/specifications/component-conformance.md)
a library must not use those labels for itself, and this one makes no component
claim yet. The
[suite inventory](docs/traceability/ktp-v3-suite-inventory.md) lists every
official test file, which of its cases run here, and what still needs a real
deployment. A passing case is evidence about that case only.

Outside this library: a running Oracle or Oracle mesh, the emergency profile, a
flight recorder, key storage, live transports, and proof that an action happened
or was stopped.

## Check a source checkout

```console
.venv/bin/python -m pip install '.[v3-proofs]'
PYTHONPATH=src .venv/bin/python tools/check_json_members.py
PYTHONPATH=src .venv/bin/python tools/run_required_tests.py \
  --start-dir tests/unit --top-level-dir .
```

A skipped test counts as a failure.

## Contributing and security

Read [CONTRIBUTING.md](CONTRIBUTING.md) before you propose a change.
Participation is governed by the [Contributor Covenant](CODE_OF_CONDUCT.md).
Report a suspected vulnerability privately, as [SECURITY.md](SECURITY.md)
describes. A question that would change KTP itself belongs in the
[official KTP discussions](https://github.com/nmcitra/ktp-rfc/discussions).

- [Release procedure](docs/releasing.md)
- [Project terminology](CONTEXT.md)
