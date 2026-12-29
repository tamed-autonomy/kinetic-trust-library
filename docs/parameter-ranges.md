# One readiness test for a range of parameters

**Status: a rule of this package, version `parameter-range-v1`. It is no part of KTP.**

KTP v3.0.0 `operational-readiness.md` matches a readiness test and a request exactly.
Whoever wants more has to "separately specify, review, and test a restrictive matcher
and its declared boundaries". This page is that specification, and
`tests/unit/core/test_v3_parameter_range.py` tests it. Whoever does not declare a range
gets the exact match, as before.

## What it changes

Normally a test counts for one set of parameters. A report with another text needs
another test. With a range, one test counts for every set of parameters that lies
inside boundaries which were declared before the test.

**Only the parameters can have a range.** The agent, its software, the zone, the
resource, the environment, the profiles and the operation still have to match exactly.
The eligibility of a human, which has parameters in its scope too, also stays exact.

## The declaration

A range is one JSON object with exactly two members:

```json
{
  "version": "parameter-range-v1",
  "parameters": {
    "format": {"kind": "fixed", "value": "plain"},
    "level": {"kind": "choice", "values": ["info", "warning"]},
    "page": {"kind": "integer", "minimum": 1, "maximum": 500},
    "text": {
      "kind": "text",
      "min_length": 1,
      "max_length": 2000,
      "characters": ["A-Z", "a-z", "0-9", " ", ".", ",", "-", "\n"]
    }
  }
}
```

| Kind | Inside is | Declared with |
|---|---|---|
| `fixed` | This one value | `value`, any JSON |
| `choice` | Exactly one of these values | `values`, 1 to 256 of them, no two alike |
| `integer` | A whole number from `minimum` to `maximum`, both included | Two whole numbers between -(2^53 - 1) and 2^53 - 1 |
| `text` | A text with `min_length` to `max_length` characters, all of them declared | Lengths from 0 to 65,536, and `characters`, 1 to 256 entries |

An entry of `characters` is one character, or a first and a last one with a hyphen
between them, such as `a-z`. The hyphen alone is just a hyphen.

There are 1 to 64 parameters. A name has 1 to 128 characters. The whole object has at
most 256 KiB in its canonical form (JCS, RFC 8785).

## When parameters are inside

1. They are an object with exactly the declared names. If one is missing, or there is
   one more, they are outside. No parameter is optional, and nothing is filled in.
2. Each value is inside the range of its name. The ranges do not depend on each other.
3. Values are compared as JCS writes them. So `5`, `5.0` and `5e0` are the same number,
   but `"5"` and `true` are none, and `5.5` is not a whole one.
4. A text is compared character by character, by Unicode code points. Nothing is
   normalized, trimmed or folded. An `é` that is written as two code points is not the
   `é` of one, and a Cyrillic `а` is not a Latin `a`.

**Some characters can never be declared**, because a person who reads the text cannot
see them, or takes them for others: control characters except the line feed, every
space except U+0020, marks that combine with the letter before them, and characters
that are invisible, only format the text, or have no assigned meaning. What a character is
follows from Unicode 3.2, which every supported Python has. So all of them give the
same answer, but a script or symbol that came later cannot be declared. Ten more are
excluded by name: U+00AD, U+115F, U+1160, U+1885, U+1886, U+2800, U+3164, U+FFA0, U+FFFC
and U+1D159.

A declaration that breaks any of these rules is refused as a whole when it is
installed. That also holds for an unknown kind, an unknown member and an unknown
version. There are no patterns, no nested ranges and no relations such as "at most as
large as".

## How it is signed

The digest of a range takes the place of `parameters_digest` in the scope of the
readiness profile, of the test and of the request:

```text
SHA-256("kinetic-trust-library/parameter-range-v1" || 0x00 || JCS(range))
```

Level 3 uses SHA-384. **So the assessor signs the range itself**, and a wider one has
another digest and needs another test. The text in front makes sure that no parameters
can have the digest of a range.

Library checks this in two places:

- **When it is installed**, each range has to be named by an operation of the readiness
  profile. The profile is bound to the deployment, so nobody can add a range on the way.
- **At each evaluation**, if the profile names an installed range for the operation, the
  parameters of the actual invocation have to be inside it, and the scope of the
  request has to have its digest. If the profile names a digest that is no installed
  range, only the exact match remains. That fails for the digest of a range.

## What it asks of people

**A signature on a range says that the whole range was tested.** Library cannot see
whether that is so. The assessment specification has to say how it was done. At
least these belong to it:

- both ends of each number, and each choice,
- the shortest and the longest text, and each group of characters,
- the combinations in which one parameter changes what another one does,
- what the text can do to whatever reads it later, such as a program or a person.

Declare as little as the work needs. An operation has one demand and one Soul answer
for the whole range, so both have to be right for the worst that is inside it.

## Where the exact parameters are still bound

With a range, the readiness request names the boundaries and not the values. The values
stay bound by `request-binding-v1`: the enforcer makes that object from the actual
invocation, and Library checks the parameters in it against the range. The replay
protection, the Decision Geometry and the record are all about these exact parameters.

**One point is our reading of the RFC.** It says that `parameters_digest` has to bind
"the actual" parameters, and that a request, a test and a profile have equal scopes.
Both can hold for a range only if the digest names the range in which the actual
parameters were found. The RFC does not say so. If a later version of KTP has a form
for ranges, that form replaces this one.
