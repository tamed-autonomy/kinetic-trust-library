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
| `fixed` | This one value | `value`, any JSON that a request can hold |
| `choice` | Exactly one of these values | `values`, 1 to 256 of them, no two alike |
| `integer` | A whole number from `minimum` to `maximum`, both included | Two whole numbers between -(2^53 - 1) and 2^53 - 1, the minimum not above the maximum |
| `text` | A text with `min_length` to `max_length` characters, all of them declared | Lengths from 0 to 65,536, the shortest not above the longest, and `characters`, 1 to 256 entries |

An entry of `characters` is one character, or a first and a last one with a hyphen
between them, such as `a-z`. The hyphen alone is just a hyphen. The last one has a
higher code point than the first, so `a-a` and `z-a` are refused. Entries may overlap.

There are 1 to 64 parameters. A name has 1 to 128 characters. The object is installed
in its canonical form (JCS, RFC 8785), which has at most 256 KiB. Other spellings are
refused, also the one above, which has line breaks for the reader. The limits of every
signed object count here too: no name twice in an object, no whole number beyond
2^53 - 1, also not as `1e300`, and at most 32 objects and lists inside of each other,
the outer three of the range included.

A request has a limit of its own, 65,536 bytes for all of it. So a text of the greatest
length that can be declared never arrives.

## When parameters are inside

1. They are an object with exactly the declared names. If one is missing, or there is
   one more, they are outside. No parameter is optional, and nothing is filled in.
2. Each value is inside the range of its name. The ranges do not depend on each other.
3. Values are compared as JCS writes them. So `5`, `5.0` and `5e0` are the same number,
   but `"5"` and `true` are none, and `5.5` is not a whole one.
4. A text is compared character by character, by Unicode code points. Nothing is
   normalized, trimmed or folded. An `é` that is written as two code points is not the
   `é` of one, and a Cyrillic `а` is not a Latin `a`.

**Some characters can never be declared**, because a person who signs would not see
them. A character can be declared if

- its general category in Unicode 3.2.0 is a letter (L), a number (N), punctuation (P)
  or a symbol (S), or it is the line feed U+000A or the space U+0020, and
- it is none of these ten: U+00AD, U+115F, U+1160, U+1885, U+1886, U+2800, U+3164,
  U+FFA0, U+FFFC and U+1D159.

This holds for every character of a declaration: in names, in the values of `fixed` and
`choice`, and in `characters`, where all from the first to the last one count. So other
spaces, control and format characters, marks that combine with the letter before them,
private characters, and those without a meaning in Unicode 3.2 are refused. Every
supported Python has the tables of that version, so all of them give the same answer. The
price is that a script or symbol that came later, or one that needs such marks, cannot
be declared.

**Characters that look alike can be declared**, such as a Latin `a` and a Cyrillic `а`, or
`;` and the Greek question mark. They stay different when values are compared. A script
that is written from right to left can be shown in another order than it is stored. Who
signs a range with characters beyond ASCII has to look at their code points.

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
  profile, and none is installed twice. The profile is bound to the deployment, so
  nobody can add a range on the way.
- **At each evaluation**, if the profile names an installed range for the operation, the
  parameters of the actual invocation have to be inside it, and the scope of the
  request has to have its digest. If the profile names a digest that is no installed
  range, only the exact match remains. That fails for the digest of a range.

## What it asks of people

**A signature on a range says that the whole range was tested.** Library cannot see
whether that is so. The assessment specification has to say how it was done. At
least these belong to it:

- both ends of each number, and each choice,
- the shortest text, the longest one that fits into a request, and each group of
  characters,
- the combinations in which one parameter changes what another one does,
- what the text can do to whatever reads it later, such as a program or a person.

Declare as little as the work needs. If one value inside of a range turns out to be bad,
the whole range is. A narrower one needs another profile and another test.

Demand and Soul are asked about the exact parameters each time. A classifier or a Soul
source that does not look at them gives one answer for the whole range, and that has to
be right for the worst that is inside.

## Where the exact parameters are still bound

The enforcer makes the object of `request-binding-v1` from the actual invocation, and
Library checks the parameters in it against the range. The replay protection, the
demand, the Soul answer, the signed Decision Geometry and, from Level 2 on, the
threshold signatures are all about these exact parameters.

**The signed readiness decision is not.** Its request names the range and not the values.
So a decision that was signed for one set of parameters also fits another one inside
of the range, if the request ID, the proof and the rest are the same. That permits
nothing more, because every other check still looks at the actual parameters, and a
request ID counts once. But the decision does not show which parameters it was for, and
neither does the transaction record, which carries it. Whoever needs to know that later
has to keep the canonical request or the signed Decision Geometry.

## What is our reading of the RFC

KTP does not say how a range is written down. These three sentences of it are about exact
parameters, and here is how this rule reads them:

- *`parameters_digest` binds the actual parameters, and the scopes of a request, a test
  and a profile are equal.* Both can hold for a range only if the digest names the range
  in which the actual parameters were found.
- *The exact fields must not be interpreted as wildcards, and nobody may infer that a
  test covers more parameters* (`operational-readiness.md`). The digest of a range is no
  wildcard, and nothing is inferred from it: it names boundaries that were declared,
  tested and signed, and every request is checked against them.
- *A readiness decision must not choose other parameters than the request*
  (`request-binding.md`). With a range it chooses none. It says that the parameters of
  this request were inside.

Whoever cannot accept this reading installs no range. If a later version of KTP has a
form for ranges, that form replaces this one.
