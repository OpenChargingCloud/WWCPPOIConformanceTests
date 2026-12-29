# Working on WWCPPOIConformanceTests

One set of golden vectors for WWCP POI 3, and two harnesses holding two implementations to it: WWCP_POI3 (C#,
`libs/WWCP_POI`) and WWCP_POI.TS (TypeScript, `libs/WWCP_POI.TS`). These are the working rules in short. What each vector
file, frozen run and generator module holds is in [`CLAUDE.md`](CLAUDE.md), and so are the expected test counts: read its
part on a vector file before changing that file.

## Where a change belongs

- This repository holds vectors, harnesses and analysis only. The specification is `libs/WWCP_POI/SPECIFICATION.md`; it and
  the implementations are submodules with repositories of their own. Do not change them from here.
- When the two implementations disagree, or one disagrees with the specification, do not decide which is right. Record it in
  `docs/implementation-deviations.md`, mark the vectors, and leave the decision to the maintainer.
- Pin a submodule only to a commit its own remote has. A new pin may change what the generator quotes from its sources: run it.

## Setup

- .NET 11 SDK, Node.js >= 24.11 (what WWCP_POI.TS needs).
- `git submodule update --init --recursive`
- `npm --prefix Tests/WWCPPOIConformance_Tests.TS ci`
- `npm --prefix libs/WWCP_POI.TS ci` (the TypeScript harness imports the implementation from source)

## Vectors

- `test-vectors/poi-*.json` and `test-vectors/chargy` are generated. Edit `tools/vectors/*.mjs` (helpers in `tools/lib`), then
  run `node tools/generate-test-vectors.mjs`. Never edit them by hand.
- `test-vectors/runs` is frozen: its keys are gone, so nothing in it can be signed again. Its exact bytes matter, line endings
  included.
- Give a new vector a fresh `id` and never reuse one. Both harnesses must run it; use `requires` or `notApplicable` only
  deliberately.
- A vector enters when both implementations agree on it, or carries the `knownDeviations` of the one that does not. A known
  deviation is pinned: its fix turns the harness red. Then remove it from `DEVIATIONS` in `tools/lib/config.mjs`, regenerate,
  and update the document.
- A refusal needs a `control` that is accepted, differs in the one place the vector is about, and a `reason`. Look at what
  both implementations say (`POI_REASON_DUMP=<file>` writes every refusal): refused for another reason, it proves nothing.
- Cover the exact boundary and the first value beyond it.
- Take expected values from the specification or calculate them independently in the generator. Never copy them from the
  output of an implementation.

## Checks

Run all of them before a commit, and report what was left out:

- `node tools/generate-test-vectors.mjs --check`
- `npm --prefix Tests/WWCPPOIConformance_Tests.TS run typecheck` (vitest does not check types, CI does)
- `npm --prefix Tests/WWCPPOIConformance_Tests.TS test`
- `dotnet test WWCPPOIConformanceTests.slnx`

WWCP_POI.TS vendors the vectors. After a change of them its copy is red in the C# suite until that repository has mirrored
them and is pinned again: expected in between, never to be pushed. Do not skip or loosen the test. Skipped tests are counted
in `CLAUDE.md` and `README.md`; a new skip needs a reason, and changed counts an update of both and of
`docs/implementation-deviations.md`.

## Public repository

- Never commit private keys, tokens, or the schema files of ISO 15118. Keys the generator signs with come from the published
  seeds of the specification or from seeds of its own.
- Read `git status --short` before editing and stage files by name. Leave changes you did not make alone.
- Commit and push only when asked. Never force a push, nor rewrite pushed commits.
