# WWCP POI Conformance Tests

[![CI](https://github.com/OpenChargingCloud/WWCPPOIConformanceTests/actions/workflows/ci.yml/badge.svg)](https://github.com/OpenChargingCloud/WWCPPOIConformanceTests/actions/workflows/ci.yml)
[![Nightly](https://github.com/OpenChargingCloud/WWCPPOIConformanceTests/actions/workflows/nightly.yml/badge.svg)](https://github.com/OpenChargingCloud/WWCPPOIConformanceTests/actions/workflows/nightly.yml)

Conformance test suite for **[WWCP POI 3](https://github.com/OpenChargingCloud/WWCP_POI)** - authentic POI data of
roaming networks: versions and their ETags, commits, checkpoints, station proofs, attestations, key statements, trust
anchors and price statements - held to one set of **golden test vectors** by two independent implementations:

 * **[WWCP_POI](https://github.com/OpenChargingCloud/WWCP_POI)** (`WWCP_POI3`, C#/.NET), the reference implementation
   and home of the specification (`SPECIFICATION.md`), and
 * **[WWCP_POI.TS](https://github.com/OpenChargingCloud/WWCP_POI.TS)** (`@open-charging-cloud/wwcp-poi`,
   TypeScript), the verifier an EV driver's app uses.

WWCP_POI.TS calculates "byte for byte as the C# implementation calculates it". Until now that rested on one direction:
the C# examples published, the TypeScript port checked. Here both run the very same vectors - the examples of the
specification, signed trust scenarios, a frozen run of the C# examples, documents that must be refused, and histories
the generator signs itself, change set by change set - so that where they agree is shown, and where they differ is
written down and pinned.

## Status

Both harnesses run every vector against the pinned submodules (WWCP_POI `1083bac`, WWCP_POI.TS `c2d89f3`, Hermod
`a8222d4e`, TOTP.NET `e19a7f1`, Styx `60fc2215`, COSE.NET `a2f36c9`, DCC.NET `ea7deab`, MetrologicalCBOR.NET
`82cc7c1`). Of the 112 deviations found, 1 is open, D112, in WWCP_POI.TS
(`docs/implementation-deviations.md`), and every refusal is refused for the reason it names, as each
implementation words it:

| | Vectors | Passed | Skipped |
|---|---|---|---|
| C# harness (NUnit), WWCP_POI3 | 4383 | 4426 tests | none |
| TypeScript harness (vitest), WWCP_POI.TS | 4383 | 4382 tests | 11: 8 signing from the private seeds, which WWCP_POI.TS does not do; 3 not applicable, further signatures of the change set of a commit it holds (5.4), which a history WWCP_POI.TS keeps to verify does not take |

WWCP_POI.TS runs the same golden vectors in its own suite as well (`tests/conformance.test.ts`), from its vendored copy,
those of the verifier extensions since `242fb29`.

The two implementations agree on every vector both run. The six deviations the vectors found
first, where **WWCP_POI3 took what WWCP_POI.TS refuses**, are fixed in WWCP_POI (D1 and D2 in `2c90847`, D3 in `be07037`, D4 and
D5 in `6e469a0`, D6 in `65e658d`); D7, the other way round, where **WWCP_POI.TS took what WWCP_POI3 refuses**, in
WWCP_POI.TS `b9c786e`; D8, found by the histories the generator signs, the other way round as well, in WWCP_POI.TS
`e2b66b6`; D9, certificates WWCP_POI3 refuses to read, the other way round as well, in WWCP_POI.TS `1f0d9c7`. D10,
found by the vectors of the QI-Digital documents of example A14, WWCP_POI3's, in WWCP_POI `bbe8fb8`; D11, the
calibration certificate of a charging station compared with its own serial number, of both, in WWCP_POI in the same
commit and in WWCP_POI.TS `9153bc6`; D12, found by the vectors of EV Taler, a signing key of a party of a usage POI does
not know, WWCP_POI.TS's, in WWCP_POI.TS `37b34f2`. D13, a key written otherwise than POI writes it, WWCP_POI3's, in
WWCP_POI `a425530`. D14, a conformity assessment body WWCP_POI3 refuses to read, WWCP_POI.TS's, in WWCP_POI.TS
`4ff1fc2`. D15, a version written otherwise than the content holds it, WWCP_POI3's, in
WWCP_POI `3de830a` and `1de4dff`. D16, found by the vectors of the verifier extensions, a price statement naming a
charging tariff not as `{operatorId}*T{suffix}`, as SPECIFICATION.md says since WWCP_POI `89c5fa3`, WWCP_POI.TS's, in
WWCP_POI.TS `80afec7`. D17, a charging pool naming a time zone that is none of a region of the IANA time zone database,
which SPECIFICATION.md names since WWCP_POI `d1c41ca`, WWCP_POI.TS's, in WWCP_POI.TS `9cc620a`. D18, restrictions of a
tariff element naming a property their type does not define, WWCP_POI.TS's, in WWCP_POI.TS `ce88620`, with the
elements of a price status written as a charging tariff holds them (SPECIFICATION.md 12.1 since WWCP_POI `5a72313`).
D19, a key statement signed also by an identity key it does not name, which SPECIFICATION.md 8.6 passes over since
WWCP_POI `5219653`, WWCP_POI.TS's, in WWCP_POI.TS `a48513a`. D20, a certificate naming anybody in its `statedBy`
where SPECIFICATION.md 4.1 knows `roamingNetworkOperator` alone, WWCP_POI.TS's, in WWCP_POI.TS `2baa94b`.
Their vectors hold both implementations to it - see
**[docs/implementation-deviations.md](docs/implementation-deviations.md)**:

| | Deviation |
|---|---|
| D1 | ✅ The JSON reader for hashing takes what is no JSON (trailing commas, comments, `0x10`, a second value after the first …): fixed in WWCP_POI `2c90847` |
| D2 | ✅ A station proof may name another revision than its attestations: fixed in WWCP_POI `2c90847` |
| D3 | ✅ An attestation counts before it was signed: fixed in WWCP_POI `be07037` |
| D4 | ✅ An attestation of a subject counts for the whole proof: fixed in WWCP_POI `6e469a0` |
| D5 | ✅ The role of an attestation is not checked: fixed in WWCP_POI `6e469a0` |
| D6 | ✅ A proof's certificates and key statement may name another roaming network operator: fixed in WWCP_POI `65e658d` |
| D7 | ✅ WWCP_POI.TS: a certificate may name a hardware revision or firmware version twice, and so may the energy meters it was issued with: fixed in WWCP_POI.TS `b9c786e` |
| D8 | ✅ WWCP_POI.TS takes a change set signed, besides by its owner, by a key of a party not valid at its `createdAt`, which WWCP_POI3 refuses: fixed in WWCP_POI.TS `e2b66b6` |
| D9 | ✅ WWCP_POI.TS takes a certificate WWCP_POI3 refuses to read: for no model or for two, without a hardware revision, firmware version or release, a relative `documentURL`, an empty legislation, a `notAfter` before its `notBefore`, a release twice or both verified and compatible, energy meters of an energy meter model or one model twice (16 vectors `version-certificate-*`): fixed in WWCP_POI.TS `1f0d9c7` |
| D10 | ✅ WWCP_POI3 leaves out a text of a QI-Digital document in no language, or one that is no text, while reading it: the signature verifies, the text travels with the document unsigned; WWCP_POI.TS refuses it: fixed in WWCP_POI `bbe8fb8` |
| D11 | ✅ WWCP_POI.TS compares the calibration certificate of a charging station with its own serial number, and takes it for a station of another serial number, or of none, as WWCP_POI3 did before `bbe8fb8`: fixed in WWCP_POI.TS `9153bc6` |
| D12 | ✅ WWCP_POI.TS takes a version whose charging station operator names a signing key of a usage POI does not know, which WWCP_POI3 refuses: it read the keys of a party where it used them, not with the version: fixed in WWCP_POI.TS `37b34f2` |
| D13 | ✅ WWCP_POI3 takes a key written otherwise than POI writes it, and writes it again: a `notAfter` with an offset, of a date only or `null`, a COSE key in CBOR that is not deterministic - with an offset and in CBOR that is not deterministic against the `eTags` of the version as published; WWCP_POI.TS refuses them: fixed in WWCP_POI `a425530` |
| D14 | ✅ WWCP_POI.TS takes a conformity assessment body WWCP_POI3 refuses to read: a certificate under a legislation the body is not notified for, a `notifiedBodyNumber` not of four digits, a `notifiedFor` empty or given twice: fixed in WWCP_POI.TS `4ff1fc2` |
| D15 | ✅ WWCP_POI3 takes a version written otherwise than the content holds it, and writes it again: what the content orders out of its order, ordered texts untrimmed, a list given empty, a property `null`, an embedded object naming its JSON-LD context, a text in languages keyed otherwise, a timestamp with an offset, a property of a key or an EV Taler merchant POI does not read, a URL without its scheme (27 vectors `version-held-*`, 10 against the `eTags` of the version as published); WWCP_POI.TS refuses them since `5c534d4`: fixed in WWCP_POI `3de830a` and `1de4dff` |
| D16 | ✅ WWCP_POI.TS takes a price statement naming a charging tariff not as `{operatorId}*T{suffix}` (`DE*POI*FOREIGN` of `foreign-tariff.chargy`), which WWCP_POI3 refuses as it reads it; in a version both refuse it since WWCP_POI.TS `813e1d7`: fixed in WWCP_POI.TS `80afec7` |
| D17 | ✅ WWCP_POI.TS takes a charging pool or template naming a time zone that is none of a region of the IANA time zone database as it writes it (`CET`, `UTC`, `W. Europe Standard Time`, `europe/berlin` …), or one the platform does not know, which WWCP_POI3 refuses as SPECIFICATION.md 9.4 says since WWCP_POI `d1c41ca` (10 vectors `version-time-zone-*`): fixed in WWCP_POI.TS `9cc620a` |
| D18 | ✅ WWCP_POI.TS takes a version whose restrictions of a tariff element name a property their type does not define (`maxStateOfCharge`), which WWCP_POI3 refuses as SPECIFICATION.md 2 says (`version-held-restriction-unknown`): fixed in WWCP_POI.TS `ce88620` |
| D19 | ✅ WWCP_POI.TS refuses a key statement that carries, next to the signatures of its quorum, one of an identity key neither it nor the verifier names, which SPECIFICATION.md 8.6 passes over since WWCP_POI `5219653` (`chain-signer-not-named-alone`, `trust-statement-signer-not-named`): fixed in WWCP_POI.TS `a48513a` |
| D20 | ✅ WWCP_POI.TS takes a certificate naming anybody in its `statedBy`, where SPECIFICATION.md 4.1 knows `roamingNetworkOperator` alone (`version-certificate-stated-by-*`, `rno-states-certificate-stated-by-the-body`): fixed in WWCP_POI.TS `2baa94b` |
| D21 | ✅ An evidence record that no trusted party signed is taken, where neither the operator's quorum nor a witness is required: WWCP_POI3 refuses it: **fixed** in WWCP_POI.TS `8eb3170` (WWCP_POI.TS) |
| D22 | ✅ Below an ancestor proven absent, the rest of the query is not checked: an unknown target child array is taken: **fixed** in WWCP_POI.TS `8eb3170` (WWCP_POI.TS) |
| D23 | ✅ An RNO signature of an evidence record whose `signer` is not the operator is passed over, which 14.13 does not ask: WWCP_POI3 counts it: **fixed** in WWCP_POI.TS `514af08` (WWCP_POI.TS) |
| D24 | ✅ A renewal evidence record of another `sourceEpoch` than the record it renews is refused, which 14.13 does not ask: WWCP_POI3 takes it: **fixed** in WWCP_POI.TS `514af08` (WWCP_POI.TS) |
| D25 | ✅ WWCP_POI3 refuses a number a decimal holds, written with a large exponent (`0e30`, `0.007304095356640839556702203836e31`), in the words of Newtonsoft: fixed in WWCP_POI `88cc78a` |
| D26 | ✅ WWCP_POI.TS orders a name that is an unpaired surrogate as read, not as U+FFFD, the name it writes: fixed in WWCP_POI.TS `9373312` |
| D27 | ✅ WWCP_POI.TS takes two names read alike as U+FFFD, writing canonical JSON that names a property twice: fixed in WWCP_POI.TS `9373312` |
| D28 | ✅ WWCP_POI.TS refuses deterministic CBOR of a string holding an unpaired surrogate, where canonical JSON writes U+FFFD: fixed in WWCP_POI.TS `9373312` |
| D29 | ✅ WWCP_POI3 took a precondition naming an `effectiveTree` ETag, which section 4 refuses (`precondition-effective-tree`): fixed in WWCP_POI `62ca911` |
| D30 | ✅ WWCP_POI3 took a genesis commit of another revision than 0 (`commit-genesis-revision-not-zero`): fixed in WWCP_POI `62ca911` |
| D31 | ✅ WWCP_POI3 took an epoch recovery renaming the operator: it leaves the whole operator out of the comparison, not only what 14.14 names (`lifecycle-recovery-refused-operator-renamed`): fixed in WWCP_POI `62ca911` |
| D32 | ✅ WWCP_POI3 took a reserved status statement naming its e-mobility provider not in canonical form, `DE*EMP` or `DEEMP` (`status-stmt-refuse-provider-id-*`): fixed in WWCP_POI `62ca911` |
| D33 | ✅ WWCP_POI3 did not bound a historical trust context to its operation deadline, `evaluatedAt + 60 s` (`historical-operation-*`, `sessionPrice-operation-deadline`): fixed in WWCP_POI `62ca911` |
| D34 | ✅ WWCP_POI3 began the validity of the certificates of a meter key with the meter certificate, not with a later `notBefore` of the caller-trusted CA issuing it (`meterKey-cert-validity-anchor-not-before`): fixed in WWCP_POI `62ca911` |
| D35 | ✅ WWCP_POI3 took price statements of a station proof advancing by more than 1,000,000 and bound the later one; the evidence fails, as in WWCP_POI.TS (`sessionPrice-sequence-gap`): fixed in WWCP_POI `62ca911` |
| D36 | ✅ WWCP_POI.TS named a publication required and not given only of a price without failure (`sessionPrice-publication-required-unsupported`): fixed in WWCP_POI.TS `d9bccbd` |
| D37 | ✅ WWCP_POI3 took a trust transition beyond 2,097,152 bytes indented, within 2 MiB canonically (`trustTransition-excessive`): fixed in WWCP_POI `62ca911` |
| D38 | ✅ WWCP_POI3 refused composite ML-DSA meter keys, RFC 10073 (the 5 `meterKey-composite-*`): fixed in WWCP_POI `aa474ac` |
| D39 | ✅ WWCP_POI.TS took a measurement key declaring an `algorithm` other than its own, which WWCP_POI3 refuses since the specification names the algorithms (the 4 `meterKey-declared-algorithm-*`): fixed in WWCP_POI.TS `487d9b9` |
| D40 | ✅ Identifications compared without case beyond ASCII are compared by another rule than OrdinalIgnoreCase: `ı` taken as `I` and `ſ` as `S`, `ᾳ` not as `ᾼ`: **fixed** in WWCP_POI.TS `77a31ba` (WWCP_POI.TS) |
| D41 | ✅ The holders of the quorum of the RNO counted by kind of key: one holder signing with its signing key, the other with its identity key, where either may sign, refused: **fixed** in WWCP_POI.TS `d889c35` (WWCP_POI.TS) |
| D42 | ✅ A merge commit of a commit and one it follows is taken: **fixed** in WWCP_POI `9826377` (WWCP_POI3) |
| D43 | ✅ The signatures of a commit given again are passed over by the head selection, which chooses another head: **fixed** in WWCP_POI.TS `007391e` (WWCP_POI.TS) |
| D44 | ✅ A checkpoint given again with further signatures is refused: **fixed** in WWCP_POI.TS `007391e` (WWCP_POI.TS) |
| D45 | ✅ The head selection takes a checkpoint of a commit it does not hold, or of one not following the commit of the checkpoint before: **fixed** in WWCP_POI.TS `007391e` (WWCP_POI.TS) |
| D46 | ✅ The head selection reads its root less strictly than a history its snapshot: **fixed** in WWCP_POI.TS `007391e` (WWCP_POI.TS) |
| D47 | ✅ A snapshot of the genesis of an epoch naming the final checkpoint before with other ETags than its own is taken: **fixed** in WWCP_POI `9826377` (WWCP_POI3) |
| D48 | ✅ A snapshot naming as the epoch before one that is not just before is taken: **fixed** in WWCP_POI.TS `007391e` (WWCP_POI.TS) |
| D49 | ✅ A final checkpoint that is not of the head of whoever takes it is refused: **fixed** in WWCP_POI.TS `b4b6e70` (WWCP_POI.TS) |
| D50 | ✅ A snapshot of the genesis of a later epoch that names no epoch is refused: **fixed** in WWCP_POI.TS `b4b6e70` (WWCP_POI.TS) |
| D51 | ✅ A digest, a key identification and a country code are taken with a line feed after them: **fixed** in WWCP_POI `be7d25e` (WWCP_POI3) |
| D52 | ✅ A key of a trust list with a property POI does not know is taken: **fixed** in WWCP_POI.TS `1ca1310` (WWCP_POI.TS) |
| D53 | ✅ A public URL of an IPv4 address with a dot after it is taken: **fixed** in WWCP_POI `be7d25e` (WWCP_POI3) |
| D54 | ✅ A public URL that is none as written is repaired and taken: **fixed** in WWCP_POI.TS `1ca1310` (WWCP_POI.TS) |
| D55 | ✅ A commit proof that is no JSON object is not noticed in a version no reading is of: **fixed** in WWCP_POI.TS `1ca1310` (WWCP_POI.TS) |
| D56 | ✅ The URLs of a fingerprint and of a policy identity are normalized as .NET writes them, not as the WHATWG URL standard: **fixed** in WWCP_POI `5fdeb29` (WWCP_POI3) |
| D57 | ✅ A timestamp at `24:00:00.000` is taken, as midnight of the next day: **fixed** in WWCP_POI `d063004` (WWCP_POI3) |
| D58 | ✅ The mode of a charging session period is taken with a sign, with a space, or naming two: **fixed** in WWCP_POI `d063004` (WWCP_POI3) |
| D59 | ✅ A number above the largest decimal is not refused: the calculation of a session throws: **fixed** in WWCP_POI `d063004` (WWCP_POI3) |
| D60 | ✅ A certificate of a meter key whose `basicConstraints` writes the default `cA` FALSE is taken: **fixed** in WWCP_POI `49f2971` (WWCP_POI3) |
| D61 | ✅ A public URL with a backslash in its path is taken: **fixed** in WWCP_POI.TS `e5520d3` (WWCP_POI.TS) |
| D62 | ✅ A session beginning before the `validUntil` of its tariff is refused for a slice beginning after it: **fixed** in WWCP_POI `49f2971` and WWCP_POI.TS `5297066` (both) |
| D63 | ✅ A tariff element of `minEnergy` and `maxEnergy` 0, or of `minDuration` and `maxDuration` 0, applies to a period without energy or duration: **fixed** in WWCP_POI `2199608` and WWCP_POI.TS `483ef10` (both) |
| D64 | ✅ A trust anchor whose URLs name a host not in ASCII, or percent-encoded, is taken: **fixed** in WWCP_POI.TS `483ef10` (WWCP_POI.TS) |
| D65 | ✅ An EV Taler price beyond the largest decimal is not refused: the calculation throws: **fixed** in WWCP_POI.TS `483ef10` (WWCP_POI.TS) |
| D66 | ✅ A trust anchor in JSON whose `minConsensus` is `null` is taken as one of 1: **fixed** in WWCP_POI.TS `1c829bb` (WWCP_POI.TS) |
| D67 | ✅ A trust anchor in JSON whose `name` gives a number for a language is taken: **fixed** in WWCP_POI `94d02a9` (WWCP_POI3) |
| D68 | ✅ A QR code of a trust anchor whose CBOR is not deterministic is taken: **fixed** in WWCP_POI `94d02a9` (WWCP_POI3) |
| D69 | ✅ The roaming network of a trust anchor is compared without case and trimmed, and taken as a number: **fixed** in WWCP_POI `94d02a9` (WWCP_POI3) |
| D70 | ✅ A broken percent escape in a trust anchor is taken as written, or ends in an exception of the platform: **fixed** in WWCP_POI `94d02a9` and WWCP_POI.TS `1c829bb` (both) |
| D71 | ✅ A child array given completely as an empty array proves no absence: **fixed** in WWCP_POI.TS `1c829bb` (WWCP_POI.TS) |
| D72 | ✅ The path of a proof of absence goes on through a complete array out of order, or naming an entity twice: **fixed** in WWCP_POI.TS `1c829bb` (WWCP_POI.TS) |
| D73 | ✅ Below an absent ancestor, a path naming an `@id` with a space behind it is taken: **fixed** in WWCP_POI `f8325c9` (WWCP_POI3) |
| D74 | ✅ A proof of absence of a roaming network whose `@id` is a number is taken: **fixed** in WWCP_POI `f8325c9` (WWCP_POI3) |
| D75 | ✅ The `hashAlgorithm` left out of a pruned base is read as `sha256`, whatever the history; `null` is read as left out: **fixed** in WWCP_POI.TS `1c829bb` and WWCP_POI `f8325c9` (both) |
| D76 | ✅ An archive segment giving its archived statements as an empty array is taken: **fixed** in WWCP_POI.TS `1c829bb` (WWCP_POI.TS) |
| D77 | ✅ The `number`, `size` and `archivedAt` of an archive segment are not checked: **fixed** in WWCP_POI `f8325c9` (WWCP_POI3) |
| D78 | ✅ A redacted commit of another `@context` is taken: **fixed** in WWCP_POI `f8325c9` (WWCP_POI3) |
| D79 | ✅ What is no object, or names no checkpoint, is passed over in an archive segment: **fixed** in WWCP_POI `f8325c9` (WWCP_POI3) |
| D80 | ✅ What was redacted is named by a number, or by an object, which throws: **fixed** in WWCP_POI `f8325c9` (WWCP_POI3) |
| D81 | ✅ A checkpoint given twice beside an archive segment is taken; it threw in WWCP_POI3 before `f8325c9`: **fixed** in WWCP_POI.TS `30aa5e6` (WWCP_POI.TS) |
| D82 | ✅ Redacting an entity leaves the commits that touch what is below it: **fixed** in WWCP_POI `f8325c9` and WWCP_POI.TS `120d067` (both) |
| D83 | ✅ A segment redacted already is not redacted further in its base, without a word: **fixed** in WWCP_POI `95731e9` and WWCP_POI.TS `da07eb6` (both) |
| D84 | ✅ A trust anchor whose URL has a host or a port that is none, a control character or a backslash is taken: **fixed** in WWCP_POI.TS `da07eb6` (WWCP_POI.TS) |
| D85 | ✅ A roaming network naming URLs its trust anchor would not take is taken: **fixed** in WWCP_POI.TS `da07eb6` (WWCP_POI.TS) |
| D86 | ✅ EV Taler contract terms naming a time after the year 9999 are taken: **fixed** in WWCP_POI.TS `da07eb6` (WWCP_POI.TS) |
| D87 | ✅ A trust anchor whose URL names a user is taken: **fixed** in WWCP_POI `95731e9` and WWCP_POI.TS `30aa5e6` (both) |
| D88 | ✅ The archived statements of what is erased are left as they are, and an erased one is not read: **fixed** in WWCP_POI.TS `30aa5e6` (WWCP_POI.TS) |
| D89 | ✅ A publication identifier holding a control character from U+007F to U+009F is taken: **fixed** in WWCP_POI.TS `30aa5e6` (WWCP_POI.TS) |
| D90 | ✅ A host like `256.1.1.1` or `192.0.2.01`, whose last label is a number and which is no IPv4 address, is taken in a trust anchor and in the `urls` of a roaming network: **fixed** in WWCP_POI `95731e9` and WWCP_POI.TS `49d0e40` (both) |
| D91 | ✅ An epoch recovery abandoning the epoch 4294967297 is taken as one abandoning the epoch 1: **fixed** in WWCP_POI `95731e9` (WWCP_POI3) |
| D92 | ✅ An epoch recovery naming a number or a boolean for a text is taken; an object there, or an integer beyond 64 bits, throws: **fixed** in WWCP_POI `95731e9` (WWCP_POI3) |
| D93 | ✅ An evidence record of the source epoch 4294967297 is taken as one of the epoch 1, and so its target epoch: **fixed** in WWCP_POI `95731e9` (WWCP_POI3) |
| D94 | ✅ An evidence record naming a number or a boolean for a text of a signature is taken; an object for a text, or an integer beyond 64 bits, throws: **fixed** in WWCP_POI `95731e9` (WWCP_POI3) |
| D95 | ✅ A witness publication policy requiring 10^20 organizations, or giving a clock error of 10^20 ms, throws instead of being refused: **fixed** in WWCP_POI `464e0a1` (WWCP_POI3) |
| D96 | ✅ A witness publication policy, a price publication receipt or a session price agreement writing a time without milliseconds or with an offset is taken: **fixed** in WWCP_POI `464e0a1` (WWCP_POI3) |
| D97 | ✅ Redacting the roaming network itself, or its operator, gives an archive segment back that still names it, without a word: **fixed** in WWCP_POI.TS `b0bfe25` (WWCP_POI.TS) |
| D98 | ✅ An evidence record naming a checkpoint twice was taken by WWCP_POI.TS where the last entry was right, and threw in WWCP_POI3: **fixed** in WWCP_POI `6eb8473` and WWCP_POI.TS `b0bfe25` (both) |
| D99 | ✅ A price inclusion proof of a price statement signed after the checkpoint naming it is taken, the price published: **fixed** in WWCP_POI `a5da46b` (WWCP_POI3) |
| D100 | ✅ A host like `mirror.0x` or `[::ffff:192.0.2.01]` is taken in a trust anchor and in the `urls` of a roaming network: **fixed** in WWCP_POI.TS `b0bfe25` (WWCP_POI.TS) |
| D101 | ✅ A trust transition whose `checkpoints` are an object or null instead of an array is taken, as one without checkpoints: **fixed** in WWCP_POI `a5da46b` (WWCP_POI3) |
| D102 | ✅ A trust transition opening an epoch whose first checkpoint names another roaming network is taken: **fixed** in WWCP_POI `a5da46b` and WWCP_POI.TS `6466929` (both) |
| D103 | ✅ A `null` instead of a customer consent receipt counts as none given, `not-proven` instead of `invalid`: **fixed** in WWCP_POI.TS `6466929` (WWCP_POI.TS) |
| D104 | ✅ An e-mobility provider given as JSON is taken with keys that the content of a roaming network refuses, e.g. one both a signing and an identity key: **fixed** in WWCP_POI.TS `6466929` and WWCP_POI `63d8132` (both) |
| D105 | ✅ A key statement or a certificate of a signing key given otherwise than it was signed is taken, e.g. its keys in another order or a property nobody signed: **fixed** in WWCP_POI `293e5fc` (WWCP_POI3) |
| D106 | ✅ A key statement of a roaming network or an operator of an empty identification is taken: **fixed** in WWCP_POI.TS `c85fc3b` (WWCP_POI.TS) |
| D107 | ✅ The proof of a charging station is taken whose operator gives an identity key twice (WWCP_POI3), or one naming an unknown property (WWCP_POI.TS): **fixed** in WWCP_POI `293e5fc` and WWCP_POI.TS `c85fc3b` |
| D108 | ✅ A key statement is taken with what the content of a roaming network is refused for, e.g. an identity key naming `usages` or spaces around an identification: **fixed** in WWCP_POI.TS `c85fc3b` and WWCP_POI `c4af040` (both, each other ones) |
| D109 | ✅ The proof of a charging station is taken whose roaming network operator names `signingKeys`, which 4.1 forbids: **fixed** in WWCP_POI.TS `d8de3a2` and WWCP_POI `c4af040` (both) |
| D110 | ✅ A key statement is not followed whose roaming network or operator is that of the one before in another case, `RN1` after `rn1`: **fixed** in WWCP_POI.TS `c2d89f3` (WWCP_POI.TS) |
| D111 | ✅ The proof of a charging station is taken with a certificate naming a property POI does not know in its key, or spaces around the operator: **fixed** in WWCP_POI `c4af040` and WWCP_POI.TS `c2d89f3` (WWCP_POI.TS, the spaces both) |
| D112 | A trust transition is taken with an operator written otherwise than the content of a roaming network holds it, e.g. its identity keys or certificates out of their order: **fixed** in WWCP_POI `1083bac` (WWCP_POI.TS still) |

D3 to D6 confirm, now with data, findings of the review WWCP_POI.TS made of the C# implementation
([`docs/csharp-review.md`](docs/csharp-review.md)), and so does D11, finding 23, which WWCP_POI.TS shares; D1, D2, D7,
D8, D9, D10 and D12 to D41 are new and fixed, D29 to D39 the parity decisions of WWCP_POI.TS 0.8.0, made into vectors
before the fixes; D42 to D61 are new and fixed, D62 is new and open. Which of its 23 findings the vectors
hold, and why the rest is out of their reach, is listed in [docs/implementation-deviations.md](docs/implementation-deviations.md).
Findings 20 and 21, custom data held as given, also the custom data of an address, are fixed in Styx `06b592d3`; the
vectors `spec-2-custom-data-*` hold both implementations to it (against Styx `91901a9`, WWCP_POI3 wrote other
decimals, integers and timestamps, and dropped the custom data of an address).

## What is in here

| Directory | Content |
|---|---|
| [`test-vectors/`](test-vectors/README.md) | **The golden vectors**, generated: canonical JSON and CBOR, encodings, the examples of SPECIFICATION.md section 6 and its content with custom data, signed trust scenarios, the documents of the frozen run with what to calculate of them, refusals, histories the generator signs, replayed step by step, the QI-Digital documents of example A14, checked as it checks them, session, meter, price publication and customer consent verification (SPECIFICATION.md sections 13 and 14), deterministic session cost calculation (`poi-tariffs.json`, section 14.8), CPO-signed operational status statements and AFIR availability verification (`poi-status.json`, sections 12.6 and 14.11), curator-signed trust-anchor and witness discovery lists (`poi-discovery.json`, section 13.4), and retention, GDPR archive redaction, post-quantum checkpoint evidence records, emergency epoch recovery and general proofs of absence (`poi-lifecycle.json`, sections 8.4, 10.6 and 14.12–14.14). Their format is in the [README](test-vectors/README.md) there. |
| `test-vectors/runs/csharp-9634070/` | **The frozen run**: what the C# examples A1 to A17 of WWCP_POI `9634070` published and MakeProofs made of the same history, public data only (WWCP_POI.TS keeps a vendored copy, next to its copy of the golden vectors). |
| `test-vectors/runs/chargy-fc513cd/` | **The fixtures of ChargyWebApp** `fc513cd` of the verifier extensions - meter keys, historical meter evidence, session prices, receipts of witnesses, trust transitions -, frozen; the generator checks every signature, root and digest of them first (WWCP_POI.TS keeps a vendored copy). |
| `test-vectors/chargy/` | **The documents the generator makes** of the verifier extensions, generated, not frozen: `POIPrices`, the price evidence of sessions as ChargyWebApp made it, every signature deterministic, each case anchored on its fixture, and the two counterexamples as their README means them. Apps vendor them (WWCP_POI.TS does), instead of freezing what each makes. |
| [`tools/generate-test-vectors.mjs`](tools/generate-test-vectors.mjs) | The generator CLI (plus its zero-dependency modules under `tools/lib/` and `tools/vectors/`). Takes every value verbatim from its source, re-derives the anchors with `node:crypto` alone (identifications, ETags of canonical JSON and deterministic CBOR, tree digests, thumbprints, signatures, the digests chaining price statements), signs the trust scenarios and the histories deterministically (Ed25519, Ed448, ES256 after RFC 6979), validates global ID uniqueness and output schemas, and refuses to write on any mismatch (`--help`, `--check`, `--mirror <dir>`, `--check-mirror <dir>`). |
| `Tests/WWCPPOIConformance_Tests/` | The **C# harness** (NUnit): WWCP_POI3 against every vector file, plus `VendoredCopiesTests`. |
| `Tests/WWCPPOIConformance_Tests.TS/` | The **TypeScript harness** (vitest): WWCP_POI.TS, imported from source, against every vector file. |
| [`docs/implementation-deviations.md`](docs/implementation-deviations.md) | Where the two differ, why it matters, how to fix it; what both do alike; the findings of the C# review and the vectors holding them. |
| [`docs/csharp-review.md`](docs/csharp-review.md) | The review WWCP_POI.TS made of the C# implementation while porting it, cited as *csharp-review N*: each finding, how it was established, and where it was fixed. |
| [`docs/roadmap.md`](docs/roadmap.md) | Conformance tracking overview of the ecosystem roadmap ([`ROADMAP.md` of WWCP_POI](https://github.com/OpenChargingCloud/WWCP_POI/blob/master/ROADMAP.md)). |
| `libs/` | Git submodules: the two implementations, and Hermod, TOTP.NET, Styx, COSE.NET, DCC.NET and MetrologicalCBOR.NET below the C# one. |

## Submodules

| Submodule | Purpose |
|---|---|
| [`libs/WWCP_POI`](https://github.com/OpenChargingCloud/WWCP_POI) | Implementation under test #1, `WWCP_POI3` (C#), and the specification `SPECIFICATION.md` |
| [`libs/WWCP_POI.TS`](https://github.com/OpenChargingCloud/WWCP_POI.TS) | Implementation under test #2 (TypeScript) |
| [`libs/Hermod`](https://github.com/Vanaheimr/Hermod) | Below WWCP_POI3 |
| [`libs/TOTP.NET`](https://github.com/Vanaheimr/TOTP.NET) | Below Hermod: time-based one-time passwords, moved out of Hermod |
| [`libs/Styx`](https://github.com/Vanaheimr/Styx) | Below Hermod: canonical JSON - and its README, a source of vectors |
| [`libs/COSE.NET`](https://github.com/Vanaheimr/COSE.NET) | Below WWCP_POI3: COSE keys and signatures, moved out of Styx; with its submodule MetrologicalCBOR.NET |
| [`libs/DCC.NET`](https://github.com/Vanaheimr/DCC.NET) | Below WWCP_POI3: the digital calibration certificate of the PTB as XML and its XML signatures (`ptbCalibrationCertificate`) |
| [`libs/MetrologicalCBOR.NET`](https://github.com/Vanaheimr/MetrologicalCBOR.NET) | Below DCC.NET: deterministic CBOR, moved out of Styx |

Since WWCP_POI `9634070` WWCP_POI3 builds with COSE.NET, DCC.NET and MetrologicalCBOR.NET beside it, and
COSE.NET with MetrologicalCBOR.NET as a submodule of its own (`git submodule update --init --recursive`), as Styx had
until `47306f84`. The frozen run was made of the examples A1 to A17 with the masters the CI of WWCP_POI built `9634070`
with (Hermod `60bc12ab`, Styx `4d5a165f`, COSE.NET `cac66df`, DCC.NET `3267aa4`, MetrologicalCBOR.NET `4eeb8cd`,
WWCP_Node `8ab6e7d`, WWCP_Core `0e05393`, Norn `93ee10f` and Urdr `5154f89`, which this repository
does not need). WWCP_POI since `7862c86` needs a Hermod that checks the origin of a request (`HTTPRequest.AllowsOrigin`).
Hermod since `8f6fab38` builds with TOTP.NET beside it, and WWCP_POI since `19d8667` needs such a Hermod.
Styx keeps custom data as given since `06b592d3` (findings 20 and 21 of the review WWCP_POI.TS made of the C#
implementation), which the vectors `spec-2-custom-data-*` cover.

```bash
git clone --recurse-submodules https://github.com/OpenChargingCloud/WWCPPOIConformanceTests.git
```

## Building and testing

The C# harness (requires the .NET 11 SDK):

```bash
dotnet test WWCPPOIConformanceTests.slnx
```

The TypeScript harness (requires Node.js 22.18 or newer). It imports WWCP_POI.TS **from source**, so the
implementation's own dependencies have to be installed as well - Node resolves them from `libs/WWCP_POI.TS/node_modules`:

```bash
npm --prefix Tests/WWCPPOIConformance_Tests.TS install
```

```bash
npm --prefix libs/WWCP_POI.TS ci
```

```bash
npm --prefix Tests/WWCPPOIConformance_Tests.TS test
```

The drift guard (requires Node.js; only `libs/WWCP_POI` and `libs/Styx` are read):

```bash
node tools/generate-test-vectors.mjs --check
```

Regenerating after a change of the generator, and refreshing the vendored copy inside WWCP_POI.TS:

```bash
node tools/generate-test-vectors.mjs --mirror libs/WWCP_POI.TS/tests/vectors
```

(then commit WWCP_POI.TS first, and bump its pin here).

## How the vectors stay trustworthy

1. Every value is taken verbatim from its source - SPECIFICATION.md, the Styx README and tests, the frozen run - and
   the generator refuses to write when a source no longer says it.
2. Before writing, the generator re-derives the anchors with `node:crypto` alone, an independent third look: the
   identifications and ETags of section 6, the tree digests, the key thumbprints, every Ed25519 signature of section 6
   (signing again from the private seeds), and the digest of every price statement of the run, which the `previous`
   of the next names. The trust scenarios are signed with the same keys, deterministically. For the histories it signs,
   it first calculates of the frozen run what it calculates of them: the json and cbor ETags of every version, the
   identification of every commit, change set and checkpoint and the tree of its commits, and the input of every
   signature of the run node:crypto verifies, which must verify with its key; and ES256 against RFC 6979, A.2.5.
   What it signs itself, it verifies a second time of the texts of the vector alone, as a verifier is given them
   (`tools/lib/*-control.mjs`): the evidence records and epoch recoveries (14.13, 14.14), the trust lists of the
   discovery and the list each review starts from (13.4), each in the order and the words of WWCP_POI3, the head
   selections (5.3) with the ownership of a change set a commit signature covers in part (4.1, 5.4), and the merges
   of its histories (5.3: the changes of a merge commit, or the conflicts) - every signature verified, an accepted
   vector giving its `result`, a refused one its `reason`, its `control` accepted.
3. Both harnesses run every vector; a vector enters only when two implementations agree on it, or carries the
   `knownDeviations` of the one that does not, and that harness holds its implementation to the deviation.
4. CI gates the pinned submodules: the drift guard, the C# harness on Windows and in a bare Debian 13 container (where
   the C# implementation runs in production), the TypeScript harness on Ubuntu and Windows.
5. The nightly run advances all submodules to their upstream HEADs and runs the drift guard and both harnesses again -
   a red night with a green CI means an upstream master calculates or accepts otherwise than the vectors say, or
   SPECIFICATION.md moved without them. And, informational, it runs the C# examples of WWCP_POI master anew and checks
   what they publish with WWCP_POI.TS - the interop check that moved here from WWCP_POI.TS's own nightly.

## License

[GNU Affero General Public License v3.0](LICENSE), as WWCP_POI and WWCP_POI.TS.

Copyright 2014-2027 GraphDefined GmbH
