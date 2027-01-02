# Where WWCP_POI3 and WWCP_POI.TS differ

What running both implementations against the golden vectors of this repository found: where the C# implementation
(WWCP_POI3, `libs/WWCP_POI` at `0c17400`, Hermod `11a33bab`, Styx `e1b3feee`) and the TypeScript port (WWCP_POI.TS,
`libs/WWCP_POI.TS` at `f800f8b`) take or calculate different things.

Each deviation is

- **marked on its vectors** (`knownDeviations` and `deviation`, written by `tools/generate-test-vectors.mjs`), and
- **pinned**: the harness of the implementation that deviates holds it to its deviation, so the day it is fixed, that
  harness turns red with the message to remove the marker in the generator. A deviation can not be fixed unnoticed,
  nor come back unnoticed.

A fixed deviation keeps its section, marked ✅ with the commit that fixed it; its vectors then hold both implementations
to what they say.

Every deviation below is **demonstrated**: a vector shows it, run by both harnesses. Where it confirms a finding of the
review WWCP_POI.TS made of the C# implementation while porting it ([`csharp-review.md`](csharp-review.md), cited
as *csharp-review N*), it says so. Findings there that read the code only are now shown with data.


## Summary

| | Deviation | Who deviates | Vectors | Severity | csharp-review |
|---|---|---|---|---|---|
| [D1](#d1-lenient-json) | ✅ The JSON reader for hashing takes what is no JSON: trailing commas, comments, single quotes, unquoted names, `01`, `0x10`, raw control characters, a second value after the first: **fixed** in WWCP_POI `2c90847` | WWCP_POI3 | 9 of `poi-canonical-json.json` | medium (interop) | new |
| [D2](#d2-proof-revision) | ✅ A station proof may name another revision than its attestations: **fixed** in WWCP_POI `2c90847` | WWCP_POI3 | `stationProof-revision` | low | new |
| [D3](#d3-future-attestation) | ✅ An attestation counts before it was signed: **fixed** in WWCP_POI `be07037` | WWCP_POI3 | `stationProof-before-signed`, `trust-future` | medium | 7 |
| [D4](#d4-subject-attestation) | ✅ An attestation of a subject counts for the whole proof: **fixed** in WWCP_POI `6e469a0` | WWCP_POI3 | `trust-subject` | medium | 6 |
| [D5](#d5-attestation-role) | ✅ The role of an attestation is not checked: **fixed** in WWCP_POI `6e469a0` | WWCP_POI3 | `trust-role` | low-medium | 6 |
| [D6](#d6-foreign-operator) | ✅ A proof's certificates and key statement may name another roaming network operator: **fixed** in WWCP_POI `65e658d` | WWCP_POI3 | `trust-certificate-operator`, `trust-statement-operator` | low-medium | 19 |
| [D7](#d7-certificate-twice) | ✅ A certificate may name a hardware revision or firmware version twice, and so may the energy meters it was issued with: **fixed** in WWCP_POI.TS `b9c786e` | WWCP_POI.TS | `version-text-certificate-twice`, `version-text-certificate-energy-meter-twice` | low | - |
| [D8](#d8-expired-signature) | ✅ A change set signed, besides by its owner, by a key of a party not valid at its `createdAt` is taken: **fixed** in WWCP_POI.TS `e2b66b6` | WWCP_POI.TS | `key-expired-besides` | low (interop) | 3 |
| [D9](#d9-certificate-malformed) | ✅ A certificate WWCP_POI3 refuses to read is taken: for no model or for two, a model without its manufacturer or a manufacturer without its model, no hardware revision or firmware version, also of an energy meter it was issued with, a relative `documentURL`, an empty legislation, a `notAfter` before its `notBefore`, no release, one twice or both verified and compatible, energy meters of an energy meter model, one model twice: **fixed** in WWCP_POI.TS `1f0d9c7` | WWCP_POI.TS | the 16 `version-certificate-*` | low | - |
| [D10](#d10-text-of-no-language) | ✅ A text of a QI-Digital document in no language, or one that is no text, is left out while reading: the signature verifies, the text travels with the document unsigned: **fixed** in WWCP_POI `bbe8fb8` | WWCP_POI3 | `qid-calibration-text-of-no-language`, `qid-calibration-text-not-a-text` | low | new |
| [D11](#d11-station-serial-number) | ✅ The calibration certificate of a charging station is compared with its own serial number: taken for a station of another serial number, or of none: **fixed** in WWCP_POI.TS `9153bc6` | WWCP_POI.TS | `qid-calibration-station-replaced`, `qid-calibration-station-without-serial-number` | low | 23 |
| [D12](#d12-party-key-usage) | ✅ A version whose charging station operator names a signing key of a usage POI does not know is taken: the keys of a party are read where they are used, not with the version: **fixed** in WWCP_POI.TS `37b34f2` | WWCP_POI.TS | `version-key-usage-unknown` | low | new |
| [D13](#d13-written-forms) | ✅ A key written otherwise than POI writes it is taken and written again: a `notAfter` with an offset, of a date only or `null`, a COSE key in CBOR that is not deterministic - with an offset and in CBOR that is not deterministic against the `eTags` of the version as published: **fixed** in WWCP_POI `a425530` | WWCP_POI3 | `version-key-not-after-offset`, `version-key-not-after-date`, `version-key-not-after-null`, `version-key-cbor-not-deterministic` | medium (interop) | new |
| [D14](#d14-body-malformed) | ✅ A conformity assessment body WWCP_POI3 refuses to read is taken: a certificate under a legislation it is not notified for, a `notifiedBodyNumber` not of four digits, a `notifiedFor` empty or given twice: **fixed** in WWCP_POI.TS `4ff1fc2` | WWCP_POI.TS | `version-body-certificate-not-notified`, `version-body-number-three-digits`, `version-body-notified-for-empty`, `version-body-notified-for-twice` | low | - |
| [D15](#d15-content-as-held) | ✅ A version written otherwise than the content holds it is taken, and written again: what the content orders out of its order, the texts of an ordered list untrimmed, a list given empty, a property given as `null`, an embedded object naming its JSON-LD context, a text in languages keyed otherwise, a timestamp with an offset, a property of a key or of an EV Taler merchant POI does not read, a URL without its scheme - 10 of them against the `eTags` of the version as published: **fixed** in WWCP_POI `3de830a` and `1de4dff` | WWCP_POI3 | the 27 `version-held-*` | medium (interop) | new |
| [D16](#d16-tariff-id) | ✅ A price statement naming a charging tariff not as `{operatorId}*T{suffix}` is taken, which WWCP_POI3 refuses as it reads it: its signature counts as valid, the price only does not apply: **fixed** in WWCP_POI.TS `80afec7` | WWCP_POI.TS | `sessionPrice-foreign-tariff` | low | new |
| [D17](#d17-time-zones) | ✅ A charging pool or charging pool template naming a time zone that is none of a region of the IANA time zone database as it writes it, or one the platform does not know, is taken: in the time zone `Intl` or its table of Windows names finds, else in UTC: **fixed** in WWCP_POI.TS `9cc620a` | WWCP_POI.TS | the 10 `version-time-zone-*` | medium (interop) | new |
| [D18](#d18-restrictions) | ✅ A version whose restrictions of a tariff element name a property their type does not define (`maxStateOfCharge`) is taken: WWCP_POI.TS compared the properties of an element and of its price components with those it writes, not of its restrictions: **fixed** in WWCP_POI.TS `ce88620` | WWCP_POI.TS | `version-held-restriction-unknown` | medium (interop) | new |
| [D19](#d19-a-key-statement-signed-also-by-a-key-it-does-not-name-is-refused) | ✅ A key statement that carries, next to the signatures of its quorum, one of an identity key neither it nor the verifier names is refused, which SPECIFICATION.md 8.6 passes over since WWCP_POI `5219653`: **fixed** in WWCP_POI.TS `a48513a` | WWCP_POI.TS | `chain-signer-not-named-alone`, `trust-statement-signer-not-named` | medium (interop) | new |
| [D20](#d20-stated-by) | ✅ A certificate naming anybody in its `statedBy` is taken - another body, the roaming network operator in another case, a number -, where SPECIFICATION.md 4.1 knows `roamingNetworkOperator` alone: **fixed** in WWCP_POI.TS `2baa94b` | WWCP_POI.TS | `version-certificate-stated-by-another`, `-in-another-case`, `-no-text`, `rno-states-certificate-stated-by-the-body` | medium (interop) | new |
| [D21](#d21-an-evidence-record-no-trusted-party-signed-is-taken) | ✅ An evidence record that no trusted party signed is taken, where neither the operator's quorum nor a witness is required: WWCP_POI3 refuses it: **fixed** in WWCP_POI.TS `8eb3170` | WWCP_POI.TS | `lifecycle-evidence-refused-no-trusted-signature` | medium | new |
| [D22](#d22-below-an-absent-ancestor-an-unknown-child-array-is-taken) | ✅ Below an ancestor proven absent, the rest of the query is not checked: an unknown target child array is taken: **fixed** in WWCP_POI.TS `8eb3170` | WWCP_POI.TS | `lifecycle-absence-refused-unknown-child-array-below-absent-ancestor` | low | new |
| [D23](#d23-an-rno-signature-of-an-evidence-record-naming-another-signer-is-passed-over) | ✅ An RNO signature of an evidence record whose `signer` is not the operator is passed over, which 14.13 does not ask: WWCP_POI3 counts it: **fixed** in WWCP_POI.TS `514af08` | WWCP_POI.TS | `lifecycle-evidence-rno-signature-naming-another-signer` | low | new |
| [D24](#d24-a-renewal-of-another-source-epoch-is-refused) | ✅ A renewal evidence record of another `sourceEpoch` than the record it renews is refused, which 14.13 does not ask: WWCP_POI3 takes it: **fixed** in WWCP_POI.TS `514af08` | WWCP_POI.TS | `lifecycle-evidence-renewal-of-another-source-epoch` | low | new |
| [D25](#d25-decimal-exponent) | ✅ A number a decimal holds, written with an exponent beyond what it holds as written, is refused as it is read: zero with an exponent from about 30 on (`0e30`, `0.0e+31`, `-0E+40`), a fraction whose exponent makes it a whole number of 29 digits: **fixed** in WWCP_POI `88cc78a` | WWCP_POI3 | `decimal-zero-exponent`, `decimal-zero-fraction-exponent`, `decimal-negative-zero-exponent`, `decimal-exponent-whole` | low (interop) | new |
| [D26](#d26-surrogate-key-order) | ✅ A name that is an unpaired surrogate is ordered as read, not as U+FFFD, the name written: canonical JSON whose names are out of order: **fixed** in WWCP_POI.TS `9373312` | WWCP_POI.TS | `styx-lone-surrogate-key-order` | low (interop) | new |
| [D27](#d27-surrogate-duplicate) | ✅ Two names read alike as U+FFFD are taken: canonical JSON naming a property twice: **fixed** in WWCP_POI.TS `9373312` | WWCP_POI.TS | `refuse-duplicate-lone-surrogate`, `refuse-duplicate-lone-surrogates` | low (interop) | new |
| [D28](#d28-surrogate-cbor) | ✅ Deterministic CBOR of a string holding an unpaired surrogate is refused, where canonical JSON writes U+FFFD: **fixed** in WWCP_POI.TS `9373312` | WWCP_POI.TS | `styx-lone-surrogate-cbor` | low (interop) | new |
| [D29](#d29-precondition-effective-tree) | ✅ A precondition naming an `effectiveTree` ETag is taken, which section 4 refuses: an entity has none: **fixed** in WWCP_POI `62ca911` | WWCP_POI3 | `precondition-effective-tree` | low | new |
| [D30](#d30-genesis-revision) | ✅ A genesis commit of another revision than 0 is taken: **fixed** in WWCP_POI `62ca911` | WWCP_POI3 | `commit-genesis-revision-not-zero` | low | new |
| [D31](#d31-recovery-operator-fields) | ✅ An epoch recovery whose recovery version changes the operator beyond its keys and quorum (its name) is taken: the whole operator is left out of the comparison, not only what 14.14 names: **fixed** in WWCP_POI `62ca911` | WWCP_POI3 | `lifecycle-recovery-refused-operator-renamed` | medium | new |
| [D32](#d32-reservation-provider-canonical) | ✅ A reserved status statement naming its e-mobility provider not in canonical form (`DE*EMP`, `DEEMP`) is taken: **fixed** in WWCP_POI `62ca911` | WWCP_POI3 | `status-stmt-refuse-provider-id-star`, `status-stmt-refuse-provider-id-without-separator` | low (interop) | new |
| [D33](#d33-historical-operation-deadline) | ✅ A historical trust context is not bounded to its operation deadline, `evaluatedAt + 60 s`: a verification 60 s after it, or before it, is taken: **fixed** in WWCP_POI `62ca911` | WWCP_POI3 | `historical-operation-deadline`, `historical-operation-before-evaluation`, `sessionPrice-operation-deadline` | medium | new |
| [D34](#d34-anchor-not-before) | ✅ The validity of the certificates of a meter key begins with the meter certificate, not with a later `notBefore` of the caller-trusted CA issuing it: **fixed** in WWCP_POI `62ca911` | WWCP_POI3 | `meterKey-cert-validity-anchor-not-before` | low | new |
| [D35](#d35-price-sequence-gap) | ✅ Price statements of a station proof advancing by more than 1,000,000 are taken, the later one bound: **fixed** in WWCP_POI `62ca911` | WWCP_POI3 | `sessionPrice-sequence-gap` | medium | new |
| [D36](#d36-required-publication-diagnosis) | ✅ A publication required and not given is named among the diagnostics only of a price without failure, not of an unsupported one: **fixed** in WWCP_POI.TS `d9bccbd` | WWCP_POI.TS | `sessionPrice-publication-required-unsupported` | low | new |
| [D37](#d37-trust-transition-indented-size) | ✅ A trust transition within 2 MiB canonically but beyond 2,097,152 bytes indented is taken: **fixed** in WWCP_POI `62ca911` | WWCP_POI3 | `trustTransition-excessive` | low | new |
| [D38](#d38-composite-meter-keys) | ✅ A composite ML-DSA meter key (RFC 10073) is refused: **fixed** in WWCP_POI `aa474ac` | WWCP_POI3 | the 5 `meterKey-composite-*` | medium (interop) | new |
| [D39](#d39-declared-measurement-key-algorithm) | ✅ A measurement key declaring an `algorithm` other than its own (another curve, another name, no text) is taken: **fixed** in WWCP_POI.TS `487d9b9` | WWCP_POI.TS | the 4 `meterKey-declared-algorithm-*` | low (interop) | new |
| [D40](#d40-case-beyond-ascii) | ✅ Identifications compared without case beyond ASCII are compared by another rule than OrdinalIgnoreCase: `ı` taken as `I` and `ſ` as `S`, `ᾳ` not as `ᾼ`: **fixed** in WWCP_POI.TS `77a31ba` | WWCP_POI.TS | `version-twice-body-ypogegrammeni`, `version-certificate-dotless-i-not-under-its-body`, `version-certificate-long-s-not-under-its-body` | low (interop) | new |
| [D41](#d41-quorum-by-kind) | ✅ The holders of the quorum of the RNO counted by kind of key: one holder signing with its signing key, the other with its identity key, where either may sign, refused: **fixed** in WWCP_POI.TS `d889c35` | WWCP_POI.TS | `grid-connection-point-handed-on-by-keys-of-two-kinds` | low-medium | new |
| [D42](#d42-merge-of-an-ancestor) | ✅ A merge commit of a commit and one it follows is taken: **fixed** in WWCP_POI `9826377` | WWCP_POI3 | `history-merge-of-an-ancestor`, `head-selection-merge-of-an-ancestor` | medium | new |
| [D43](#d43-head-signatures-given-again) | ✅ The signatures of a commit given again are passed over by the head selection, which chooses another head: **fixed** in WWCP_POI.TS `007391e` | WWCP_POI.TS | `head-selection-commit-signatures-given-later` | medium | new |
| [D44](#d44-checkpoint-given-again) | ✅ A checkpoint given again with further signatures is refused: **fixed** in WWCP_POI.TS `007391e` | WWCP_POI.TS | `history-checkpoint-signature-given-later`, `head-selection-checkpoint-signatures-given-later` | low (interop) | new |
| [D45](#d45-head-checkpoint-commit) | ✅ The head selection takes a checkpoint of a commit it does not hold, or of one not following the commit of the checkpoint before: **fixed** in WWCP_POI.TS `007391e` | WWCP_POI.TS | `head-selection-checkpoint-commit-unknown`, `head-selection-checkpoint-commit-not-following` | low-medium | new |
| [D46](#d46-head-selection-root) | ✅ The head selection reads its root less strictly than a history its snapshot: **fixed** in WWCP_POI.TS `007391e` | WWCP_POI.TS | `head-selection-root-effective-last-changes-malformed`, `head-selection-epoch-snapshot-previous-not-before`, `head-selection-epoch-snapshot-previous-other-etags`, `head-selection-epoch-snapshot-previous-profiles-of-the-first`, `head-selection-epoch-snapshot-previous-property-unknown`, `head-selection-epoch-snapshot-commit-algorithm-of-another-epoch` | low | new |
| [D47](#d47-snapshot-previous-etags) | ✅ A snapshot of the genesis of an epoch naming the final checkpoint before with other ETags than its own is taken: **fixed** in WWCP_POI `9826377` | WWCP_POI3 | `history-epoch-snapshot-previous-other-etags` | low | new |
| [D48](#d48-snapshot-previous-epoch) | ✅ A snapshot naming as the epoch before one that is not just before is taken: **fixed** in WWCP_POI.TS `007391e` | WWCP_POI.TS | `history-epoch-snapshot-previous-not-before` | low | new |
| [D49](#d49-final-checkpoint-not-of-the-head) | ✅ A final checkpoint that is not of the head of whoever takes it is refused: **fixed** in WWCP_POI.TS `b4b6e70` | WWCP_POI.TS | `history-final-checkpoint-commits-following`, `history-final-checkpoint-commits-beside` | medium | new |
| [D50](#d50-snapshot-of-a-genesis-without-epoch) | ✅ A snapshot of the genesis of a later epoch that names no epoch is refused: **fixed** in WWCP_POI.TS `b4b6e70` | WWCP_POI.TS | `history-epoch-snapshot-without-epoch` | low (interop) | new |
| [D51](#d51-line-feed-after-a-digest) | ✅ A digest, a key identification and a country code are taken with a line feed after them: **fixed** in WWCP_POI `be7d25e` | WWCP_POI3 | `trustlist-refuse-curator-holder-key-line-feed`, `trustlist-refuse-previous-line-feed`, `trustlist-refuse-network-jurisdiction-line-feed`, `trustlist-refuse-signature-key-line-feed` | low | new |
| [D52](#d52-trust-list-key-written-otherwise) | ✅ A key of a trust list with a property POI does not know is taken: **fixed** in WWCP_POI.TS `1ca1310` | WWCP_POI.TS | `trustlist-refuse-issuer-key-property-unknown` | low (interop) | new |
| [D53](#d53-public-url-of-an-address) | ✅ A public URL of an IPv4 address with a dot after it is taken: **fixed** in WWCP_POI `be7d25e` | WWCP_POI3 | `trustlist-refuse-issuer-url-ipv4-dot` | medium (SSRF) | new |
| [D54](#d54-public-url-repaired) | ✅ A public URL that is none as written is repaired and taken: **fixed** in WWCP_POI.TS `1ca1310` | WWCP_POI.TS | `trustlist-refuse-issuer-url-fragment-empty`, `-one-slash`, `-backslashes`, `-tab` | low (interop) | new |
| [D55](#d55-historical-commit-proof-unread) | ✅ A commit proof that is no JSON object is not noticed in a version no reading is of: **fixed** in WWCP_POI.TS `1ca1310` | WWCP_POI.TS | `historical-version-commit-proof-text-unused` | low (interop) | new |
| [D56](#d56-url-normalized-otherwise) | ✅ The URLs of a curator fingerprint and of a policy identity are normalized as .NET writes them, not as the WHATWG URL standard: **fixed** in WWCP_POI `5fdeb29` | WWCP_POI3 | `trustlist-accept-curator-urls-escaped-unreserved`, `-escaped-lower-case`, `-vertical-bar`, `-query-apostrophe`, `-host-umlaut`, `-host-sharp-s`, `-escaped-and-not`, `trustlist-refuse-curator-urls-twice-punycode`, `trustlist-accept-network-urls-escaped` | medium (interop) | new |
| [D57](#d57-timestamp-at-24-hours) | ✅ A timestamp at `24:00:00.000` is taken, as midnight of the next day: **fixed** in WWCP_POI `d063004` | WWCP_POI3 | `tariff-refused-period-end-hour-24`, `tariff-refused-tariff-valid-until-24-hours`, `tariff-refused-tariff-created-24-hours` | low (interop) | new |
| [D58](#d58-period-mode-read-as-an-enum) | ✅ The mode of a charging session period is taken with a sign, with a space, or naming two: **fixed** in WWCP_POI `d063004` | WWCP_POI3 | `tariff-refused-period-mode-signed-digit`, `-two`, `-untrimmed` | low (interop) | new |
| [D59](#d59-number-above-the-range-throws) | ✅ A number above the largest decimal is not refused: the calculation throws: **fixed** in WWCP_POI `d063004` | WWCP_POI3 | `tariff-refused-period-energy-above-decimal`, `tariff-refused-min-duration-above-decimal` | medium | new |
| [D60](#d60-basic-constraints-writing-false) | ✅ A certificate of a meter key whose `basicConstraints` writes the default `cA` FALSE is taken: **fixed** in WWCP_POI `49f2971` | WWCP_POI3 | `meterKey-refused-leaf-basic-false` | low (interop) | new |
| [D61](#d61-public-url-backslash-in-path) | ✅ A public URL with a backslash in its path is taken: **fixed** in WWCP_POI.TS `e5520d3` | WWCP_POI.TS | `trustlist-refuse-issuer-url-backslash-path` | low (interop) | new |
| [D62](#d62-tariff-validity-of-every-slice) | ✅ A session beginning before the `validUntil` of its tariff is refused for a slice beginning after it: **fixed** in WWCP_POI `49f2971` and WWCP_POI.TS `5297066` | both | `tariff-past-valid-until-second-period`, `-midnight`, `-next-day`, `-reservation`, `tariff-refused-tariff-valid-during-offer` | medium | new |
| [D63](#d63-tariff-limits-of-zero) | ✅ A tariff element of `minEnergy` and `maxEnergy` 0, or of `minDuration` and `maxDuration` 0, applies to a period without energy or duration: **fixed** in WWCP_POI `2199608` and WWCP_POI.TS `483ef10` | both | `tariff-energy-limits-of-zero`, `tariff-duration-limits-of-zero` | low | new |
| [D64](#d64-trust-anchor-host-as-written) | ✅ A trust anchor whose URLs name a host not in ASCII, or percent-encoded, is taken: **fixed** in WWCP_POI.TS `483ef10` | WWCP_POI.TS | `trust-anchor-host-umlaut`, `-umlaut-second`, `-kelvin-sign`, `-full-stop`, `-percent`, `-percent-umlaut` | medium | new |
| [D65](#d65-evtaler-price-beyond-decimal) | ✅ An EV Taler price beyond the largest decimal is not refused: the calculation throws: **fixed** in WWCP_POI.TS `483ef10` | WWCP_POI.TS, WWCP_POI3 before | `evtaler-step-beyond-decimal`, `evtaler-step-of-time-beyond-decimal`, `evtaler-session-beyond-decimal`, `-largest-decimal`, `-price-beyond-decimal`, `evtaler-settlement-orders-beyond-decimal` | low | new |
| [D66](#d66-trust-anchor-quorum-null) | ✅ A trust anchor in JSON whose `minConsensus` is `null` is taken as one of 1: **fixed** in WWCP_POI.TS `1c829bb` | WWCP_POI.TS | `trust-anchor-json-quorum-null` | medium | new |
| [D67](#d67-trust-anchor-name-no-text) | ✅ A trust anchor in JSON whose `name` gives a number for a language is taken: **fixed** in WWCP_POI `94d02a9` | WWCP_POI3 | `trust-anchor-json-name-number` | low | new |
| [D68](#d68-trust-anchor-cbor-not-deterministic) | ✅ A QR code of a trust anchor whose CBOR is not deterministic is taken: **fixed** in WWCP_POI `94d02a9` | WWCP_POI3 | `trust-anchor-qr-code-out-of-order`, `-long-integer`, `-long-length`, `-indefinite-text` | low (interop) | new |
| [D69](#d69-trust-anchor-network-as-written) | ✅ The roaming network of a trust anchor is compared without case and trimmed, and taken as a number: **fixed** in WWCP_POI `94d02a9` | WWCP_POI3 | `trust-anchor-json-id-number`, `-id-upper-case`, `-id-with-spaces`, `-url-upper-case-id`, `-url-id-with-space`, `-url-after-space`, `trust-anchor-qr-code-id-upper-case` | low (interop) | new |
| [D70](#d70-trust-anchor-broken-escape) | ✅ A broken percent escape in a trust anchor is taken as written, or ends in an exception of the platform: **fixed** in WWCP_POI `94d02a9` and WWCP_POI.TS `1c829bb` | both | `trust-anchor-json-url-broken-escape`, `-url-escape-no-utf-8`, `trust-anchor-url-key-broken-escape` | low | new |
| [D71](#d71-absence-empty-complete-array) | ✅ A child array given completely as an empty array proves no absence: **fixed** in WWCP_POI.TS `1c829bb` | WWCP_POI.TS | `lifecycle-absence-empty-complete-array` | low | new |
| [D72](#d72-absence-path-out-of-order) | ✅ The path of a proof of absence goes on through a complete array out of order, or naming an entity twice: **fixed** in WWCP_POI.TS `1c829bb` | WWCP_POI.TS | `lifecycle-absence-refused-path-station-twice` | **high** (soundness) | new |
| [D73](#d73-absence-path-below-absent-ancestor) | ✅ Below an absent ancestor, a path naming an `@id` with a space behind it is taken: **fixed** in WWCP_POI `f8325c9` | WWCP_POI3 | `lifecycle-absence-refused-path-untrimmed-id-below-absent` | low | new |
| [D74](#d74-absence-network-id-number) | ✅ A proof of absence of a roaming network whose `@id` is a number is taken: **fixed** in WWCP_POI `f8325c9` | WWCP_POI3 | `lifecycle-absence-refused-network-id-number` | low | new |
| [D75](#d75-archive-hash-algorithm-default) | ✅ The `hashAlgorithm` left out of a pruned base is read as `sha256`, whatever the history; `null` is read as left out: **fixed** in WWCP_POI.TS `1c829bb` and WWCP_POI `f8325c9` | both | `lifecycle-archive-pruned-base-of-sha384-without-hash-algorithm`, `lifecycle-archive-refused-base-hash-algorithm-null` | medium (interop) | new |
| [D76](#d76-archive-empty-statement-batches) | ✅ An archive segment giving its archived statements as an empty array is taken: **fixed** in WWCP_POI.TS `1c829bb` | WWCP_POI.TS | `lifecycle-archive-refused-price-batches-empty`, `-status-batches-empty` | low | new |
| [D77](#d77-archive-info-as-written) | ✅ The `number`, `size` and `archivedAt` of an archive segment are not checked: **fixed** in WWCP_POI `f8325c9` | WWCP_POI3 | `lifecycle-archive-refused-info-number-zero`, `-info-another-size`, `-info-archived-at-without-milliseconds` | low | new |
| [D78](#d78-archive-redacted-commit-context) | ✅ A redacted commit of another `@context` is taken: **fixed** in WWCP_POI `f8325c9` | WWCP_POI3 | `lifecycle-archive-refused-redacted-commit-another-context` | low | new |
| [D79](#d79-archive-other-elements) | ✅ What is no object, or names no checkpoint, is passed over in an archive segment: **fixed** in WWCP_POI `f8325c9` | WWCP_POI3 | `lifecycle-archive-refused-redacted-commit-parent-number`, `-price-batch-text`, `-price-batch-without-checkpoint`, `-price-statement-text`, `-status-batch-text`, `-status-batch-without-checkpoint`, `-status-statement-text` | medium | new |
| [D80](#d80-archive-texts-of-another-type) | ✅ What was redacted is named by a number, or by an object, which throws: **fixed** in WWCP_POI `f8325c9` | WWCP_POI3 | `lifecycle-archive-refused-redacted-commit-marker-entity-id-number`, `-marker-entity-type-object` | low | new |
| [D81](#d81-archive-checkpoint-twice) | ✅ A checkpoint given twice beside an archive segment is taken; it threw in WWCP_POI3 before `f8325c9`: **fixed** in WWCP_POI.TS `30aa5e6` | WWCP_POI.TS, WWCP_POI3 before | `lifecycle-archive-refused-checkpoint-elsewhere-twice` | low | new |
| [D82](#d82-archive-redaction-below) | ✅ Redacting an entity leaves the commits that touch what is below it: **fixed** in WWCP_POI `f8325c9` and WWCP_POI.TS `120d067` | both | `lifecycle-archive-redacted-station-below-the-pool`, `-station-below-the-operator`, `-evse-below-the-station`, `-station-added-below-the-pool` | **high** (GDPR) | new |
| [D83](#d83-archive-redaction-again) | ✅ A segment redacted already is not redacted further in its base, without a word: **fixed** in WWCP_POI `95731e9` and WWCP_POI.TS `da07eb6` | both | `lifecycle-archive-redacted-again-station`, `-again-evse`, `-again-pool` | **high** (GDPR) | new |
| [D84](#d84-trust-anchor-url-as-written) | ✅ A trust anchor whose URL has a host or a port that is none, a control character or a backslash is taken: **fixed** in WWCP_POI.TS `da07eb6` | WWCP_POI.TS | `trust-anchor-url-host-…` (17), `-url-null-character`, `-control-1f`, `-control-7f`, `-next-line`, `-control-9f`, `-backslash`, `-backslash-after-host`, `-scanned-…`, `-also-at-port-0`, `-also-at-backslash`, `trust-anchor-qr-code-url-port-0`, `-url-backslash` | medium | new |
| [D85](#d85-network-urls-as-written) | ✅ A roaming network naming URLs its trust anchor would not take is taken: **fixed** in WWCP_POI.TS `da07eb6` | WWCP_POI.TS | `urls-identification-in-another-case`, `-space-in-path`, `-backslash-in-path`, `-next-line-in-path`, `-port-0`, `-port-leading-zero`, `-port-empty`, `-ipv6-zone` | medium (interop) | new |
| [D86](#d86-evtaler-time-after-9999) | ✅ EV Taler contract terms naming a time after the year 9999 are taken: **fixed** in WWCP_POI.TS `da07eb6` | WWCP_POI.TS | `evtaler-terms-pay-deadline-after-9999`, `-refund-deadline-after-9999`, `-refund-deadline-2-53` | low | new |
| [D87](#d87-trust-anchor-url-user) | ✅ A trust anchor whose URL names a user is taken: **fixed** in WWCP_POI `95731e9` and WWCP_POI.TS `30aa5e6` | both | `trust-anchor-url-user`, `-user-password`, `-user-empty`, `-user-like-a-host`, `-scanned-user`, `-also-at-user`, `trust-anchor-qr-code-url-user` | medium | new |
| [D88](#d88-archive-erased-statements) | ✅ The archived statements of what is erased are left as they are, and an erased one is not read; the `effectiveLastChanges` of the base go on naming it: **fixed** in WWCP_POI.TS `30aa5e6` | WWCP_POI.TS | `lifecycle-archive-redacted-statements-of-an-evse`, `-below-a-station`, `-below-the-pool`, `-given-in-another-order`, `lifecycle-archive-erased-statements`, `lifecycle-archive-redacted-effective-last-changes`; and 26 refusals | **high** (GDPR) | new |
| [D89](#d89-publication-id-control) | ✅ A publication identifier holding a control character from U+007F to U+009F is taken: **fixed** in WWCP_POI.TS `30aa5e6` | WWCP_POI.TS | `trustlist-refuse-curator-issuer-delete`, `-c1-control`, `-last-c1-control`, `-next-line-before`, `trustlist-refuse-witness-id-c1-control` | low | new |
| [D90](#d90-trust-anchor-host-ipv4) | ✅ A host whose last label is a number and which is no IPv4 address is taken, in a trust anchor and in the `urls` of a roaming network: **fixed** in WWCP_POI `95731e9` and WWCP_POI.TS `49d0e40` | both | `trust-anchor-url-host-ipv4-…` (11), `-url-scanned-host-ipv4-256`, `-url-also-at-host-ipv4-256`, `trust-anchor-qr-code-url-host-ipv4-256`; `urls-host-ipv4-256`, `-host-ipv4-leading-zero` | medium | new |
| [D91](#d91-epoch-recovery-abandoned-epoch) | ✅ An epoch recovery abandoning the epoch 4294967297 is taken as one abandoning the epoch 1: **fixed** in WWCP_POI `95731e9` | WWCP_POI3 | `lifecycle-recovery-refused-abandoned-epoch-2-32-plus-1` | medium | new |
| [D92](#d92-epoch-recovery-json-types) | ✅ An epoch recovery naming a number or a boolean for a text is taken; an object there, or an integer beyond 64 bits, throws: **fixed** in WWCP_POI `95731e9` | WWCP_POI3 | `lifecycle-recovery-refused-reason-number`, `-reason-boolean`, `-reason-object`, `-witness-signature-witness-number`, `-abandoned-epoch-beyond-64-bit`, `-anchor-sequence-beyond-64-bit` | low | new |
| [D93](#d93-evidence-record-epochs) | ✅ An evidence record of the source epoch 4294967297 is taken as one of the epoch 1, and so its target epoch: **fixed** in WWCP_POI `95731e9` | WWCP_POI3 | `lifecycle-evidence-refused-source-epoch-2-32-plus-1`, `-target-epoch-2-32-plus-2` | medium | new |
| [D94](#d94-evidence-record-json-types) | ✅ An evidence record naming a number or a boolean for a text of a signature is taken; an object for a text, or an integer beyond 64 bits, throws: **fixed** in WWCP_POI `95731e9` | WWCP_POI3 | `lifecycle-evidence-refused-signature-algorithm-number`, `-signature-role-boolean`, `-signature-value-number`, `-signature-signer-number` and 8 more | low | new |
| [D95](#d95-publication-policy-numbers) | ✅ A witness publication policy of a number beyond 64 bits throws instead of being refused: **fixed** in WWCP_POI `464e0a1` | WWCP_POI3 | `publicationPolicy-refused-organizations-beyond-64-bit`, `-clock-error-beyond-64-bit` | low | new |
| [D96](#d96-publication-times) | ✅ A time of a witness publication policy, a price publication receipt or a session price agreement is taken without milliseconds or with an offset: **fixed** in WWCP_POI `464e0a1` | WWCP_POI3 | `publicationPolicy-refused-notbefore-without-ms`, `-with-offset`, `-notafter-…`, `publicationReceipt-refused-observedat-…`, `-signedat-…`, `sessionPrice-agreement-chargingstarted-…`, `-signedat-…` (12) | medium (interop) | new |
| [D97](#d97-archive-redaction-of-the-network) | ✅ Redacting the roaming network itself, or its operator, gives the segment back with it, without a word: **fixed** in WWCP_POI.TS `b0bfe25` | WWCP_POI.TS, WWCP_POI3 before | `lifecycle-archive-refused-redact-network`, `-redact-network-operator` | medium (GDPR) | new |
| [D98](#d98-evidence-record-checkpoint-twice) | ✅ An evidence record naming a checkpoint twice, with two sequences, throws or is taken: **fixed** in WWCP_POI `6eb8473` and WWCP_POI.TS `b0bfe25` | both | `lifecycle-evidence-refused-checkpoint-twice`, `-checkpoint-twice-apart` | medium | new, decided: [O18](#o18-evidence-record-checkpoint-twice) |
| [D99](#d99-price-proof-signed-after-checkpoint) | ✅ A price inclusion proof of a price statement signed after the checkpoint naming it is taken, the price published: **fixed** in WWCP_POI `a5da46b` | WWCP_POI3 | `sessionPrice-publication-checkpoint-before-the-statement` | low | new |
| [D100](#d100-host-0x-or-ipv4-in-ipv6) | ✅ A host whose last label is `0x` alone, or an IPv6 address ending in an IPv4 address with a leading zero, is taken, in a trust anchor and in the `urls` of a roaming network: **fixed** in WWCP_POI.TS `b0bfe25` | WWCP_POI.TS | `trust-anchor-url-host-last-label-0x`, `-last-label-0x-dot`, `-ipv6-ipv4-leading-zero`; `urls-host-last-label-0x`, `-host-ipv6-ipv4-leading-zero` | low | new |
| [D101](#d101-trust-transition-checkpoints) | ✅ A trust transition whose `checkpoints` are no array is taken, as one without checkpoints: **fixed** in WWCP_POI `a5da46b` | WWCP_POI3 | `trustTransition-refused-checkpoints-object`, `-checkpoints-null` | low | new |
| [D102](#d102-first-checkpoint-of-another-network) | ✅ A trust transition opening an epoch whose first checkpoint names another roaming network is taken: **fixed** in WWCP_POI `a5da46b` and WWCP_POI.TS `6466929` | both | `trustTransition-refused-epoch-first-of-another-network` | low | new, decided: [O20](#o20-first-checkpoint-of-another-network) |
| [D103](#d103-consent-receipt-null) | ✅ A `null` instead of a customer consent receipt counts as none given, `not-proven` instead of `invalid`: **fixed** in WWCP_POI.TS `6466929` | WWCP_POI.TS | `customerConsentVerification-fails-null`, `consent-session-receipt-null` | low | new |
| [D104](#d104-provider-keys) | ✅ An e-mobility provider given as JSON is taken with keys that the content of a roaming network refuses: **fixed** in WWCP_POI.TS `6466929` and WWCP_POI `63d8132` | both, each other ones | `consentProvider-refused-*` but `-signing-keys-object` (7) | low | new, decided: [O21](#o21-provider-keys) |
| [D105](#d105-key-statement-written-otherwise) | ✅ A key statement or a certificate of a signing key given otherwise than it was signed is taken: its keys in another order, an identification as a number, a property nobody signed: **fixed** in WWCP_POI `293e5fc` | WWCP_POI3 | `chain-statement-refused-network-number-signed-as-text`, `-operator-number-signed-as-text`, `-keys-out-of-order-signed-in-order`, `-property-unknown-not-signed`, `-key-property-unknown-not-signed`; `trust-certificate-property-unknown-not-signed`, `-signing-key-property-unknown-not-signed` | low | new |
| [D106](#d106-key-statement-empty-id) | ✅ A key statement of a roaming network or an operator of an empty identification is taken: **fixed** in WWCP_POI.TS `c85fc3b` | WWCP_POI.TS | `chain-statement-refused-network-empty`, `-operator-empty` | low | new |
| [D107](#d107-proof-operator-keys) | ✅ The proof of a charging station is taken whose operator gives an identity key twice, or one naming an unknown property: **fixed** in WWCP_POI `293e5fc` and WWCP_POI.TS `c85fc3b` | WWCP_POI3 the first, WWCP_POI.TS the second | `trust-identity-key-twice`, `trust-identity-key-property-unknown` | low | new |
| [D108](#d108-key-statement-strict) | ✅ A key statement is taken with a property in a signature or an identity key POI does not know, an identity key naming `usages`, or spaces around an identification: **fixed** in WWCP_POI.TS `c85fc3b` and WWCP_POI `c4af040` | both, each other ones | `chain-statement-refused-signature-property-unknown`, `-key-property-unknown`, `-key-of-usages`, `-network-spaces`, `-operator-spaces` | low | new, decided: [O22](#o22-key-statement-not-said) |
| [D109](#d109-proof-operator-signing-keys) | ✅ The proof of a charging station is taken whose roaming network operator names `signingKeys`: **fixed** in WWCP_POI.TS `d8de3a2` and WWCP_POI `c4af040` | both; WWCP_POI3 refuses malformed ones | `trust-operator-signing-keys`, `-signing-keys-empty`, `-signing-keys-null`, `-signing-keys-property-unknown` | low | new, decided: [O25](#o25-proof-operator-signing-keys) |
| [D110](#d110-key-statement-chain-case) | ✅ A key statement is not followed whose roaming network or operator is that of the one before in another case: **fixed** in WWCP_POI.TS `c2d89f3` | WWCP_POI.TS | `chain-network-case`, `chain-operator-case` | low | new, decided: [O23](#o23-key-statement-case) |
| [D111](#d111-certificate-strict) | ✅ The proof of a charging station is taken with a certificate of a signing key naming a property POI does not know in its key, or spaces around the operator: **fixed** in WWCP_POI `c4af040` and WWCP_POI.TS `c2d89f3` | WWCP_POI.TS, the spaces both | `trust-certificate-signing-key-property-unknown`, `-operator-spaces`, `-besides-signing-key-property-unknown`, the 4 of `trustTransition-refused-from-certificate-*` and `-to-certificate-*` | low | new, decided: [O24](#o24-certificate-not-said) |
| [D112](#d112-transition-operator-as-held) | ✅ A trust transition is taken with an operator written otherwise than the content of a roaming network holds it: its identity keys or certificates out of their order, a property POI does not know, its JSON-LD context: **fixed** in WWCP_POI `1083bac` and WWCP_POI.TS `167ea03` | both | `trustTransition-refused-from-identity-keys-out-of-order`, `-from-certificates-out-of-order`, `-from-property-unknown`, `-from-context`, the same of `-to-`, `trustTransition-policy-out-of-order`, `-policy-of-vectors-out-of-order` | low | new, decided: [O26](#o26-operator-of-a-transition) |

In D1 to D6 WWCP_POI.TS refused what the vector says is to be refused, and WWCP_POI3 took it; in D7 it was the other way
round. D8, found by the histories the generator signs (`poi-histories.json`), was the other way round as well, and so
is D9, found by vectors of the certificates WWCP_POI3 refuses to read. All nine are fixed. D10, found by the vectors of
the QI-Digital documents of example A14 (`poi-qidigital.json`), was WWCP_POI3's again, and is fixed as well. D11 is
*csharp-review 23*, which WWCP_POI.TS shared: fixed in WWCP_POI in the same commit as D10, and in WWCP_POI.TS
`9153bc6`. D12, found by the vectors of EV Taler (WWCP_POI `ec3dace`, WWCP_POI.TS `0aaf713`), was WWCP_POI.TS's, and
is fixed in WWCP_POI.TS `37b34f2`. D13, a key written otherwise than POI writes it, which WWCP_POI3 took and wrote
again, was WWCP_POI3's, and is fixed in WWCP_POI `a425530`. D14, a conformity assessment body WWCP_POI3 refuses to
read, was WWCP_POI.TS's, and is fixed in WWCP_POI.TS `4ff1fc2`. D15, a version written otherwise than the content holds
it, which WWCP_POI3 took and wrote again, was WWCP_POI3's, and is fixed in WWCP_POI `3de830a` and `1de4dff`. D16,
found by the vectors of the verifier extensions (`poi-verifier.json`), was WWCP_POI.TS's: a price statement naming a
charging tariff not as `{operatorId}*T{suffix}`, which SPECIFICATION.md says since WWCP_POI `89c5fa3`; it is fixed in
WWCP_POI.TS `80afec7`. D17, the time zones of charging pools, was WWCP_POI.TS's, since SPECIFICATION.md names them
(WWCP_POI `d1c41ca`, deciding [O5](#o5-time-zones)), and is fixed in WWCP_POI.TS `9cc620a`. D18, found by probing the
elements of a price status, was WWCP_POI.TS's: restrictions of a tariff element naming a property their type does not
define, which SPECIFICATION.md 2 refuses; it is fixed in WWCP_POI.TS `ce88620`, with the elements of a price status
written as a charging tariff holds them, which SPECIFICATION.md 12.1 says since WWCP_POI `5a72313`
([D16](#d16-tariff-id), "Since WWCP_POI `5a72313`"). D19, found by the vectors of the key statements of an operator one
after the other (`keyStatementChains` of `poi-trust.json`), was WWCP_POI.TS's: a key statement signed also by a
key it does not name, which SPECIFICATION.md 8.6 passes over since WWCP_POI `5219653`; it is fixed in WWCP_POI.TS
`a48513a`. D20, found by WWCP_POI.TS probing who states a certificate against WWCP_POI3, was WWCP_POI.TS's too, and is
fixed in `2baa94b`, its vectors made after it. D21 and D22, found by reading the new verifiers of WWCP_POI.TS against
those of WWCP_POI3 (WWCP_POI `e8bf3c2`, WWCP_POI.TS `b9419c2`), were WWCP_POI.TS's and are fixed in `8eb3170`, in
WWCP_POI3's words. The same reading found seven more of WWCP_POI.TS, in `verifyCheckpointEvidenceRecord` and
`verifyEpochRecovery`, fixed in `c0c9e1e` before their ten vectors were made, so that none was a deviation pinned here:
a signature that does not verify passed over, not thrown on, as 14.13 says; one signed before the record was created
not counted; the operator trusted as at the `signedAt` of each signature, not at `createdAt`; revocations of signing
and identity keys; a renewal's `previousRecordDigest` in its own hash algorithm, as 14.13 says; a holder's signature
counted also where the operator's quorum is not required, and none without a target operator; and a witness of an
epoch recovery counted only within its `signedAt` and `validUntil` (`lifecycle-evidence-*` and
`lifecycle-recovery-refused-witness-signed-outside-window`). D23 and D24, two more of that reading WWCP_POI.TS kept,
stricter than 14.13, were WWCP_POI.TS's; Achim decided 14.13 as it stands, and WWCP_POI.TS dropped both checks in `514af08`.
D25 to D28 were found when WWCP_POI3 took the reader of WWCP_POI.TS over (WWCP_POI `731f02d`) and probed with both:
D25, WWCP_POI3's, a number Newtonsoft read after POIJSON checked it, is fixed in WWCP_POI `88cc78a`, whose POIJSON
builds every value itself; D26 to D28, WWCP_POI.TS's, an unpaired surrogate kept as read where Styx writes U+FFFD, are
fixed in WWCP_POI.TS `9373312`, Achim's decision: its reader takes an unpaired surrogate as U+FFFD. D29 to D39 are the parity decisions
Achim made for WWCP_POI.TS 0.8.0 (2026-12-13, `docs/parity-decisions-0.8.0.md` of WWCP_POI.TS): where the two
differed, he decided which is right, and the vectors were made before the fixes. D29 to D35, D37 and D38 are WWCP_POI3's;
all are fixed, D38 in WWCP_POI `aa474ac`, the others in WWCP_POI `62ca911`. D36 was WWCP_POI.TS's and is fixed in WWCP_POI.TS `d9bccbd`. D39, P12, is
WWCP_POI.TS's: it dropped its check of a declared algorithm until the specification named the algorithms, which
WWCP_POI `62ca911` does, and checks again: fixed in WWCP_POI.TS `487d9b9`. D40, found by WWCP_POI Analyse writing the calibration laboratories (2026-12-20), was WWCP_POI.TS's and is fixed in WWCP_POI.TS `77a31ba`: what "compared without case" means beyond ASCII, which Achim decided as WWCP_POI3 compares, `StringComparison.OrdinalIgnoreCase`. D41, found by WWCP_POI.TS comparing its ownership checks with WWCP_POI3 9634070 on generated cases (2026-12-22), was WWCP_POI.TS's and is fixed in WWCP_POI.TS `d889c35`, which its vector was made after; WWCP_POI.TS 0.9.0 still has it. D42 to D48, found by the vectors of what the commits, checkpoints and snapshots of a history are refused for (2026-12-28), and D49, which SPECIFICATION.md 11.2 decided the same day: D42 and D47 are WWCP_POI3's, fixed in WWCP_POI `9826377`, the others are WWCP_POI.TS's, D43 to D46 and D48 fixed in WWCP_POI.TS `007391e`, D49 in `b4b6e70`, and so is D50, found by WWCP_POI.TS fixing D46, which Achim decided as WWCP_POI3 does (11.3 since WWCP_POI `cf40bd9`). D51 to D55, found by the vectors of what a trust list and historical meter evidence are refused for (2026-12-28), are open: D51 and D53 are WWCP_POI3's, D52, D54 and D55 WWCP_POI.TS's. D56, how a URL is normalized before it is hashed, was the open point of O9; Achim decided it the same day, as the WHATWG URL standard serializes it, which WWCP_POI.TS does: it is WWCP_POI3's and open, and SPECIFICATION.md does not say it yet. Two decisions needed no deviation: a byte sequence that is no UTF-8 both refuse
(`invalidUTF8Inputs` of `poi-canonical-json.json`, "Invalid UTF-8 in JSON document" since WWCP_POI `62ca911`), and the long-term evidence of checkpoints and
the trusted archive of WWCP_POI.TS (P9, P10), which WWCP_POI3 verifies since WWCP_POI `aa474ac`
(`CheckpointEvidenceChain`, `TrustedArchiveSegment`): their vectors `require` the capabilities `evidenceChain` and
`trustedArchive`, which both harnesses declare, and the XML calibration certificates of the PTB `ptbCalibrationCertificate`. Of the 4383 vectors, WWCP_POI3 runs all,
WWCP_POI.TS all but 11 - WWCP_POI3 alone signs the 8 signatures of section 6 again from
their private seeds, which WWCP_POI.TS verifies only, and alone takes further change set signatures of a commit it holds
- and both agree on every one of them (see
[What both do alike](#what-both-do-alike)). A third difference read in the code was none:
`status-avail-refuse-statement-signed-after-checkpoint` shows that both refuse a status statement signed after the
checkpoint that includes it, WWCP_POI3 in `VerifiedStatusAvailability`, WWCP_POI.TS in `StatusStatementProof.verify`,
both as "Status statement '...' was signed after checkpoint '...' was created!" ([O6](#o6-reasons)). Among them are the 13 replays of `poi-histories.json`
WWCP_POI.TS left to WWCP_POI before: the references a version holds, which it checks since `813e1d7`, and the changes of
a group of an e-mobility provider and of a grid connection point, which it applies since `1946013`.

Observations that are no deviation between the two, but worth knowing, follow at the end:
[O1](#o1-internal-reader) to [O5](#o5-time-zones), [O6](#o6-reasons), the refusals each words its own way,
[O7](#o7-ordinal-ignore-case), what `OrdinalIgnoreCase` folds on which platform, and
[O8](#o8-final-checkpoint-not-of-the-head), a final checkpoint that is not of the head, decided since, and
[O9](#o9-spelling-of-texts-and-urls), what a trimmed text is and which hosts a URL may name, and
[O10](#o10-session-past-the-tariff), a session running past the `validUntil` of its tariff, decided since (D62), and
[O11](#o11-equal-power-limits), a tariff element whose least and greatest power are one, decided since, and
[O12](#o12-zero-energy-and-duration), one whose energy or duration is limited to 0, decided since (D63), and
[O13](#o13-reading-a-trust-anchor), how leniently a trust anchor is read, decided since (D68 to D70), and
[O14](#o14-taler-time-after-9999), a time of GNU Taler after the year 9999, decided since (D86), and
[O15](#o15-erasing-with-children), what the redaction of an archive segment leaves of the children of what it erases, decided since (D82), and
[O16](#o16-redacting-again), redacting a segment that is redacted already, decided since (D83), and
[O17](#o17-user-information-in-a-trust-anchor), a trust anchor whose URL names a user, or a host that is a number and no IPv4 address, decided since (D87, D90).


<a id="d1-lenient-json"></a>
## D1. ✅ The JSON reader for hashing takes what is no JSON

**Vectors:** `refuse-trailing-comma-array`, `refuse-trailing-comma-object`, `refuse-comment`, `refuse-single-quotes`,
`refuse-unquoted-name`, `refuse-leading-zero`, `refuse-hex-number`, `refuse-raw-control-character`,
`refuse-second-value` (`poi-canonical-json.json`, `invalidInputs`).

**Where:** `WWCP_POI3/DataStructures/POIJSON.cs` (`Read`, `ReadFrom`): a Newtonsoft `JsonTextReader` with
`DateParseHandling.None`, `FloatParseHandling.Decimal` and `DuplicatePropertyNameHandling.Error`, and, when the
document holds decimals, a second pass over them with `System.Text.Json`. Both are right about what they check;
Newtonsoft is lenient about the rest.

What WWCP_POI3 reads, and how it hashes it:

| Input | Taken as | Canonical JSON |
|---|---|---|
| `[1,]`, `{"a":1,}` | `[1]`, `{"a":1}` | the same |
| `{"a":1/* a comment */}` | `{"a":1}` | `{"a":1}` |
| `{'a':1}`, `{a:1}` | `{"a":1}` | `{"a":1}` |
| `[01]` | `[1]` | `[1]` |
| `[0x10]` | `[16]` | `[16]` |
| `["a<TAB>b"]` (a raw tab) | `["a\tb"]` | `["a\tb"]` |
| `{"a":1} {"b":2}` | `{"a":1}`, the rest dropped | `{"a":1}` |

WWCP_POI.TS refuses all of them, as RFC 8259 does (Styx section 1: "A JSON document is a tree … (RFC 8259)").
`NaN`, `Infinity`, `+1`, `.5`, `1.`, `\x41`, unclosed documents and empty texts both refuse.

**Why it matters:** what a server takes, it hashes and signs as its canonical form, so the leniency does not break a
signature; it makes the two implementations disagree on what is a valid request. A change set, a commit or a price
statement posted to a C# server in one of these forms is taken there and refused by every TypeScript client and server
given the same bytes. `0x10` and `01` are the sharp edges: other readers take them as 16 and 1, as octal 8 and 1, or
refuse them. And `{"a":1} {"b":2}` drops what follows the first value **silently**: a body of two documents is taken as
its first.

**Fix:** let `POIJSON.Read` refuse what RFC 8259 refuses - e.g. read with `System.Text.Json`'s `Utf8JsonReader`
(strict by default, no comments, no trailing commas) and build the `JToken` from it, or check the whole text with it
first, as `CheckDecimals` already does for the decimals, and refuse anything but whitespace after the first value.

**Fixed** in WWCP_POI `2c90847`, as SPECIFICATION.md section 1 says now: `POIJSON.Read` checks every text, not
only one with decimals, with `System.Text.Json`'s `Utf8JsonReader` as RFC 8259 writes JSON - no comments, no trailing
commas, nothing but whitespace after the first value - in the same pass that checks the decimals, a stream of a store as
well. `ReadFrom`, for a WebSocket message, checks its first value and leaves what follows to its caller, which refuses
it. Both implementations refuse all nine vectors.


<a id="d2-proof-revision"></a>
## D2. ✅ A station proof may name another revision than its attestations

**Vector:** `stationProof-revision` (`poi-refusals.json`): the station proof of `DE*GEF*E1*1` of the frozen run with
its `revision` changed, its `commitId` not.

**Where:** `WWCP_POI3/Proofs/RoamingNetworkProof.cs`, `AttestationsOf`: an attestation counts when its
`roamingNetworkId`, `commitId`, hash algorithm and validity fit; its `revision` is not compared with the proof's.
WWCP_POI.TS compares `roamingNetworkId`, `commitId`, `revision` and the hash algorithm (`ChargingStationProof.verify`).

**Why it matters:** the commit identifies its revision, so no other version is taken. But the revision the proof names
is shown to whoever checks it (`RoamingNetworkProof.Revision`), and is not what anybody signed.

**Fix:** compare `attestation.Revision` with `Revision` where the proof names one, as with `CommitId`.

**Fixed** in WWCP_POI `2c90847`, as SPECIFICATION.md 8.4 says now: an attestation counts for a proof only where
it names the commit and the revision the proof names. Both implementations refuse `stationProof-revision`.


<a id="d3-future-attestation"></a>
## D3. ✅ An attestation counts before it was signed

**Vectors:** `stationProof-before-signed` (`poi-refusals.json`), the station proof of the frozen run checked one second
before its attestations were signed, its key statement and certificates already valid; `trust-future`
(`poi-trust.json`), the same with signatures of the keys of SPECIFICATION.md section 6.

**Where:** `WWCP_POI3/History/RoamingNetworkAttestation.cs`, `IsValidAt`: `!ValidUntil.HasValue || Timestamp <=
ValidUntil`, nothing about `signedAt`. WWCP_POI.TS: `signedAt <= at && (validUntil === undefined || at <= validUntil)`.

**Why it matters:** *csharp-review 7*, now shown with data: an offline verifier takes an attestation that claims a time
after the one it is checked at. Together with keys checked at the attestation's own `signedAt`, a back-dated or
forward-dated attestation is taken as now.

**Fix:** `IsValidAt` requires `SignedAt <= Timestamp` (SPECIFICATION.md 8.5 should say so; the vector names its basis
"proposed").

**Fixed** in WWCP_POI `be07037` (SPECIFICATION.md 8.5, Validity, and 8.6): an attestation is valid from its `signedAt`
to its `validUntil`, which it gives, at most 24 hours later, and its signing key counts when it is valid when it attested
and at the time the proof is checked. Both implementations refuse `stationProof-before-signed` and `trust-future`; the
new vectors `trust-a-day` (taken), `trust-too-long` and `trust-key-ended` (refused) hold both to the rest of
*csharp-review 7*, and `trust-no-valid-until` is refused by both ([O4](#o4-no-valid-until)).


<a id="d4-subject-attestation"></a>
## D4. ✅ An attestation of a subject counts for the whole proof

**Vector:** `trust-subject` (`poi-trust.json`): the quorum of `DE*RNO` is two holders; Alpha attests the root, Beta only
the digest of `DE*GEF` (`"subject": {"entityType": "ChargingStationOperator", "entityId": "DE*GEF", "digest": …}`).

**Where:** `WWCP_POI3/Proofs/RoamingNetworkProof.cs`, `AttestationsOf` and the quorum count of `Verify`: root and
subject attestations are counted together. WWCP_POI.TS counts root attestations only.

**Why it matters:** *csharp-review 6*, now shown with data. A subject attestation attests one entity; counted for the
proof, it vouches for everything the proof gives above that entity as well - the name of the network, its operator, the
manufacturers and models, the transparency software. With a quorum of one, a subject attestation alone verifies the
whole proof.

**Fix:** count a subject attestation for its subject only, never for the proof.

**Fixed** in WWCP_POI `6e469a0` (SPECIFICATION.md 8.4 and 8.5): only attestations of the root count for the proof;
`VerifySubject` verifies the operator a subject attestation names, as the proof gives it, and nothing above it. Both
implementations refuse `trust-subject`.


<a id="d5-attestation-role"></a>
## D5. ✅ The role of an attestation is not checked

**Vector:** `trust-role` (`poi-trust.json`): Beta attests the root with its certified signing key of `DE*RNO`, in the
role `witness`.

**Where:** `WWCP_POI3/Proofs/RoamingNetworkProof.cs`: `role` and `signer` of attestations are not checked. WWCP_POI.TS
counts attestations in the role `roamingNetworkOperator` only.

**Why it matters:** *csharp-review 6*. The role is signed, so nobody else can change it; but an attestation its signer
made as something else - a witness, a charging station operator attesting its own node - counts as one of the roaming
network operator.

**Fix:** count attestations in the role `roamingNetworkOperator` only.

**Fixed** in WWCP_POI `6e469a0` (SPECIFICATION.md 8.5): attestations of the root count for the proof in the role
`roamingNetworkOperator` only. Both implementations refuse `trust-role`.


<a id="d6-foreign-operator"></a>
## D6. ✅ A proof's certificates and key statement may name another roaming network operator

**Vectors:** `trust-certificate-operator` (the certificate of Beta's signing key names `DE*XYZ`) and
`trust-statement-operator` (the key statement names `DE*XYZ`), `poi-trust.json`.

**Where:** `WWCP_POI3/Proofs/RoamingNetworkProof.cs`, `Verify`: the `roamingNetworkOperatorId` of the certificates and
of the key statement is not compared with the operator the proof gives; the check of a full version
(`RoamingNetworkOperator`) does compare them. WWCP_POI.TS compares both in `ChargingStationProof.verify`.

**Why it matters:** *csharp-review 19*. The certificate is signed by a trusted identity key, so this needs a holder of
the quorum; but a statement or certificate that holder made for another operator, e.g. of another roaming network
sharing the holder, is taken as one of this operator.

**Fix:** refuse, in `Verify`, a key statement or certificate of another operator than the proof's.

**Fixed** in WWCP_POI `65e658d`, as SPECIFICATION.md 8.6 requires: `Verify` refuses a key statement of another operator
than the one the proof gives, in the words of WWCP_POI.TS, and counts no attestation by a signing key certified for
another one. Both implementations refuse `trust-certificate-operator` and `trust-statement-operator`.


<a id="d7-certificate-twice"></a>
## D7. ✅ A certificate may name a hardware revision or firmware version twice

**Vectors:** `version-text-certificate-twice` (the certificate `PTB:2026-0017` names the hardware revision `2.1`
twice) and `version-text-certificate-energy-meter-twice` (the energy meter `PTB:2026-0042` was issued with names it
twice), `poi-refusals.json`: the head of the frozen run so changed, without its `eTags`.

**Where:** WWCP_POI.TS `src/network/versionTexts.ts`, `invalidCertifiedVersion`: it refuses a hardware revision or
firmware version of a certificate, and of the energy meters it was issued with, that is no text, empty, or beginning or
ending with whitespace, but takes one given twice ("A certificate may name one twice"), and `tests/versionTexts.test.ts`
expects so. WWCP_POI3 takes them through `ModelVersions.Of`, as the versions of a model (`ConformityCertificate` and
`CertifiedEnergyMeter` of WWCP_POI2), and refuses one given twice: "A hardware revision of the certificate
'PTB:2026-0017' must not be given twice!". `docs/ConformityAssessmentBody.md` of WWCP_POI says "each once".

**Why it matters:** low. Both calculate the same, as the content keeps these arrays as given (SPECIFICATION.md
section 2); but WWCP_POI.TS takes a roaming network version that WWCP_POI refuses to read, and that no WWCP_POI server
holds.

**Fix:** refuse, in `invalidCertifiedVersion`, a hardware revision or firmware version given twice, in the words of
WWCP_POI, and turn the test round.

**Fixed** in WWCP_POI.TS `b9c786e`: `invalidCertificateVersion` refuses a hardware revision or firmware version a
certificate or an energy meter it was issued with names twice, in the words and in the order of WWCP_POI - the texts of
the certificate, each energy meter with its texts and then its versions twice, and last the certificate's versions twice
-, and so does `invalidModelVersion` for a model, once both its arrays were read. Both implementations refuse
`version-text-certificate-twice` and `version-text-certificate-energy-meter-twice`.


<a id="d8-expired-signature"></a>
## D8. ✅ A change set signed, besides by its owner, by a key not valid at its `createdAt` is taken

**Vector:** `key-expired-besides` (`poi-histories.json`): the EVSE `DE*GEF*E1*1` of `history-parties` changes, its
change set signed by the signing key of `DE*GEF` for infrastructure and, besides, by another one of `DE*GEF` for
infrastructure that expired half a minute before its `createdAt`. Its control, signed by the first key alone, is taken
by both; signed besides by a valid key of another party, it is taken by both as well (`signature-of-another-party`).

**Where:** WWCP_POI.TS, `src/history/apply.ts`, `checkOwnership`: every signature must verify, by a key of a party of
the version or by a new identity key of one of its changes; whether the key is valid at `createdAt` is asked only of the
keys counted for an owner (`signedValid`). Its comment says more: "every signature valid, by a key of a party of the
version valid at `createdAt` or by a new identity key of one of its changes". WWCP_POI3,
`WWCP_POI3/RoamingNetwork/RoamingNetwork.Ownership.cs`, `TryGetSigners`, does so: "Signature 1: the key '…' of the
ChargingStationOperator 'DE*GEF' is not valid at 2026-10-18T08:08:00.000Z!".

**Why it matters:** the extra signature gives nobody anything, the valid one of its owner decides. But the two take
different histories: a change set a C# server refuses, a TypeScript verifier replaying the history takes, and with
`notBefore` the same holds for a key not valid yet. SPECIFICATION.md says it of a change set waiting (4.2: "every
signature it has is valid by a key of that version valid at its `createdAt` and when it takes it, or by a new identity
key of one of its changes"); of every change set 4.1 says only "Every signature MUST be by a key of a party, or by a new
identity key": the vector names its basis "proposed" for a commit.

**Fix:** `checkOwnership` refuses a signature by a key of a party that is not valid at `createdAt`, as its comment says
and as WWCP_POI3 does; a new identity key proving its possession stays exempt, its `notBefore` may still be to come
(4.1). SPECIFICATION.md 4.1 could say it of every change set.

**Fixed** in WWCP_POI.TS `e2b66b6`: every signature by a key of a party of the version is by one valid at the
`createdAt` of the change set, also one besides the signatures of its owners, refused otherwise in the words of
WWCP_POI3 ("Signature 1: the key '…' of the ChargingStationOperator 'DE*GEF' is not valid at
2026-10-18T08:08:00.000Z!"); a new identity key may still be one valid later (`tests/ownership.test.ts`). Both
implementations refuse `key-expired-besides`, and `key-expired` in the same words, which both name as `reason` now.
SPECIFICATION.md 4.1 says it of a change set waiting only; the basis of the vector stays "proposed" for every one.


<a id="d9-certificate-malformed"></a>
## D9. ✅ A certificate WWCP_POI3 refuses to read is taken

**Vectors:** 16 of the `version-certificate-*` (`poi-refusals.json`; the other two are S36's): the head of the frozen run, without its `eTags`,
with one of its two certificates changed - `PTB:2026-0017`, for the energy meter model `KDM-500` of `KERNBERG`, or
`PTB:2026-0042`, for the charging station model `GD-DC300` of `GraphDefined`, issued with `KDM-500`. WWCP_POI3 refuses
each in the words its `reason` names:

| Vector | The certificate | WWCP_POI3 |
|---|---|---|
| `version-certificate-model-none` | `PTB:2026-0017` names no model | "The certificate 'PTB:2026-0017' must be for either a charging station model or an energy meter model!" |
| `version-certificate-model-both` | `PTB:2026-0017` names `GD-DC300` of `GraphDefined` as well | the same |
| `version-certificate-model-without-manufacturer` | `PTB:2026-0042` names `GD-DC300` without its manufacturer | "… must name the charging station model it is for with its manufacturer!" |
| `version-certificate-manufacturer-without-model` | `PTB:2026-0017` names `KERNBERG` without its model | "… must name the energy meter model it is for with its manufacturer!" |
| `version-certificate-hardware-revisions-none` | `PTB:2026-0017` names `[]` | "… must name at least one hardware revision of its model!" |
| `version-certificate-firmware-versions-none` | `PTB:2026-0042` names none | "… must name at least one firmware version of its model!" |
| `version-certificate-document-url-relative` | `PTB:2026-0017` names `certificates/PTB-2026-0017.pdf` | "documentURL: expected an absolute URL." |
| `version-certificate-legislation-empty` | `PTB:2026-0042` names `" "` | "A legislation must not be empty." |
| `version-certificate-validity-reversed` | `PTB:2026-0017` ends a millisecond before it begins | "notBefore must not exceed notAfter." |
| `version-certificate-release-none` | `PTB:2026-0017` names no release | "A document must identify at least one software release." |
| `version-certificate-release-twice` | `PTB:2026-0042` names `GraphDefined:chargy-1.5.0` verified twice | "Empty or duplicate TransparencySoftware reference." |
| `version-certificate-release-both` | `PTB:2026-0042` names it compatible as well, as `GRAPHDEFINED:CHARGY-1.5.0` | "A release cannot be both verified and merely compatible in the same document." |
| `version-certificate-energy-meters-of-meter-model` | `PTB:2026-0017`, of an energy meter model, names `KDM-500` as an energy meter it was issued with | "The certificate 'PTB:2026-0017' of an energy meter model names no energy meters!" |
| `version-certificate-energy-meter-twice` | `PTB:2026-0042` names `KDM-500` again, as `kdm-500` | "The energy meter model 'KDM-500' of 'KERNBERG' must not be given twice in the certificate 'PTB:2026-0042'!" |
| `version-certificate-energy-meter-hardware-revisions-none` | its energy meter names `[]` | "The certified energy meter model 'KDM-500' of 'KERNBERG' must name at least one hardware revision!" |
| `version-certificate-energy-meter-firmware-versions-none` | its energy meter names none | "… must name at least one firmware version!" |

**Where:** WWCP_POI3 reads a certificate through `ConformityCertificate` and `CertifiedEnergyMeter` of WWCP_POI2:
`StrictJSON.Link` refuses a `documentURL` that is not absolute, the constructors refuse the rest. WWCP_POI.TS reads of a
certificate its identification (unique in the roaming network), who states it (`src/history/apply.ts`) and the texts of
its versions (`src/network/versionTexts.ts`, D7), nothing else of its shape: it takes all 16. `docs/ConformityAssessmentBody.md`
of WWCP_POI says each rule, and the generator quotes it: "For exactly one model …, each with its manufacturer",
"Mandatory, at least one", "Absolute", "not before `notBefore`", "At least one release in both lists together; a release
not in both, not twice, not empty", "each model once", "A certificate for an energy meter model names none".

**Why it matters:** low. A certificate enters a version only by a change set its body, or the roaming network operator
in its place, signs, and no WWCP_POI server holds one of these; but WWCP_POI.TS takes a roaming network version that
WWCP_POI refuses to read, and a station proof gives its verifier the certificates as they are.

**Fix:** refuse them where `RoamingNetwork.parse` refuses the texts of D7, in the words of WWCP_POI3 and in its order:
first what it reads as the arguments of a certificate - the texts of its versions, each energy meter it was issued with
(its texts, its versions twice, at least one of each), its `documentURL` - then what the constructor checks: the model,
the versions twice, at least one of each, the legislation, the validity, the releases, the energy meters.

**Fixed** in WWCP_POI.TS `1f0d9c7`: `src/network/certificates.ts`, `invalidCertificates`, which
`RoamingNetwork.parse` checks after `invalidVersionText`, also for the version a change set leads to, reads a certificate
as `ConformityCertificate.TryParse` does, in its words and in its order: first its arguments, by their path after the
certificate - the JSON types of its model, the texts of its versions (moved there from `versionTexts.ts`, in the same
words), its releases (not empty once trimmed), each energy meter it was issued with (an object, of a manufacturer and a
model, its texts, its versions twice, at least one of each), the types of its document number and URL, an absolute
`documentURL`, timestamps with an explicit offset, the type of its legislation -, then what the constructor checks: the
model, the versions twice, at least one of each, the legislation, `notBefore` not after `notAfter` to the tick, the
releases each once (ordinally, once trimmed, as `References` compares them), at least one, none both verified and
compatible (without case), the energy meters of a charging station model only, each model once - of those named twice
the one named first, as `GroupBy` gives it. `tests/certificates.test.ts` holds it, and the order. Both implementations
refuse all 16 `version-certificate-*`, in the words their `reason` names.

**Not covered:** WWCP_POI3 reads a certificate strictly, as every entity (`StrictJSON`): an unknown property, a
property of another JSON type, a timestamp without its offset is an error; WWCP_POI.TS takes them, of every entity but
the properties of a certificate it reads since D9 - an unknown property also there. No vector holds it yet, as it is
not of certificates alone. And WWCP_POI3 compares the releases of a certificate for being
named twice ordinally (`References`), though without case for being both verified and compatible
(`TransparencySoftware_Id`), as releases are compared: by its code, `GraphDefined:chargy-1.5.0` and `GRAPHDEFINED:CHARGY-1.5.0` both verified are
taken, against "not twice", and WWCP_POI.TS takes them as well, as WWCP_POI3 does. A refusal vector can not say it
while both take it.



<a id="d10-text-of-no-language"></a>
## D10. ✅ A text of a QI-Digital document in no language, or one that is no text, is left out while reading

**Vectors:** `qid-calibration-text-of-no-language` and `qid-calibration-text-not-a-text` (`poi-qidigital.json`): the
calibration certificate `DCC-2026-0815` of `EM-LAB` as example A14 published it, the name of its measurement given in
`"xx"` as well, no language, or with the number 5 as its text in `"de"`. WWCP_POI.TS refuses each ("'xx' is no
language!", "the text in 'de' must be a text!"); WWCP_POI3 takes both, and verifies the signature.

**Where:** WWCP_POI3 reads the texts of a QI-Digital document with `POIJSON.TryParseI18N`, that is with
`ImmutableI18NString.TryParse` of Styx, which leaves out without a word a key that is no language of `Languages` and a
value that is no string. A QI-Digital document is signed as WWCP_POI3 writes it again from what it read
(`AQIDigitalDocument`: its context, its content and its signature without its value), so what it left out is no part of
what the signature covers: the text in `"xx"` verifies, and travels with the signed certificate, unsigned - what
`QIDigitalJSON.TryOnly` refuses an unknown property for. WWCP_POI.TS refuses both while reading
(`src/qidigital/json.ts`, `i18nOf`), and takes a language written in upper case, `EN`, as `en`. WWCP_POI.TS
found it reading the C# code; the vectors show it. Names of WWCP_POI3 are read strictly, both refuse a performance
location written `customer` or `1` alike (`POIJSON.TryParseEnum`: no case ignored, the name as it is written).

**Why it matters:** low. A reader of WWCP_POI3 shows nothing of the text it left out; a reader that shows the document
as it was handed out shows a text nobody signed, beside a valid signature.

**Fix:** refuse a key that is no language and a value that is no string where WWCP_POI3 reads the texts of a QI-Digital
document, in the words of WWCP_POI.TS: "'xx' is no language!", "the text in 'de' must be a text!".

**Fixed** in WWCP_POI `bbe8fb8`: `QIDigitalJSON.TryParseI18N` reads the texts of every QI-Digital document and part,
and the conditions of a certificate of conformity, refusing a key that is no language - also `1`, a language by its
number, which `Enum.TryParse` takes -, a value that is no text and a language given twice, in the words of WWCP_POI.TS;
`EN` is still `en`. Both refuse both vectors for what they are about.

**Not covered:** the texts of the entities of a roaming network are read by `POIJSON.TryParseI18N` as before; whether a
text left out there passes the ETags of a version, no vector shows yet.


<a id="d11-station-serial-number"></a>
## D11. ✅ The calibration certificate of a charging station is compared with its own serial number

**Vectors:** `qid-calibration-station-replaced` and `qid-calibration-station-without-serial-number`
(`poi-qidigital.json`): a calibration certificate of the charging station `DE*GEF*S2` - the certificate of the meter of
the run, for the station instead: its manufacturer, model, hardware revision and firmware version those of its template
`DE*GEF*ST_AC`, its serial number `GD-AC44-2026-0002` -, signed by the generator with an Ed25519 key of its own for
certificates, which QA patched gives EM-LAB besides its keys (the keys of the run are private). Checked against QA with
the station of the serial number `GD-AC44-2026-0003`, replaced since, and with the station of none. WWCP_POI3 refuses
both ("The charging station 'DE*GEF*S2' has the serial number 'GD-AC44-2026-0003', not 'GD-AC44-2026-0002'!", and
`''` for none); WWCP_POI.TS takes both. Their control, `qid-calibration-station`, the station of the certificate's
serial number, both take, and both refuse `qid-calibration-station-key-of-no-laboratory`, the certificate against QA
without the generator's key.

**Where:** `QIDigitalItem.verify` of WWCP_POI.TS (`src/qidigital/parts.ts`) builds the station of the roaming network as
`ofChargingStation(station, this.serialNumber)`, with the serial number of the certificate itself, as WWCP_POI3 did
before `bbe8fb8` (*csharp-review 23*): the two never differ. A charging station has a serial number of its own in the
roaming network, as its manufacturer marked it, and no template gives it.

**Why it matters:** low. A calibration certificate is one of a single instrument: taken for any station of the same
identification, model and versions, it still counts for a station replaced by another one.

**Fix:** take the serial number the roaming network gives the station, as `ofEnergyMeter` does the meter's
(`QIDigitalItem.Of(ChargingStation)` of WWCP_POI3 since `bbe8fb8`), in the same words; then remove D11 from
`DEVIATIONS` of the generator.

**Fixed** in WWCP_POI.TS `9153bc6`: `QIDigitalItem.ofChargingStation(station)` takes the serial number the roaming
network gives the station, and `verify` compares the certificate with it, in the words of WWCP_POI3. Both refuse both
vectors for what they are about.


<a id="d12-party-key-usage"></a>
## D12. ✅ A version whose charging station operator names a signing key of an unknown usage is taken

**Vectors:** `version-key-usage-unknown` (`poi-refusals.json`): the head of the frozen run, without its `eTags`, a
signing key of `DE*GEF` naming the usage `zzz` after `priceStatements` and `tariffs`. WWCP_POI3 refuses it ("Invalid
signing key '…': The usage 'zzz' of the public key '1cf5b42e…' is unknown: it is one of certificates, infrastructure,
models, party, payments, priceStatements, software, tariffs!"); WWCP_POI.TS takes it.

**Where:** WWCP_POI3 reads the keys of every party with the version they are part of (`POIPublicKey`, its usages
`POIKeyUsages`). `RoamingNetwork.parse` of WWCP_POI.TS (`src/network/roamingNetwork.ts`) reads the keys of the roaming
network operator only; those of a party it reads where it uses them - applying a change set (`src/history/apply.ts`),
verifying a price statement, a station proof or a QI-Digital document - with `POIPublicKey.parse` (`src/keys.ts`),
which refuses an unknown usage, in the words of WWCP_POI3. Found by the vectors of EV Taler (WWCP_POI `ec3dace`,
WWCP_POI.TS `0aaf713`), which adds the usage `payments`; it is older than EV Taler: WWCP_POI.TS `7e8949f` takes the
vector as well.

**Why it matters:** low. A key of an unknown usage signs nothing in either implementation, and WWCP_POI.TS refuses it
the first time it reads the keys of its party; but it takes a roaming network version that WWCP_POI refuses to read.

**Fix:** read the keys of every party where `RoamingNetwork.parse` reads the version, with `POIPublicKey.parseAll`, in
the words the vector's `reason` names; then remove D12 from `DEVIATIONS` of the generator.

**Fixed** in WWCP_POI.TS `37b34f2`: `RoamingNetwork.parse` reads the keys of every party, and the identity keys of the
roaming network operator, as WWCP_POI3 reads them wherever it reads a party (`invalidPartyKeys`,
`src/network/partyKeys.ts`; `POIPartyKeys.TryParse`, then `POIPartyKeys.Check`), in its order and its words: the
parties as `RoamingNetwork.TryParse` reads them, charging station operators last; every key as `POIPublicKey.parse`
reads it ("Invalid signing key '…': …"), then none twice, none both a signing and an identity key, no identity key
naming usages. `tests/partyKeys.test.ts` holds it. Both refuse `version-key-usage-unknown` for what it is about.

**Not covered:** a probe of WWCP_POI.TS with 47 variants of the keys of every party and of the roaming network
operator, against WWCP_POI3 `ec3dace`, found 40 alike in the same words, and besides, no vector holds yet:

- five keys both refuse, within the same frame in other words - without `@id` or `key`, a `key` that is no Base64,
  `notBefore` after `notAfter`, another `@context`: worded alike since WWCP_POI.TS `f13cdff`, which reads a key in the
  words and the order of `POIPublicKey.TryParse`;
- two keys WWCP_POI3 takes and WWCP_POI.TS refuses: a `notAfter` of a date only, or with an offset, now
  [D13](#d13-written-forms), with a timestamp `null` and a key in CBOR that is not deterministic;
- keys not in the order of their identifications, and an empty `signingKeys`, both take; WWCP_POI3 writes them sorted
  and without the empty array.


<a id="d13-written-forms"></a>
## D13. ✅ A key written otherwise than POI writes it is taken, and written again

**Vectors:** `version-key-not-after-offset`, `version-key-not-after-date`, `version-key-not-after-null` and
`version-key-cbor-not-deterministic` (`poi-refusals.json`): the head of the frozen run, the signing key `1cf5b42e…` of
`DE*GEF` for price statements and tariffs written otherwise - its `notAfter`, `2027-10-27T17:20:49.271Z`, as the same
instant with the offset `+02:00`, as the date `2027-10-27` or as `null`; its COSE key with the label 1 (kty) in two
bytes, `0x18 0x01`: the same key, in CBOR that is not deterministic. The first and the last keep the `eTags` of the
version as published, the other two, another content, leave them out. WWCP_POI.TS refuses all four ("The notAfter of
the key '…' must be written as yyyy-MM-ddTHH:mm:ss.fffZ, not '…'!", "… must be a text!", "Invalid COSE key: Invalid
deterministic CBOR: …"); WWCP_POI3 takes all four - the first and the last with the `eTags` as published.

**Where:** WWCP_POI3 reads a key (`POIPublicKey.TryParse`) as a value - a timestamp of any form it parses, `null` as
none, a COSE key in any CBOR of it - and writes it again as POI writes it; the `eTags` of a version it checks against
the content it writes, not against the one it was given. So the version with the offset, or with the key in CBOR that
is not deterministic, has the `eTags` of the version as published for WWCP_POI3: written again, it is that version;
as given, its canonical JSON has another digest, and WWCP_POI.TS, which hashes what it was given, finds no commit of
it. SPECIFICATION.md says how the content holds them: "Timestamps: UTC to the millisecond,
`yyyy-MM-ddTHH:mm:ss.fffZ`" (2, Written forms) and "Base64 of the deterministic CBOR of the public COSE key" (4.1);
of a new value a change set gives that a reader MUST refuse one written otherwise (4, New values), and WWCP_POI3 does
(`new-value-timestamp`, csharp-review 10). Of a version it says it of none. WWCP_POI.TS refuses them on purpose.

**Why it matters:** medium (interop). The two implementations disagree on whether a version is the one its `eTags`
and its commit name; and a reader of WWCP_POI3 holds as verified a document whose bytes no commit covers - the pattern
of D1 and D10.

**Fix:** say in SPECIFICATION.md, section 2, that a reader MUST refuse a value of the content not written as it says,
as section 4 says it of a new value; refuse it where WWCP_POI3 reads a key, in the words the vectors' `reason` names;
then remove D13 from `DEVIATIONS` of the generator.

**Fixed** in WWCP_POI `a425530`: `POIPublicKey.TryParse` reads a key as the content holds it, in the words of
WWCP_POI.TS - a timestamp a text written as `yyyy-MM-ddTHH:mm:ss.fffZ` and read back as written ("The notAfter of the
key '…' must be written as yyyy-MM-ddTHH:mm:ss.fffZ, not '…'!", "… must be a text!" for `null`), the key the
deterministic CBOR of its COSE key ("Invalid COSE key: Invalid deterministic CBOR: …"); SPECIFICATION.md 2, Written
forms, says that a reader MUST refuse a key of a party written otherwise, and the decisions of its README say so.
`KeyWrittenFormsTests` holds it. Both refuse all four vectors for what they are about.

**Covered since:** other values of a version written otherwise, which WWCP_POI3 takes as well and WWCP_POI.TS refuses
since `5c534d4` - a `created` with an offset among them, a property of a key POI does not read, a key naming its JSON-LD
context, keys out of their order -: [D15](#d15-content-as-held).


<a id="d14-body-malformed"></a>
## D14. ✅ A conformity assessment body WWCP_POI3 refuses to read is taken

**Vectors:** `version-body-certificate-not-notified`, `version-body-number-three-digits`,
`version-body-notified-for-empty` and `version-body-notified-for-twice` (`poi-refusals.json`): the head of the frozen
run, without its `eTags`, with the body `PTB` - notified for `MID` as `0102` - changed. WWCP_POI3 refuses each in the
words its `reason` names; WWCP_POI.TS takes all four:

| Vector | The body | WWCP_POI3 |
|---|---|---|
| `version-body-certificate-not-notified` | its certificate `PTB:2026-0042` is issued under `CRA` | "The certificate 'PTB:2026-0042' is issued under the legislation 'CRA', which the conformity assessment body 'PTB' is not notified for!" |
| `version-body-number-three-digits` | its `notifiedBodyNumber` is `102` | "The notified body number '102' of the conformity assessment body 'PTB' must be four digits!" |
| `version-body-notified-for-empty` | its `notifiedFor` is `[ "", "MID" ]` | "A legislation the conformity assessment body 'PTB' is notified for must not be empty!" |
| `version-body-notified-for-twice` | its `notifiedFor` is `[ "MID", "MID" ]` | "… must not be given twice!" |

**Where:** the constructor of `ConformityAssessmentBody` of WWCP_POI3 checks them. `RoamingNetwork.parse` of
WWCP_POI.TS reads of a body its certificates (D9) and its keys (D12), not its `notifiedBodyNumber`, its `notifiedFor`
and what the legislation of a certificate of it must be. `docs/ConformityAssessmentBody.md` of WWCP_POI says each
rule, and the generator quotes it: "four digits, e.g. `0102`", "each once", "any other nonempty text", "one its body
is `notifiedFor`". WWCP_POI.TS found it porting WWCP_POI `d6b0127` (S31, S32); the vectors show it.

**Why it matters:** low. The `notifiedBodyNumber` and `notifiedFor` of a body are the RNO's (S32), and a certificate
enters a version only by a change set its body, or the RNO in its place, signs; but WWCP_POI.TS takes a roaming
network version that WWCP_POI refuses to read, and a station proof gives its verifier the certificates as they are.

**Fix:** refuse them where `RoamingNetwork.parse` reads a body, in the words of WWCP_POI3 and in its order - the
number, the legislations, then the certificates -; then remove D14 from `DEVIATIONS` of the generator.

**Fixed** in WWCP_POI.TS `4ff1fc2`, with its port of WWCP_POI `d6b0127` (S31, S32) and before the vectors: a body is
checked as the constructor of `ConformityAssessmentBody` checks it, in its words and its order - also a
`notifiedBodyNumber` that is no text and a `notifiedFor` that is no array of texts, before them. Both refuse all four
vectors for what they are about.

**Covered since:** a `notifiedFor` out of its ordinal order, which both took - WWCP_POI3 writing it sorted (its
constructor ordered it), WWCP_POI.TS hashing it as given, a value written otherwise, as in D13 -, both refuse since
WWCP_POI `8108522` and WWCP_POI.TS `9decdb5` (`version-body-notified-for-out-of-order`), and SPECIFICATION.md 2 says
so; two bodies of the same `notifiedBodyNumber` (S32), a number that is no text and legislations that are no array of
texts both refuse alike (`version-body-number-twice`, `version-body-number-not-a-text`,
`version-body-notified-for-not-texts`).


<a id="d15-content-as-held"></a>
## D15. ✅ A version written otherwise than the content holds it is taken, and written again

**Vectors:** the 27 `version-held-*` (`poi-refusals.json`): the head of the frozen run with one value written otherwise
than the content holds it (SPECIFICATION.md 2, Written forms) - with the `eTags` of the version as published where,
written again, it is that version, else without them. WWCP_POI.TS refuses each, since `5c534d4`, in the words its
`reason` names - "'<path>' is not written as the content holds it: <how>!", of a key and of an EV Taler merchant in the
words of where it reads them -; WWCP_POI3 takes all 27, the 10 with the `eTags` as published:

| Written otherwise | Vectors `version-held-*` | How the content holds it |
|---|---|---|
| what the content orders, out of its ordinal order | `bodies-out-of-order`, `signing-keys-out-of-order`, `identity-keys-out-of-order` (with the `eTags`), `payment-options-out-of-order` (`SMS`, `Cash`), `payment-options-ordinal` (`bitcoin`, `SMS`: alphabetical regardless of case), `evtaler-exchanges-out-of-order` | "its elements are in the order the content holds them in" |
| the texts of an ordered list untrimmed | `payment-options-untrimmed` (`' Cash'`) | "the texts of its elements are trimmed" |
| a list given empty | `payment-options-empty` (with the `eTags`), `signing-keys-empty`, `notified-for-none` | "a list without elements is left out" |
| a property given as `null` | `description-null` (with the `eTags`) | "a property without a value is left out" |
| an embedded object naming its JSON-LD context | `key-context` (with the `eTags`), `evtaler-context`, `evtaler-exchange-context` | "embedded, an object names no JSON-LD context" |
| a text in languages keyed otherwise | `name-language-upper-case` (`EN`), `name-language-unknown` (`xx`), `name-language-not-a-text` (`"de": 5`), all three with the `eTags`, `description-language-number` (`10`), `evtaler-exchange-name-language` | "a text in languages names each language as Styx writes it, in lower case, with a text" |
| a timestamp with an offset | `created-offset` (the same instant, `+02:00`, with the `eTags`) | "a timestamp is UTC to the millisecond, yyyy-MM-ddTHH:mm:ss.fffZ" |
| a property POI does not read | `key-property-unread`, `evtaler-property-unread`, `evtaler-exchange-property-unread` | "The public key '…' must not name the property 'x'!", "The EV Taler merchant must not name …", "The exchange '…' must not name …" |
| a URL without its scheme or untrimmed, a currency untrimmed | `evtaler-merchant-url-no-scheme`, `evtaler-merchant-url-untrimmed`, `evtaler-offers-url-no-scheme`, `evtaler-offers-url-untrimmed` (WWCP_POI `62390ca`), `evtaler-exchange-url-no-scheme`, `evtaler-exchange-currency-untrimmed` | "The merchant base URL '…' is written as '…'!", "The offers URL '…' is written as '…'!", "The base URL '…' of the exchange '…' is written as '…'!", "The currency '…' of the exchange '…' is written as '…'!" |

**Where:** WWCP_POI3 reads a version into its entities (`RoamingNetwork.TryParse`) and writes it again in its own
form - ordered, trimmed, without what is empty or `null` and without the context of what is embedded, a text in
languages as Styx reads it (a language in any case or by its number, the rest left out without a word), a timestamp
in UTC, without a property it does not read, a URL with its scheme -, and checks the `eTags` of a version against the
content it writes, not against the one it was given, as in D13. WWCP_POI.TS hashes what it was given. SPECIFICATION.md 2
says how the content holds each ("Arrays are in the order the content holds them in", "every other one trimmed",
"Absent values are left out, also empty arrays", "also where the object is embedded and its JSON leaves `@context`
out", "multi-language texts keyed by the lower-case code of a known language", "UTC to the millisecond", "URLs with
their scheme"); that a reader MUST refuse a new value written otherwise (4, New values), and of a version a key of a
party (D13) and the `notifiedFor` of a body out of its order; of the rest of a version it says nothing. WWCP_POI.TS
refuses all of it since `5c534d4`, on Achim's decision of 2026-10-29, as D13 decided it for keys: what WWCP_POI takes
of a version and writes otherwise is refused. It found the cases probing WWCP_POI3 at `8108522` with 201 versions of
QA; the vectors show them.

**Why it matters:** medium (interop), as D13. The two implementations disagree on whether a version is the one its
`eTags` and its commit name - for WWCP_POI3, 10 of the vectors are the version as published -, and a reader of
WWCP_POI3 holds as verified a document whose bytes no commit covers.

**Fix:** say in SPECIFICATION.md 2 that a reader MUST refuse a version not written as the content holds it, as it
refuses a new value written otherwise; refuse it where WWCP_POI3 reads a version, in the words the vectors' `reason`
names; then remove D15 from `DEVIATIONS` of the generator.

**Fixed** in WWCP_POI `3de830a` and `1de4dff`: `RoamingNetwork.TryParse`, of JSON and of CBOR, writes the network it
read again and refuses it unless its canonical JSON is the one given, its `eTags` aside and its `@context` where it
names none (`RoamingNetwork.WrittenForm.cs`, `3de830a`), naming the first value written otherwise in the words of
WWCP_POI.TS, and where it has none "the content leaves it out" or "the content holds it as '…'"; a key of a party
naming a property a key does not have, an EV Taler merchant or exchange naming one, a base URL or a currency written
otherwise, are refused before, where they are read (`POIPartyKeys`, `EVTalerMerchant`, `1de4dff`), in the words of
WWCP_POI.TS as well - against `3de830a` alone, these seven vectors were refused in the generic words. SPECIFICATION.md
2, Written forms, says that a reader MUST refuse a version written otherwise; `VersionWrittenFormTests` holds it. Both
refuse all 27 vectors for what they are about, and the two of the offers URL since WWCP_POI `62390ca`.

**Not covered:** WWCP_POI3 compares all of the content. WWCP_POI.TS, since `fb0562f`, walks a version as WWCP_POI3
`3de830a` writes it again (`notWritten`, after `FirstNotWritten`), in its words: also data licenses given by their
identifications alone (`dataLicenseIds`), which WWCP_POI3 writes as `dataLicenses`, and a property no type writes,
"the content leaves it out"; a `lastChange` or the name of a party left out, an identification of a charging station
operator in upper case, a coordinate not as the double it is, a URL without its scheme, "the content holds it as '…'";
the seven of the table in its own words. Its commit probed it against WWCP_POI3 `3de830a` with 1257 versions of QA,
which hold no country, e-mail address or duration. No vector here shows these yet.


<a id="d16-tariff-id"></a>
## D16. ✅ A price statement naming a charging tariff not as `{operatorId}*T{suffix}` is taken

**Vector:** `sessionPrice-foreign-tariff` (`poi-verifier.json`): `POIPrices/foreign-tariff.chargy` of ChargyWebApp
`fc513cd`, "Genuine price naming a tariff outside this EVSE's references". Its price statement, signed by `DE*POI` with
its key for price statements, names the charging tariff `DE*POI*FOREIGN`: no identification of a charging tariff,
`{operatorId}*T{suffix}`, as the one of `DE*POI` in the proof is (`DE*POI*T1`). WWCP_POI3 refuses the statement as it
reads it, so that none of the evidence holds; WWCP_POI.TS took it, and refused only that its price applies to the EVSE:

| | `signatures` | `applicability` | `agreement`, `publication`, selected |
|---|---|---|---|
| WWCP_POI3, the vector | `invalid` | `invalid` | `missing`, `missing`, none |
| WWCP_POI.TS before `80afec7` | `valid` | `invalid` | `missing`, `missing`, none |

**Where:** `POIPriceStatus` of WWCP_POI3 reads every `chargingTariffId` of the prices of a price statement as a
`ChargingTariff_Id` ("The prices of a charging tariff need a valid 'chargingTariffId'!"), as it reads a tariff and every
reference to one in a version; `SessionPriceEvidence` then counts the statement as invalid ("A price statement is
invalid"). `PriceStatement.parse` of WWCP_POI.TS checked that it is a text. In a version, WWCP_POI.TS reads charging
tariffs as WWCP_POI3 does since `813e1d7`: both refuse a tariff named `DE*GEF*AC`, and the EVSE template naming it, in
the same words (`version-tariff-id-not-of-its-pattern` of `poi-refusals.json`: "Invalid charging tariff identification
'DE*GEF*AC'!").

SPECIFICATION.md named the pattern for the templates and groups of charging tariffs only (9.1, 9.3), not for a tariff
itself, and has a server take a price statement only when "every charging tariff it names is one of that operator"
(12.2). On Achim's decision of 2026-11-03 the pattern holds wherever a charging tariff is named, and WWCP_POI `89c5fa3`
says so: in section 2, "A charging tariff is identified as `ChargingTariff_Id`, `{operatorId}*T{suffix}`", also "of the
prices of a price statement (12.1)", and in 12.1, "A statement naming another text is no price statement and is refused
before its signature is looked at." The generator quotes both.

**Why it matters:** low. A statement naming such a tariff names none of the EVSE, so neither implementation lets its
price apply; but WWCP_POI.TS counts a statement as validly signed that WWCP_POI3 and a server (12.2) refuse to read, and
an app showing a driver which statements of the evidence hold shows otherwise than WWCP_POI3. The fixture itself was
meant to show a tariff outside the references of the EVSE; a tariff of the pattern, e.g. `DE*POI*T2`, would show that.

**Fix:** refuse, where `PriceStatement.parse` of WWCP_POI.TS reads the prices, a `chargingTariffId` that is no
`ChargingTariff_Id`, as `src/network/reading.ts` reads one in a version since `813e1d7`, in the words of WWCP_POI3; then
remove D16 from `DEVIATIONS` of the generator.

**Fixed** in WWCP_POI.TS `80afec7`: `PriceStatement.parse` reads the price status as `ChargingPrices.TryParse` and
`ChargingTariffPrices.TryParse` of WWCP_POI3 read it, in their words and order, under "Invalid price status of the
price statement: " as `RoamingNetworkPriceStatement.TryParse` gives it - for `DE*POI*FOREIGN`, "The prices of a charging
tariff need a valid 'chargingTariffId'!". Both give the vector's result.

Since `80afec7` both refuse more of the price status of a statement, in the same words, which SPECIFICATION.md 12.1
says since WWCP_POI `6bd1bc1`: a property it does not hold, another JSON-LD context, its prices not an array, the prices
of a tariff not an object, without elements, an element that is no object or has no price component, a tariff named
twice, also in another spelling, a statement without a price status. The 13 `priceStatement-*` vectors of
`poi-refusals.json` added with them show each, among them the tariff identification of D16 itself
(`priceStatement-tariff-id-not-of-its-pattern`), patched from a price statement of the frozen run: no patch leaves its
signature valid, so each names the words both refuse it in as it is read.

**Since WWCP_POI `5a72313`**, on Achim's decision of 2026-11-05, the elements of the prices of a tariff are written as a
charging tariff holds them (SPECIFICATION.md 12.1), as a version holds the elements of a tariff (section 2): an element,
a price component or restrictions naming a property their type does not define, a number given as a text, the days of
the week out of their order, the JSON-LD context of an embedded object are refused before the signature is looked at,
in the words of the written form of a version - "'elements[0].restrictions.maxStateOfCharge' of the prices of the
charging tariff 'DE*GEF*T_DC' is not written as a charging tariff holds it: the content leaves it out!"
(`ChargingTariffPrices.TryParse`, `FirstNotWritten`). Before, both read an element as `ChargingTariffElement.TryParse`
reads it, passing over a property it does not know: a restriction a reader did not know did not restrict the price for
it, and two readers priced one session differently. The 6 `priceStatement-*` added with it show each
(`-tariff-element-restriction-unknown`, `-tariff-element-property-unknown`, `-tariff-price-component-property-unknown`,
`-tariff-element-restriction-number-text`, `-tariff-element-days-out-of-order`, `-tariff-element-context`), patched as
the 13 before; and `sessionPrice-conditional-price` of ChargyWebApp, its element restricted by `max_kwh`, the name of
OCPI for POI's `maxEnergy`, is no price statement now: none of its evidence holds, as of `sessionPrice-foreign-tariff`.
WWCP_POI.TS took the 6 as it read them and gave the former result of the 7th before `ce88620`, which refuses them in
the same words, under "Invalid price status of the price statement: " (`tariffPrices` of `src/proofs/priceStatement.ts`
with `notWritten` of the written form), with [D18](#d18-restrictions).

What the two counterexamples of ChargyWebApp meant, the documents the generator makes show (`chargy/POIPrices`,
since WWCPPOIConformanceTests made them, every signature deterministic): `sessionPrice-tariff-of-another-evse`, a
price of `DE*POI*T2`, a tariff of the operator's pattern none of the references of the EVSE names - its signature holds,
no price of it applies, none is selected -, and `sessionPrice-conditional-element`, an element restricted by
`maxEnergy` - signed, agreed and published, its price selected, `unsupported`, without a rate. Both give each alike.


<a id="d17-time-zones"></a>
## D17. ✅ A charging pool naming a time zone that is none of a region of the IANA time zone database is taken

**Vectors:** the 10 `version-time-zone-*` of `poi-refusals.json`: QA with `DE*GEF*P1` in the time zone `CET`, `UTC`,
`Etc/GMT-1`, `US/Eastern`, `W. Europe Standard Time`, `europe/berlin`, `Europe/BERLIN`, `Europe/Atlantis` and
`Mars/Olympus`, and QA with an entity of every kind WWCP_POI3 reads, its charging pool template `DE*GEF*PT_STD` in the
time zone `CET`. WWCP_POI3 refuses each as it reads it, "The time zone 'CET' of the charging pool 'DE*GEF*P1' is no time
zone of a region of the IANA time zone database this reader knows!"; WWCP_POI.TS took each before `9cc620a`.

**Where:** SPECIFICATION.md 9.4 says since WWCP_POI `d1c41ca`, on Achim's decision of 2026-11-04 ([O5](#o5-time-zones)):
"The `timeZone` of a charging pool or of a charging pool template is a time zone of the IANA time zone database of one
of its regions (`Africa`, `America`, … `Pacific`), as the database writes it", "No name of another system …, none
without a region …, none in another case", and "A reader refuses a version a charging pool or template of which names
another, or one its time zone database does not know, rather than taking it as UTC". WWCP_POI3 checks it in the
constructors of `ChargingPool` and `ChargingPoolTemplate` (`POITimeZones.Known`): a name of a region,
`TimeZoneInfo.TryFindSystemTimeZoneById` finding it with `HasIanaId`, and its `Id` the name as given - .NET with ICU
finds `europe/berlin` on Windows as `Europe/Berlin`. `timeZoneNamed` of WWCP_POI.TS (`src/network/offers.ts`) found a
name as `Intl` does, without case, or a Windows name of its table (`timeZones.ts`), else UTC, and reading checked none.

**Why it matters:** medium (interop). A version WWCP_POI3 refuses is valid to WWCP_POI.TS; and before, a time zone the
platform did not know, e.g. `Europe/Berlin` under invariant globalization, made two offers overlapping in Berlin not
overlap, and priced a session otherwise.

**Fix:** refuse, where WWCP_POI.TS reads a charging pool and a charging pool template, a `timeZone` that is none of a
region, as the database writes it, or one the platform does not know, in the words of WWCP_POI3; drop the Windows names
of `timeZones.ts`. `Intl` takes a name without case and gives a link under another name (`Asia/Kolkata` as
`Asia/Calcutta` in Node 26), so it can not tell the case; `Temporal` can (`new Temporal.ZonedDateTime(0n,
name).timeZoneId`, `Europe/Berlin` for `europe/berlin`, `Asia/Kolkata` for `Asia/Kolkata`), but Node 22 and 24 have it
not. Then remove D17 from `DEVIATIONS` of the generator.

**Fixed** in WWCP_POI.TS `9cc620a`: `src/network/timeZones.ts` is the port of `POITimeZones` - `knownTimeZone`, a name
of a region which `Intl` knows, in the case of the database, and `unknownTimeZone` in the words of WWCP_POI3 - and
`poolListsConstruction` of `src/network/reading.ts` checks it as a charging pool and a charging pool template are
constructed, after their images, before their facilities, of the text trimmed, as `Time_Zone.TryParse` trims it. The
Windows names of `timeZones.ts` and the UTC of `timeZoneNamed` for a name it does not find are gone; a charging pool
without a time zone is in UTC as before. The case it tells by `Temporal` where the platform has it, its `timeZoneId`
the name as given; without it by the name `Intl` gives: the name itself is taken, the name only in another case refused
(`Europe/BERLIN`), another name - an older one `Intl` links to the one it gives - taken in any case. Both refuse the 10
vectors in the same words, and of 92 versions naming time zones WWCP_POI.TS compared with WWCP_POI3 `d1c41ca` - of
charging pools and templates, older names, parts of regions, other cases, whitespace, other JSON types, two faults of
one pool, the time zones of addresses - both give 90 alike, in the same words; the other 2 follow.

**Not covered:** a name the databases of the platforms of the harnesses know differently - `America/Ciudad_Juarez`
(2022g) and `Antarctica/Troll`, which .NET on Windows does not find through the ICU of Windows, so that WWCP_POI3 refuses
them there, and WWCP_POI.TS takes where the database of its platform knows them (Node 26, ICU 78.3, tzdata 2026e); an
older name in another case where the platform has no `Temporal` - Node 22 and 24, and browsers without it -, which
WWCP_POI.TS takes there (`Asia/KOLKATA`, `Europe/KYIV`), refuses with `Temporal` (Node 26), and SPECIFICATION.md 9.4
refuses ("none in another case"); and the rules of a time zone in databases of different age (SPECIFICATION.md 9.5,
point 7).


<a id="d18-restrictions"></a>
## D18. ✅ A version whose restrictions of a tariff element name a property their type does not define is taken

**Vector:** `version-held-restriction-unknown` of `poi-refusals.json`: QA with the element of `DE*GEF*T_AC` restricted
from 08:00 and to a state of charge of at most 80 %, `maxStateOfCharge`, a restriction no charging tariff has. WWCP_POI3
refuses it as it reads it, "'chargingStationOperators[0].chargingTariffs[0].elements[0].restrictions.maxStateOfCharge'
is not written as the content holds it: the content leaves it out!"; WWCP_POI.TS took it before `ce88620`.

**Where:** SPECIFICATION.md 2: "an entity and a value hold only the properties their type defines", and a reader
refuses a version written otherwise, e.g. with "a property its type does not define". `notWrittenAsHeld` of
WWCP_POI.TS (`src/network/writtenForm.ts`) knows the properties of an element of a tariff and of its price components,
not those of its restrictions, which it reads as `ChargingTariffRestrictions.TryParse` reads them, passing over a
property it does not know. Restrictions written otherwise else - a number given as a text, the days of the week out of
their order or in lower case, an embedded JSON-LD context, `null` - both refuse alike, in the same words: found by
probing 9 restrictions in a version, with the elements of a price status (12.1).

**Why it matters:** medium (interop). A version WWCP_POI3 refuses is valid to WWCP_POI.TS, which prices the sessions of
the tariff without the restriction it does not know.

**Fix:** the properties of restrictions in `writtenForm.ts`, as `ChargingTariffRestrictions` writes them: `startTime`,
`endTime`, `startDate`, `endDate`, `minEnergy`, `maxEnergy`, `minCurrent`, `maxCurrent`, `minPower`, `maxPower`,
`minDuration`, `maxDuration`, `daysOfWeek`, `reservation`. It was not pinned in `DEVIATIONS` of the generator: it was
to be fixed with the elements of a price status (12.1), whose vectors a patched statement shows refused only, never
taken, so that a marker of WWCP_POI.TS could not hold them.

**Fixed** in WWCP_POI.TS `ce88620`: the written form of `src/network/writtenForm.ts` knows the restrictions of an
element, `startTime` to `reservation`, as `ChargingTariffRestrictions` writes them; and `tariffPrices` of
`src/proofs/priceStatement.ts` compares the elements of the prices of a tariff in a price statement with it, as WWCP_POI3
`5a72313` does (12.1). Both refuse the vector, and the 6 of the elements of a price status, in the same words;
`sessionPrice-conditional-price` gives the same result in both.


<a id="d19-a-key-statement-signed-also-by-a-key-it-does-not-name-is-refused"></a>
## D19. ✅ A key statement signed also by a key it does not name is refused

**Vectors:** `chain-signer-not-named-alone` and `trust-statement-signer-not-named` of `poi-trust.json`. The first is
the key statement of DE*RNO after Gamma left, naming Alpha and Beta, a quorum of two, and signed by Alpha, Gamma and
Beta, checked alone against Alpha and Beta trusted; the second a station proof whose key statement carries, next to the
signatures of Alpha and Beta, one of an identity key neither it nor the operator names. WWCP_POI3 takes both, the
signature passed over; WWCP_POI.TS `6fef070` refused both, "The identity key '...' that signed the key statement is not
given!".

**Where:** SPECIFICATION.md 8.6 since WWCP_POI `5219653`: "A statement MAY so carry signatures of identity keys of the
one before that it names no longer - of a holder that leaves, of a key replaced by one of another holder - which lead
from the one before to it" (Succession), and, of a single statement, "a signature whose key is found among neither is
passed over and counts for nothing" (Verification; Embedding says the same of a version).
`RoamingNetworkKeyStatement.TryVerifyRequiring` and `RoamingNetworkTrustContext` of WWCP_POI3 pass it over;
`verifyRequiring` of WWCP_POI.TS (`src/proofs/keyStatement.ts`) throws, as WWCP_POI3 did before.

**Why it matters:** medium (interop). The statement by which a holder leaves is signed by the quorum before, which may
be the holder leaving: a verifier of WWCP_POI.TS that scans the trust anchor of today, or is given the statement in a
proof, refuses the keys of the operator, and every proof of a charging station with them. Where the statements are
followed one after the other, both take it: the key is found among those of the statement before
(`chain-signed-by-the-one-leaving`, `chain-decided-by-the-one-leaving`), and so where the verifier is given the key
(`chain-signer-not-named-given`).

**Fix:** in `verifyRequiring` and where a proof checks the key statement of its operator, pass over a signature whose
key is found neither among the identity keys of the statement nor among the other identity keys given, instead of
throwing; it counts for no holder.

**Fixed** in WWCP_POI.TS `a48513a`: `verifyRequiring` of `src/proofs/keyStatement.ts` and
`evaluate` of `src/proofs/trustContext.ts` pass the signature over, and count verified signatures only. Both take the
two vectors, which carry no marker any more; WWCP_POI.TS reports the same verdicts, words and holders as WWCP_POI3 for
14 key statements of holders joining, leaving and replaced, signed also by the one leaving and by a stranger.


<a id="d20-stated-by"></a>
## D20. ✅ A certificate naming anybody in its `statedBy` is taken

**Vectors:** `version-certificate-stated-by-another`, `-in-another-case` and `-no-text` of `poi-refusals.json`: QA with
the certificate PTB:2026-0042 naming the BSI in its `statedBy`, `RoamingNetworkOperator`, or a number; and the replay
`rno-states-certificate-stated-by-the-body` of `poi-histories.json`, a change set of the roaming network operator
adding two certificates of the BSI in its place, the second naming the BSI. WWCP_POI3 refuses each, "The certificate
'...' is stated by its conformity assessment body, or by the roaming network operator in its place,
'roamingNetworkOperator', not by '...'!", "statedBy: expected a string.", and the change set with "Change 1: " before
it; WWCP_POI.TS took the versions before `2baa94b`, and refused such a change set without naming the change.

**Where:** SPECIFICATION.md 4.1, Who states a certificate: a certificate the roaming network operator states in place
of a body without signing keys says so, `"statedBy": "roamingNetworkOperator"`; one the body signs itself names no
`statedBy`. `ConformityCertificate.TryParse` of WWCP_POI3 reads nothing else; WWCP_POI.TS read any text, also with
whitespace around it or empty, and a number.

**Why it matters:** medium (interop). A version WWCP_POI3 refuses was valid to WWCP_POI.TS. No vector held it: found by
WWCP_POI.TS probing 11 versions and 17 change sets against WWCP_POI3, of which 25 differed. It was not pinned in
`DEVIATIONS` of the generator: its vectors came with its fix.

**Fixed** in WWCP_POI.TS `2baa94b`: `statedBy` is read as `ConformityCertificate.TryParse` reads it, and a change set
names the change after which a certificate names another. Both refuse the four vectors in the same words.


<a id="d21-an-evidence-record-no-trusted-party-signed-is-taken"></a>
## D21. ✅ An evidence record no trusted party signed is taken

**Vector:** `lifecycle-evidence-refused-no-trusted-signature` of `poi-lifecycle.json`: a checkpoint evidence record
signed by WITNESS-1 and WITNESS-2 alone, verified with `requireOperatorQuorum: false`, `requiredWitnesses: 0` and no
trusted witness. Its control trusts WITNESS-1. WWCP_POI3 refuses it, "Checkpoint evidence record is witnessed by 0
trusted witness(es), requiring 0!"; WWCP_POI.TS takes it.

**Where:** `CheckpointEvidenceRecord.TryVerify` of WWCP_POI3 refuses a record that, with neither the operator's quorum
nor a witness required, carries not one signature it could verify (`CheckpointEvidenceRecord.cs`, the clause
`!policy.RequireOperatorQuorum && policy.RequiredWitnesses == 0 && holders.Count == 0 && witnesses.Count == 0`).
`verifyCheckpointEvidenceRecord` of WWCP_POI.TS has no such clause: it counts the witnesses against
`requiredWitnesses`, 0, and returns the record.

**Why it matters:** medium. An evidence record is to carry the evidence of checkpoints across the end of what signed
them (SPECIFICATION.md 14.13); one that no key the verifier trusts signed carries nothing, anybody can make it.
SPECIFICATION.md 14.13 does not say so in words: `requiredWitnesses` defaults to `0`, `requireOperatorQuorum` to
`true`, and of both turned off it says nothing. WWCP_POI3 decides it; the sentence belongs into 14.13.

**Fixed** in WWCP_POI.TS `8eb3170`: `verifyCheckpointEvidenceRecord` refuses a record that, with neither
the operator's quorum nor a witness required, carries neither a holder nor a trusted witness, in WWCP_POI3's words.
SPECIFICATION.md 14.13 says so since WWCP_POI `8a977f1`: a record MUST carry at least one valid signature of an RNO
holder or of a trusted witness, also where `requireOperatorQuorum` is `false` and `requiredWitnesses` is `0`.


<a id="d22-below-an-absent-ancestor-an-unknown-child-array-is-taken"></a>
## D22. ✅ Below an absent ancestor, an unknown child array is taken

**Vector:** `lifecycle-absence-refused-unknown-child-array-below-absent-ancestor` of `poi-lifecycle.json`: the proof of
`lifecycle-absence-absent-ancestor-etag`, whose station DE*GEF*S15 is proven absent on the path, asked for the child
array `nonExistentChildren` of that station instead of `EVSEs`. Its control is that vector. WWCP_POI3 refuses it,
"Unknown target child array 'nonExistentChildren'!"; WWCP_POI.TS takes it, proving the station absent.

**Where:** `VerifiedAbsenceProof` of WWCP_POI3, once an ancestor is proven absent, checks the rest of the query all the
same: every further step of the path a child array of the kind before it, the target child array one of the last
(`VerifiedAbsenceProof.cs`, "Validate remaining declared childArray kind chain"). `verifyAbsenceProof` of WWCP_POI.TS
returns as soon as the ancestor is absent (`absenceProof.ts`), and checks the target child array only where it reaches
the target.

**Why it matters:** low. The answer does not lie - nothing is below an absent station -, but it answers a question POI
cannot ask, and the same query is refused once the station exists. SPECIFICATION.md 14.12 says that every `stepArray`
MUST be a defined child array of the current kind, and the target `childArray` one of its parent's; that the rest of
the path is still checked below an absent ancestor it does not say in words.

**Fixed** in WWCP_POI.TS `8eb3170`: `verifyAbsenceProof` checks the remaining steps below the absent
ancestor ("Unknown child array '…' on kind '…'!", as it words it where the ancestor is present) and the target child
array, in WWCP_POI3's words. SPECIFICATION.md 14.12 says so since WWCP_POI `8a977f1`: below an ancestor proven
absent, every further `stepArray` and the target `childArray` are checked all the same, else the proof MUST be refused.


<a id="d23-an-rno-signature-of-an-evidence-record-naming-another-signer-is-passed-over"></a>
## D23. ✅ An RNO signature of an evidence record naming another signer is passed over

**Vector:** `lifecycle-evidence-rno-signature-naming-another-signer` of `poi-lifecycle.json`: the record of
`lifecycle-evidence-sha512-quorum-witnessed`, Beta's signature in the role `roamingNetworkOperator` naming `DE*OTHER`
as its `signer`, signed so. WWCP_POI3 counts it, 2 of 2 RNO holders; WWCP_POI.TS passes it over and refuses the
record, "Checkpoint evidence record carries 1 RNO holder signature(s), requiring 2!".

**Where:** `verifyCheckpointEvidenceRecord` of WWCP_POI.TS skips an RNO signature whose `signer` is given and is not
the `@id` of the target operator. `CheckpointEvidenceRecord.TryVerify` of WWCP_POI3 does not look at the `signer` of
an RNO signature: the key is one of a holder of the operator, certified at `signedAt`, or it is not.

**Why it matters:** low. The `signer` is signed with the rest, and the key is the operator's either way; the record
says something of itself that is not so. SPECIFICATION.md 14.13 gives the `signer` as optional (`"signer"?`) and binds
it to nothing, so the vector takes WWCP_POI3's reading. Should 14.13 bind it to the operator instead, WWCP_POI3
changes and the vector turns into a refusal.

**Fixed** in WWCP_POI.TS `514af08`, Achim's decision: 14.13 stays as it is, and `verifyCheckpointEvidenceRecord` no longer
looks at the `signer` of an RNO signature, as WWCP_POI3 does not; it counts by its key and holder.


<a id="d24-a-renewal-of-another-source-epoch-is-refused"></a>
## D24. ✅ A renewal of another source epoch is refused

**Vector:** `lifecycle-evidence-renewal-of-another-source-epoch` of `poi-lifecycle.json`: a sequence 1 renewal of
`sourceEpoch` 1 and `targetEpoch` 3, chaining from a record of `sourceEpoch` 2 and `targetEpoch` 2, every other condition
of a renewal met. WWCP_POI3 takes it; WWCP_POI.TS refuses it, "Renewal evidence record does not validly chain from
previous evidence record!".

**Where:** `verifyCheckpointEvidenceRecord` of WWCP_POI.TS requires `prev.sourceEpoch == sourceEpoch` of a renewal.
`CheckpointEvidenceRecord.TryVerify` of WWCP_POI3 requires what SPECIFICATION.md 14.13 lists: the roaming network,
`sequence == prev.sequence + 1`, the `previousRecordDigest`, `createdAt ≥ prev.createdAt` and
`targetEpoch ≥ prev.targetEpoch`.

**Why it matters:** low. A renewal re-timestamps an earlier record, so that the same source epoch is what one would
expect; 14.13 does not ask for it, and the vector takes it as written. Should 14.13 ask for it, WWCP_POI3 changes and
the vector turns into a refusal.

**Fixed** in WWCP_POI.TS `514af08`, Achim's decision: 14.13 stays as it is, and `verifyCheckpointEvidenceRecord` asks of a
renewal what `CheckpointEvidenceRecord.TryVerify` asks, the `sourceEpoch` no longer among it.

A third difference of the same reading is also fixed in WWCP_POI.TS: `verifyCheckpointEvidenceRecord` defaults its
evaluation time to `Date.now()` when given a bare `TrustAnchor` without `policy.at`, matching `CheckpointEvidenceRecord.TryVerify`
of WWCP_POI3.


<a id="d25-decimal-exponent"></a>
## D25. ✅ A number a decimal holds, written with a large exponent, is refused as it is read

**Vectors:** `decimal-zero-exponent` (`0e30`), `decimal-zero-fraction-exponent` (`0.0e+31`),
`decimal-negative-zero-exponent` (`-0E+40`) and `decimal-exponent-whole` (`0.007304095356640839556702203836e31`) of
`poi-canonical-json.json`. Each is a number a `System.Decimal` holds: zero, and 73040953566408395567022038360, a whole
number below 2^96. WWCP_POI.TS reads them, canonical JSON `0` and `73040953566408395567022038360`, CBOR `00` and a
bignum. WWCP_POI3 refuses them, "Input string '0e30' is not a valid decimal. Path '', line 1, position 4.", in the words
of Newtonsoft.

**Where:** `POIJSON` of WWCP_POI3 checks a number as `Decimal.parse` of WWCP_POI.TS does (`07691c7`) and lets it
pass; Newtonsoft then reads it with `Decimal.Parse` of .NET, which refuses an exponent that leaves the scale of a
decimal as written, though the value fits. `0e29` both read.

**Why it matters:** low. Nobody writes `0e30`; a text that writes it is JSON, SPECIFICATION.md section 1 refuses only
what a decimal can not hold, and the two would hash it differently - one not at all.

**Fixed** in WWCP_POI `88cc78a`: `POIJSON` no longer lets Newtonsoft read the text, it builds the `JToken` itself - a
whole number as Int64, or BigInteger beyond it, a number with a fraction or an exponent as the `System.Decimal` of the
mantissa and scale it checked, as `Decimal.parse` of WWCP_POI.TS does (a scale below 0 makes the whole number
mantissa × 10^-scale, of scale 0). With it went two more readings of Newtonsoft no vector held: a number of more than 29
digits rounded, `0e-28` read as `0`.


<a id="d26-surrogate-key-order"></a>
## D26. ✅ A name that is an unpaired surrogate is ordered as read, not as U+FFFD

**Vector:** `styx-lone-surrogate-key-order` of `poi-canonical-json.json`: `{"\uE000":1,"\uD800":2}`. WWCP_POI3 reads
the surrogate as U+FFFD (Newtonsoft does) and orders the names as written: `{"\uE000":1,"�":2}`. WWCP_POI.TS keeps
the surrogate it read, orders it before U+E000 and writes U+FFFD only then: `{"�":2,"\uE000":1}` - canonical
JSON whose names are out of order, which writes another text when read and written again.

**Where:** `canonicalJSON` of WWCP_POI.TS sorts the names by their UTF-16 code units as read and replaces an unpaired
surrogate as it writes a string.

**Why it matters:** low. An unpaired surrogate in a name is no text anybody means; but canonical JSON is to be one text
of a value, and the hash of what one writes is not the other's. The Styx README says a string MUST NOT hold one and
that Styx writes U+FFFD instead; the vector reads that as: the string is U+FFFD, also where its order is decided.

**Fixed** in WWCP_POI.TS `9373312`, Achim's decision: `parseString` reads every unpaired surrogate, escaped or raw, as U+FFFD; a
surrogate pair stays the character it encodes. `canonicalJSON` and `deterministicCbor` are as they were.


<a id="d27-surrogate-duplicate"></a>
## D27. ✅ Two names read alike as U+FFFD are taken

**Vectors:** `refuse-duplicate-lone-surrogate` (`{"\uD800":1,"\uFFFD":2}`) and `refuse-duplicate-lone-surrogates`
(`{"\uD800":1,"\uDC00":2}`) of `poi-canonical-json.json`. WWCP_POI3 refuses them: both names are U+FFFD as Newtonsoft
reads them, "Property with the name '�' already exists in the current JSON object." WWCP_POI.TS takes them and writes
`{"�":1,"�":2}`, canonical JSON naming a property twice, which SPECIFICATION.md section 1 refuses to read.

**Where:** the reader of WWCP_POI.TS compared the names as read, surrogates kept; so did `POIJSON` of WWCP_POI3, the
refusal was Newtonsoft's, building the object after it.

**Why it matters:** low, as D26: what one writes the other does not read.

**Fixed** in WWCP_POI.TS `9373312` with D26: both names are U+FFFD as read, "Invalid JSON at position 20: the property '�' is
named twice!". `POIJSON` of WWCP_POI `88cc78a`, building the `JToken` itself, refuses them in the same words, the one
`reason` of both vectors ([O6](#o6-reasons)).


<a id="d28-surrogate-cbor"></a>
## D28. ✅ Deterministic CBOR of a string holding an unpaired surrogate is refused

**Vector:** `styx-lone-surrogate-cbor` of `poi-canonical-json.json`: `"\uD800x"`, canonical JSON `"�x"` in both, which
`styx-lone-surrogate` gives. Its deterministic CBOR is `64efbfbd78` in WWCP_POI3, the text string U+FFFD x, of the
canonical JSON; WWCP_POI.TS refuses it, "The text string holds an unpaired surrogate (0xD800 at index 0), which UTF-8
cannot carry."

**Where:** `deterministicCbor` of WWCP_POI.TS encodes the string as read, and refuses what UTF-8 can not carry; WWCP_POI3
encodes the canonical JSON, U+FFFD already written.

**Why it matters:** low. The cbor ETag of a version holding such a string exists in one and not in the other, where its
json ETag is the same in both.

**Fixed** in WWCP_POI.TS `9373312` with D26: the string holds U+FFFD as read, which UTF-8 carries.


<a id="d29-precondition-effective-tree"></a>
## D29. ✅ A precondition naming an `effectiveTree` ETag is taken

**Vector:** `precondition-effective-tree` of `poi-histories.json`: a change set whose precondition names the
`effectiveTree` ETag of the charging station operator DE*GEF, the other ETags as they are. WWCP_POI.TS refuses it,
"Invalid precondition 0!"; WWCP_POI3 takes it.

**Where:** section 4 names no `effectiveTree` ETag of an entity: an entity has none, the effective tree is the network's.

**Why it matters:** low. A precondition that can not hold is no precondition; one implementation applies the change set,
the other does not.

**Fixed** in WWCP_POI `62ca911`: "A precondition names no effectiveTree ETag: an entity has none!", in a change set
"Invalid precondition 0!" as WWCP_POI.TS words it.


<a id="d30-genesis-revision"></a>
## D30. ✅ A genesis commit of another revision than 0 is taken

**Vector:** `commit-genesis-revision-not-zero` of `poi-refusals.json`: the genesis commit of the frozen run, its
revision 1, its `@id` calculated again. WWCP_POI.TS refuses it, "A genesis commit must have revision 0!"; WWCP_POI3
takes it.

**Where:** SPECIFICATION.md gives a genesis commit revision 0.

**Why it matters:** low. A history starting at another revision numbers every later commit otherwise.

**Fixed** in WWCP_POI `62ca911`: "A genesis commit must have revision 0!".


<a id="d31-recovery-operator-fields"></a>
## D31. ✅ An epoch recovery changing the operator beyond its keys is taken

**Vector:** `lifecycle-recovery-refused-operator-renamed` of `poi-lifecycle.json`: an epoch recovery whose recovery
version names the operator otherwise ("Recovered Operator"). WWCP_POI.TS refuses it, "RecoveryVersion alters
non-operator network infrastructure relative to AnchorVersion!"; WWCP_POI3 takes it.

**Where:** 14.14 leaves out of the comparison of the two versions only the `identityKeys`, `keyStatement`,
`signingKeyCertificates`, `minConsensus` and `lastChange` of the operator; WWCP_POI3 leaves out the whole operator.
`tools/lib/lifecycle-control.mjs` compares as 14.14 says.

**Why it matters:** medium. A recovery is to replace the keys of the operator, nothing else of the network.

**Fixed** in WWCP_POI `62ca911`: of the operator only what 14.14 names is left out of the comparison.


<a id="d32-reservation-provider-canonical"></a>
## D32. ✅ A reserved status statement naming its e-mobility provider not in canonical form is taken

**Vectors:** `status-stmt-refuse-provider-id-star` (`DE*EMP`) and `status-stmt-refuse-provider-id-without-separator`
(`DEEMP`) of `poi-status.json`. WWCP_POI.TS refuses them, "The eMobilityProviderId of a status reservation must be a
canonical e-mobility provider identification!"; WWCP_POI3 takes them.

**Where:** SPECIFICATION.md writes the identification in canonical form (`DE-EMP`); WWCP_POI3 does not compare it with
its canonical form.

**Why it matters:** low (interop): the statement is signed as written, and two forms of one provider are two texts.

**Fixed** in WWCP_POI `62ca911`, in the words of WWCP_POI.TS.


<a id="d33-historical-operation-deadline"></a>
## D33. ✅ A historical trust context is not bounded to its operation deadline

**Vectors:** `historical-operation-deadline`, `historical-operation-before-evaluation` and
`sessionPrice-operation-deadline` of `poi-verifier.json`: the clock of the operation (`trust.clock`, `at` where not
given) 60 s after the historical context was evaluated, or 1 ms before. WWCP_POI.TS refuses them, "Historical
authorization is outside its operation deadline"; WWCP_POI3 takes them. `historical-archived-saved-statement-within-deadline`,
59.999 s after, both take.

**Where:** the operation deadline of a historical trust context, "`validUntil` is `evaluatedAt + 60 s`, bounding one
verification operation". WWCP_POI3 takes no clock, its harness can not give one: `HistoricalTrustContext.TryCreate`
takes the time of the evaluation only.

**Why it matters:** medium. A historical context kept and used later verifies with trust that may have changed since.

**Fixed** in WWCP_POI `62ca911`: `HistoricalTrustContext.TryCreate` takes a `Clock`, which the C# harness gives of
`trust.clock`; "Historical authorization is outside its operation deadline!".


<a id="d34-anchor-not-before"></a>
## D34. ✅ The validity of the certificates of a meter key begins with the meter certificate

**Vector:** `meterKey-cert-validity-anchor-not-before` of `poi-verifier.json` (`kind` `meterKeyValidity`, which gives
`certificateTrust`, `certificateNotBefore` and `certificateNotAfter` of a binding): the meter certificate alone, valid
from 2026-01-01, issued by a caller-trusted root valid from 2026-06-01. WWCP_POI.TS gives 2026-06-01, WWCP_POI3
2026-01-01. Of the `notAfter` of the root, earlier than the meter certificate's, both give the root's
(`meterKey-cert-validity-anchor-not-after`).

**Where:** 14.1: of a chain a caller-trusted CA issues, the validity of the key is within the anchor's too.

**Why it matters:** low. A key would count as valid before the CA vouching for it was.

**Fixed** in WWCP_POI `62ca911`: the validity begins with the later `notBefore`.


<a id="d35-price-sequence-gap"></a>
## D35. ✅ Price statements advancing by more than 1,000,000 are taken

**Vector:** `sessionPrice-sequence-gap` of `poi-verifier.json`, of `chargy/POIPrices/price-sequence-gap.chargy`: two
price statements of the EVSE of sequence 1 and 2,000,000, the agreement binding the later one. WWCP_POI.TS gives the
evidence as failed, no price applying, none selected (`valid missing invalid missing not-proven`); WWCP_POI3 selected the
later one and bound it. Of 1 and 1,000,001 (`sessionPrice-sequence-advance-1000000`) both bind it.

**Where:** 12.2: a server takes no statement advancing the sequence by more than 1,000,000, so that a station proof
holding such statements was not published as it is.

**Why it matters:** medium. A sequence far ahead outranks every later statement of the CPO.

**Decided** (Achim, 2026-12-13): such price evidence is refused (P7) - which in the verifier is the result of
WWCP_POI.TS, a failure of the evidence, not an exception. **Fixed** in WWCP_POI `62ca911`:
`VerifiedChargingStation.TryGetCurrentPrices` checks the advance, and the evidence fails with "The price statement
2000000 of the EVSE 'DE\*POI\*E1\*1' lies more than 1000000 beyond the one before, 1!" among its diagnostics.


<a id="d36-required-publication-diagnosis"></a>
## D36. ✅ A publication required and not given is named only of a price without failure

**Vector:** `sessionPrice-publication-required-unsupported` of `poi-verifier.json`, of
`chargy/POIPrices/contract-mode-unpublished.chargy`: a price unsupported (a contract of the simple profile), not
published, a publication required. Both report the price; WWCP_POI3 names "Required price publication evidence is
incomplete" among its diagnostics (`requiredPublicationIncomplete` of the vectors), WWCP_POI.TS
(`assessSessionPriceEvidence`) does not. Of a bound price, published or not, both agree
(`sessionPrice-publication-required-published`, `-missing`).

**Where:** P11 of the parity decisions: the diagnosis of `assessSessionPriceEvidence` is to be WWCP_POI3's, on the same
paths. WWCP_POI.TS adds it only where no price failure is.

**Why it matters:** low: a diagnosis, not a verdict.

**Fixed** in WWCP_POI.TS `d9bccbd`: the diagnosis comes as in `SessionPriceEvidence.cs` of WWCP_POI3,
wherever the checks reach their end - an applicability `bound`, `unbound` or `unsupported`, a price failure besides.


<a id="d37-trust-transition-indented-size"></a>
## D37. ✅ A trust transition beyond 2,097,152 bytes indented is taken

**Vector:** `trustTransition-excessive` of `poi-verifier.json`, of `chargy/POIPrices/trust-transition-excessive.json`:
the policy transition of `trust-transition-shared.json`, its next operator given `customData` of nested arrays of zeros, signed
again by both quorums - 72 kB canonically, beyond 2,097,152 bytes indented by two spaces. WWCP_POI.TS refuses it,
"Unsupported or excessive trust transition"; WWCP_POI3 takes it. Of fewer zeros, within the limit indented
(`trustTransition-policy-padded`), both take it.

**Where:** SPECIFICATION.md measures a transition by "an indented UTF-8 representation exceeding 2 MiB", not by its
canonical JSON.

**Why it matters:** low: a limit is to be the same in both, or a transition passes in one only.

**Fixed** in WWCP_POI `62ca911`: measured indented, "Unsupported or excessive trust transition!".


<a id="d38-composite-meter-keys"></a>
## D38. ✅ A composite ML-DSA meter key is refused

**Vectors:** the 5 `meterKey-composite-*` of `poi-verifier.json`: composite SubjectPublicKeyInfos (RFC 10073) of
MLDSA44-Ed25519-SHA512, MLDSA65-ECDSA-P384-SHA512, MLDSA65-Ed25519-SHA512, MLDSA87-ECDSA-P384-SHA512 and
MLDSA87-Ed448-SHAKE256, of the public seeds of WWCP_POI.TS (`tests/build/composite-vectors.mjs`), each anchored on the
canonical identification of its manifest. WWCP_POI.TS binds them, identified by the SHA-256 of their DER; WWCP_POI3
refuses them, "Unsupported measurement public key algorithm '1.3.6.1.5.5.7.6.39'!".

**Where:** SPECIFICATION.md names no composite keys yet; Achim decided that the specification and WWCP_POI3 follow
WWCP_POI.TS (P8). BouncyCastle has no class of them: WWCP_POI3 is to read the SubjectPublicKeyInfo itself.

**Why it matters:** medium (interop): a meter of a composite key verifies in one implementation only.

**Fixed** in WWCP_POI `aa474ac`: `VerifiedMeterKeyBinding` reads the composite SubjectPublicKeyInfo itself and binds it
as WWCP_POI.TS does, identified by the SHA-256 of its DER; SPECIFICATION.md 14.1 names the five, as Achim approved it (WWCP_POI `c688bcc`).


<a id="d39-declared-measurement-key-algorithm"></a>
## D39. ✅ A measurement key declaring another algorithm than its own is taken

**Vectors:** the 4 `meterKey-declared-algorithm-*` of `poi-verifier.json`: the P-384 SubjectPublicKeyInfo of
`meterKey-p384-spki` in a proof attested anew, declaring as its `algorithm` `ECDSA-secp256r1` (another curve),
`ECDSA-P384` (the curve named otherwise), `384` or `null`. WWCP_POI3 refuses them as an invalid key, "The declared
measurement key algorithm does not match the key!", before any certificate; WWCP_POI.TS takes them. Declaring
`ECDSA-secp384r1` (`meterKey-declared-algorithm`), both take it.

**Where:** P12 of the parity decisions: once the specification names the algorithms (`ECDSA-<curve>`, `EdDSA-Ed25519`,
`EdDSA-Ed448`, `ML-DSA-44/65/87`, WWCP_POI `62ca911`, its wording still a draft), both check a declared one. WWCP_POI.TS
dropped its check until then (`measurementKeys.ts`: "A declared 'algorithm' is not read").

**Why it matters:** low (interop): a key declared as what it is not is one a producer got wrong.

**Fixed** in WWCP_POI.TS `487d9b9`: `parseMeasurementPublicKey` refuses it again as `invalid-key`,
before the certificate chain, "The declared measurement key algorithm does not match the key!".


<a id="d40-case-beyond-ascii"></a>
## D40. ✅ Identifications compared without case beyond ASCII

**Vectors:** `version-twice-body-ypogegrammeni`, `version-certificate-dotless-i-not-under-its-body` and
`version-certificate-long-s-not-under-its-body` of `poi-refusals.json`; `version-twice-body-umlaut` and `version-twice-body-deseret` (𐐀 and 𐐨, a surrogate pair each) both refuse
alike. Two conformity assessment bodies LAB-ᾳ and LAB-ᾼ: WWCP_POI3 refuses the second, "The conformity assessment
body 'LAB-ᾼ' must not be given twice!", WWCP_POI.TS takes both. A body VDI with a certificate VDı:2026-0042, a body
SGS with a certificate ſGS:2026-0042: WWCP_POI3 refuses each, "... is not identified as one of it: by 'VDI:' and a
name without a colon!", WWCP_POI.TS takes them.

**Where:** SPECIFICATION.md compares identifications "without case" and does not say what that is beyond ASCII.
Achim decided (2026-12-20) it is what WWCP_POI3 does, `StringComparison.OrdinalIgnoreCase` of .NET: character by
character by its simple upper case, a character outside of ASCII never one of ASCII - so Ä is ä, ᾼ (the simple upper
case of ᾳ) is ᾳ, but I is not ı and S is not ſ. `ignoringCase` of WWCP_POI.TS (`network/identifications.ts`)
takes the full upper case of `toUpperCase` where it is one character, else the character itself: so it takes ı as
I and ſ as S, and keeps ᾳ, whose full upper case ΑΙ is two. The specification says so since WWCP_POI `9634070` (section 2).

**Fixed** in WWCP_POI.TS `77a31ba`: `ignoringCase` folds by a fixed table of .NET 11.0.1 (`OrdinalCasing.ToUpper` within the
BMP, `CharUnicodeInfo.ToUpper` beyond it; 1444 characters, none to ASCII), not by the Unicode version of the JavaScript
engine, which knows characters .NET 11 does not fold; checked against `string.Equals` with `OrdinalIgnoreCase` for all
2992 pairs either relates. Both refuse the three vectors in the same words.

**Why it matters:** low (interop): identifications outside of ASCII are rare, but where two parties differ on whether
two are one, a version one takes the other refuses.


<a id="d41-quorum-by-kind"></a>
## D41. ✅ The holders of the quorum of the RNO counted by kind of key

**Vectors:** `grid-connection-point-handed-on-by-keys-of-two-kinds` of `poi-histories.json`. The roaming network
operator hands a grid connection point of DE*NET, a grid operator without keys, on to DE*GEF, which names it; of the
quorum of the RNO (`minConsensus` 2), Alpha signs with its signing key for `party`, Beta with its identity key.
WWCP_POI3 takes it, WWCP_POI.TS up to `58810ea` (0.9.0) refused it: "Change 0: UpdateProperty of the
GridConnectionPoint 'connection-1' ('maintainedBy') needs signatures by signing keys of 2 holders of the roaming network
operator 'DE*RNO' or identity keys of 2 holders of the roaming network operator 'DE*RNO'!"

**Where:** SPECIFICATION.md 4.1, Quorum: signatures of keys of `minConsensus` different holders, "of the kinds the
rules above allow for one signature". The maintainer of a grid connection point of a grid operator without keys may be
changed by the signing keys of the RNO in its place or by its identity keys, so the holders are counted over both
kinds together, as `TryCheckOwners` of WWCP_POI3 counts them. `checkOwnership` of WWCP_POI.TS counted the holders of
each kind alone: one of each was one of two needed, twice.

**Fixed** in WWCP_POI.TS `d889c35`, which counts the holders of one change over its signing and identity keys together
and names every owner of a refusal as WWCP_POI3 names them; WWCP_POI.TS compared both on 25380 generated cases and
found no other difference for signed change sets. The vector was made after the fix.

**Why it matters:** low-medium: a change set the quorum of the RNO signed is refused by one of the two, so their
histories part.


<a id="d42-merge-of-an-ancestor"></a>
## D42. ✅ A merge commit of a commit and one it follows

**Vectors:** `history-merge-of-an-ancestor` and `head-selection-merge-of-an-ancestor` of `poi-histories.json`. A merge
commit naming as its parents revision 2 and revision 1, which revision 2 follows, its change set without changes. WWCP_POI3
took it, WWCP_POI.TS refuses it: "The merge commit '...' merges an ancestor with its descendant!"

**Where:** SPECIFICATION.md 5.3: the parents of a merge commit are two tips, and "the tips of a history are the commits no
other commit follows", so neither of them follows the other. `TryAppend` of WWCP_POI3 (`RoamingNetworkHistory.cs`)
checks the order of the parents and calculates their merge: the merge base is the older one itself, the merge changes
nothing, and the commit is the merge of its parents.

**Why it matters:** medium. The change set of a merge is signed by nobody, as it follows from its parents. So a commit
without the signature of any owner raises the revision of a tip, and nothing in this check keeps the next one from
following it. The order of tips without a quorum is by revision (5.3), and so are the limits of a change set too old
(5.3) and of compaction (10.6). A server that requires commit signatures in a role takes only those of whoever may sign
so, and a head backed by the quorum keeps its place.

**Fixed** in WWCP_POI `9826377`, which refuses it in the same words; a merge its store already holds still loads.
SPECIFICATION.md 5.3 says so since: "and neither of them follows the other".


<a id="d43-head-signatures-given-again"></a>
## D43. ✅ The signatures of a commit given again, passed over by the head selection

**Vectors:** `head-selection-commit-signatures-given-later` of `poi-histories.json`. Revision 2 of the branch A given once
signed by its hub alone, and again, after the conflicting branch B of revision 4, with the commit signatures of both
holders of the quorum of the RNO. WWCP_POI3 adds them and chooses the branch A; `selectCanonicalHead` of WWCP_POI.TS
passes over the commit given again, signatures included, and chooses the branch B, backed by nobody.

**Where:** SPECIFICATION.md 5.3: "Adding a commit signature, checkpoint or root attestation re-evaluates which tip is the
head." `History.append` of WWCP_POI.TS does so, which `history-commit-signatures-given-later` shows; only
`selectCanonicalHead` (`history/headSelection.ts`) does not.

**Why it matters:** medium: without a word, the head is another one than every history holding the same commits has,
and the one the quorum signed for is not chosen.

**Fixed** in WWCP_POI.TS `007391e`: `selectCanonicalHead` adds the signatures of a commit given again to the one it holds.


<a id="d44-checkpoint-given-again"></a>
## D44. ✅ A checkpoint given again with further signatures

**Vectors:** `history-checkpoint-signature-given-later` and `head-selection-checkpoint-signatures-given-later` of
`poi-histories.json`. A checkpoint taken signed by Alpha is given again signed by Beta. WWCP_POI3 adds the signature.
WWCP_POI.TS refuses it, `History.takeCheckpoint` as "... is taken already!", `selectCanonicalHead` as one that "does not
follow the previous checkpoint".

**Where:** SPECIFICATION.md 10.2: "Signatures may be added later, as to commits"; `History.append` of WWCP_POI.TS
adds those of a commit.

**Why it matters:** low (interop): it is refused, not passed over. But the holders of a quorum and the witnesses sign a
checkpoint one after the other, so whoever follows it has to join the signatures itself before it gives the checkpoint.

**Fixed** in WWCP_POI.TS `007391e`: both add the signatures of a checkpoint given again to the one they hold.


<a id="d45-head-checkpoint-commit"></a>
## D45. ✅ The head selection takes a checkpoint without its commit

**Vectors:** `head-selection-checkpoint-commit-unknown` and `head-selection-checkpoint-commit-not-following` of
`poi-histories.json`: a first checkpoint of a commit not given, and a second one of the branch B after one of the branch A.
WWCP_POI3 refuses both, and so does `History.takeCheckpoint` of WWCP_POI.TS (`history-checkpoint-commit-unknown`,
`history-checkpoint-commit-not-following`); `selectCanonicalHead` takes both.

**Where:** SPECIFICATION.md 10.1: "A server MUST refuse a checkpoint unless it has its commit and all commits of the
checkpoint, the commit follows the commit of the previous checkpoint ...". `selectCanonicalHead` checks the commits of a
checkpoint only where it holds its commit, and never whether that follows the one before.

**Why it matters:** low-medium: two checkpoints of two branches, the second one naming the first, are a line no history
has. Signed by the quorum, the second one makes a conflicting branch the head.

**Fixed** in WWCP_POI.TS `007391e`: `selectCanonicalHead` refuses a checkpoint whose commit it does not hold, or whose commit does not follow the one of the
checkpoint before.


<a id="d46-head-selection-root"></a>
## D46. ✅ The head selection reads its root less strictly than a history

**Vectors:** 6 of `poi-histories.json`. A root whose `effectiveLastChanges` is no array, whose epoch names an epoch before
that is not the one before, or with other ETags than the genesis has, or one with a property it does not have, or the profiles of the first epoch, and one whose
commit is signed in an algorithm its epoch does not accept. WWCP_POI3 refuses each; `History.fromSnapshot` of WWCP_POI.TS
as well, but for [D48](#d48-snapshot-previous-epoch); `selectCanonicalHead` takes them.

**Where:** SPECIFICATION.md 10.5, 11.1 and 11.3. `parseRoot` (`history/headSelection.ts`) reads the snapshot itself, not as
`History.fromSnapshot` does: `effectiveLastChanges`, `previous` and `previousProfiles` not at all, and it checks the
signature algorithms of every commit but the one of the root.

**Why it matters:** low: such a signature does not count for the quorum, which checks the algorithm again, and nothing
else of it is used. But what one function of the library refuses the other one takes.

**Fixed** in WWCP_POI.TS `007391e`: `selectCanonicalHead` and `History.fromSnapshot` read a snapshot alike (`history/snapshot.ts`).


<a id="d47-snapshot-previous-etags"></a>
## D47. ✅ The genesis of an epoch and the ETags of the final checkpoint before

**Vectors:** `history-epoch-snapshot-previous-other-etags` of `poi-histories.json`. A snapshot of the genesis of the second
epoch names the final checkpoint of the first one with the ETags of another version. WWCP_POI3 took it, WWCP_POI.TS
refuses it: "The genesis '...' of the snapshot is not one of its epoch 2!" `selectCanonicalHead` of WWCP_POI.TS does not
read the epoch before and takes it as well: `head-selection-epoch-snapshot-previous-other-etags`, of
[D46](#d46-head-selection-root).

**Where:** SPECIFICATION.md 11.3: the `eTags` of a genesis are "the ETags of the final checkpoint", and "a server MUST
refuse it unless its version leads to the `eTags` of the final checkpoint". `TryFromSnapshot` of WWCP_POI3 checks the
number of the epoch before, not its ETags.

**Why it matters:** low: the history holds a link to the epoch before that is not true, and refuses the first checkpoint of
its epoch, which names the final one as it is.

**Fixed** in WWCP_POI `9826377`: "The genesis '...' of the epoch 2 does not have the ETags of the final checkpoint '...'
of the epoch before!"


<a id="d48-snapshot-previous-epoch"></a>
## D48. ✅ A snapshot naming an epoch before that is not just before

**Vectors:** `history-epoch-snapshot-previous-not-before` of `poi-histories.json`. A snapshot of the genesis of the second
epoch names a checkpoint of the epoch 3 as the final one of the epoch before. WWCP_POI3 refuses it: "The epoch before the
epoch 2 is not the epoch 3!" `History.fromSnapshot` of WWCP_POI.TS takes it.

**Where:** SPECIFICATION.md 11.3: `previous` names the final checkpoint of "the one before".

**Why it matters:** low, as [D47](#d47-snapshot-previous-etags).

**Fixed** in WWCP_POI.TS `007391e`: `History.fromSnapshot` refuses it in the words of WWCP_POI3.


<a id="d49-final-checkpoint-not-of-the-head"></a>
## D49. ✅ A final checkpoint that is not of the head

**Vectors:** `history-final-checkpoint-commits-following` and `history-final-checkpoint-commits-beside` of
`poi-histories.json`. The final checkpoint of the first epoch names revision 2 of the branch A, where a commit follows it
already, or where the branch B leads. WWCP_POI3 takes both; `History.takeCheckpoint` of WWCP_POI.TS refused them: "The
final checkpoint '...' does not name the head of the epoch 1!" Both vectors then start the second epoch: from revision 2,
without the commits staying behind (11.4).

**Where:** SPECIFICATION.md 11.2, since WWCP_POI `9826377`: "A server MUST NOT refuse a final checkpoint because its
commit is not the head there". Before, it did not say ([O8](#o8-final-checkpoint-not-of-the-head)).

**Why it matters:** medium: a server that took one commit the RNO did not have stays in the old epoch for good.

**Fixed** in WWCP_POI.TS `b4b6e70`. WWCP_POI `cf40bd9` corrects what the next epoch took along of such commits: their key
statements stay behind (8.6), and the runtime status of an entity only they have keeps no server from starting it. No
vector holds this: the replays compare neither key statements nor runtime status; the tests of WWCP_POI do.


<a id="d50-snapshot-of-a-genesis-without-epoch"></a>
## D50. ✅ A snapshot of the genesis of a later epoch that names no epoch

**Vectors:** `history-epoch-snapshot-without-epoch` of `poi-histories.json`. A snapshot of the genesis of the second epoch
without its `epoch`. WWCP_POI3 takes it, with the epoch and the profiles its genesis names, and so does
`selectCanonicalHead` of WWCP_POI.TS (`head-selection-epoch-snapshot-without-epoch`); `History.fromSnapshot` of WWCP_POI.TS
took it for one of the first epoch and refused it: "The genesis '...' of the snapshot is not one of its epoch 1!"

**Where:** SPECIFICATION.md 11.3 named the `epoch` of a snapshot, not what one without it means. Achim decided (2026-12-28)
that it is taken, and 11.3 says so since WWCP_POI `cf40bd9`: "A snapshot of the genesis of an epoch may leave `epoch`
out: the genesis names its epoch and its profiles itself." The snapshot of a
later commit, which names the number of its epoch alone, both refuse without it
(`history-epoch-snapshot-of-a-later-commit-without-epoch`).

**Why it matters:** low (interop): a snapshot one of the two takes the other one refuses.

**Fixed** in WWCP_POI.TS `b4b6e70`.


<a id="d51-line-feed-after-a-digest"></a>
## D51. ✅ A line feed after a digest

**Vectors:** `trustlist-refuse-curator-holder-key-line-feed`, `trustlist-refuse-previous-line-feed`,
`trustlist-refuse-network-jurisdiction-line-feed` and `trustlist-refuse-signature-key-line-feed` of `poi-discovery.json`.
A key of a curator anchor, the digest of the list before, a jurisdiction and the `keyId` of a signature, each with a line
feed after it, all signed so. WWCP_POI3 took them, WWCP_POI.TS refuses them.

**Where:** `[GeneratedRegex("^[0-9a-f]{64}$")]` and `"^[A-Z]{3}$"` in `WWCP_POI3/Verifier/TrustList.cs`: `$` of .NET matches
before a line feed at the end as well, `\z` does not. The same pattern stood in `SessionPriceAgreement.cs`,
`SessionPriceEvidence.cs`, `TrustTransition.cs`, `CheckpointEvidenceChain.cs`, `EVTalerStep.cs` and `EVTalerPricing.cs`,
read in the code, not shown by a vector.

**Why it matters:** low: 13.4 asks for 64 lowercase hexadecimal digits and `[A-Z]{3}`. A list one of the two takes the
other one refuses, and one digest has two spellings.

**Fixed** in WWCP_POI `be7d25e`: all of these patterns end with `\z`, and a test there looks for others.

<a id="d52-trust-list-key-written-otherwise"></a>
## D52. ✅ A key of a trust list with a property POI does not know

**Vectors:** `trustlist-refuse-issuer-key-property-unknown` of `poi-discovery.json`: an identity key of the issuer with a
further property `comment`. WWCP_POI3 refuses it, "A key in a trust list is not in canonical POI written form!".

**Where:** `parseEmbeddedKeyArray` of `src/verifier/trustList.ts` made the same check in the same words, but compared the
key with the JSON it was read from, which holds the further property as well.

**Why it matters:** low (interop): what the key says is signed along with the list.

**Fixed** in WWCP_POI.TS `1ca1310`: a property beside those of 4.1 is refused.

<a id="d53-public-url-of-an-address"></a>
## D53. ✅ A public URL of an address with a dot after it

**Vectors:** `trustlist-refuse-issuer-url-ipv4-dot` of `poi-discovery.json`: `https://127.0.0.1./poi`. WWCP_POI.TS refuses
it, its URL parser reads the host as the address `127.0.0.1`; so do both for `https://0x7f000001/poi`
(`trustlist-refuse-issuer-url-ipv4-hexadecimal`).

**Where:** `NormalizePublicHTTPSURL` of `WWCP_POI3/Verifier/TrustList.cs`: .NET gives the host as `127.0.0.1.`, which neither
its pattern of an IPv4 literal nor `IPAddress.TryParse` knows, and which contains a dot as a public host does.

**Why it matters:** medium: 14.6 refuses IPv4 literals, so that a list does not lead whoever fetches from it to an address
of its own network; what resolves the host may take it as the address.

**Fixed** in WWCP_POI `be7d25e`: the dot at the end of a host is left out of the check, as 14.6 says since, so that
`https://localhost./` and `https://a.local./` are refused as well (`trustlist-refuse-issuer-url-*-dot`). `5fdeb29` refuses hosts
whose last label is a number, no address either (`-five-numbers`, `-last-label-*`), and a backslash (D61, fixed since).

<a id="d54-public-url-repaired"></a>
## D54. ✅ A public URL that is none as written

**Vectors:** `trustlist-refuse-issuer-url-fragment-empty` (`…#`), `trustlist-refuse-issuer-url-one-slash` (`https:/…`),
`trustlist-refuse-issuer-url-backslashes` (`https:\\…`) and `trustlist-refuse-issuer-url-tab` (a tab within the host) of
`poi-discovery.json`. WWCP_POI3 refuses them, WWCP_POI.TS took them.

**Where:** `publicPublicationURL` of `src/verifier/pricePublication.ts` checked what `new URL()` made of the text: the WHATWG
parser takes a tab out, a backslash as a slash and one slash as two, and gives an empty fragment as none.

**Why it matters:** low (interop): 14.6 asks for an absolute `https` URL without a `#` fragment; the list one of the two
takes the other one refuses.

**Fixed** in WWCP_POI.TS `1ca1310`: the text is held to the form of such a URL before it is parsed. It refuses `localhost.`,
`*.local.` and `*.localhost.` as well, as WWCP_POI3 does since `be7d25e`.

<a id="d55-historical-commit-proof-unread"></a>
## D55. ✅ A commit proof of a version no reading is of

**Vectors:** `historical-version-commit-proof-text-unused` of `poi-verifier.json`: historical meter evidence of two versions,
the `commitProof` of the second one a text, asked for a time of the first one. WWCP_POI3 refuses the evidence as it reads
it, WWCP_POI.TS took it; both refuse it where the version is used (`historical-version-commit-proof-text`).

**Where:** `parseHistoricalMeterEvidence` of `src/verifier/historicalMeasurements.ts` took `commitProof` as it is, while it
checked that the proof of the station, the checkpoints and their operators are JSON objects.

**Why it matters:** low (interop). SPECIFICATION.md 14.2 shows `commitProof` as an object and has a reader refuse unknown
properties; that it refuses a value of another type it does not say in words.

**Fixed** in WWCP_POI.TS `1ca1310`, which says so in the words of WWCP_POI3, also where the version is used.

<a id="d56-url-normalized-otherwise"></a>
## D56. ✅ A URL normalized otherwise before it is hashed

**Vectors:** `trustlist-accept-curator-urls-*`, `trustlist-refuse-curator-urls-twice-punycode` and
`trustlist-accept-network-urls-*` of `poi-discovery.json`. Those marked give another fingerprint or policy identity in
WWCP_POI3; those not marked (case, ports, dot segments, trailing slashes, an umlaut in a path, the order) are the same in both.

**Where:** `ComputeFingerprint` and `NormalizePublicHTTPSURL` of `WWCP_POI3/Verifier/TrustList.cs`, `PolicyIdOf` of
`TrustTransition.cs` and `TryGetPublicURL` of `PricePublication.cs` take `Uri.AbsoluteUri`; WWCP_POI.TS takes `URL.href`:

| As written | WWCP_POI3 (.NET) | WHATWG |
|---|---|---|
| `/%7Epoi/%41` | `/~poi/A` | `/%7Epoi/%41` |
| `/pr%c3%bcfung` | `/pr%C3%BCfung` | `/pr%c3%bcfung` |
| `/poi\|eu` | `/poi%7Ceu` | `/poi\|eu` |
| `?of='eu` | `?of='eu` | `?of=%27eu` |
| `bücher.example.eu` | `bücher.example.eu` | `xn--bcher-kva.example.eu` |
| `straße.example.eu` | `straße.example.eu` | `xn--strae-oqa.example.eu` |

So WWCP_POI3 takes `/~poi` and `/%7Epoi` for one URL and refuses the curator naming both, and takes a host and its Punycode
for two.

**Decided** (Achim, 2026-12-28): as the WHATWG URL standard serializes a URL. SPECIFICATION.md 13.3 says "standard absolute
URIs (lowercase scheme and host, no default port)" and 13.4 "normalized", which left it open; since
WWCP_POI `5fdeb29` 13.3 defines the normalized URL so.

**Why it matters:** medium (interop): the fingerprint is what a user compares when pinning a curator, and a trust transition
names the policy it continues by its identity. Of a URL of ASCII letters without percent-encoding both calculate the same.

**What a fix has to mind:** .NET has no WHATWG parser. `Uri.IdnHost` gives the Punycode; path and query have to be taken as
written, percent-encoding only what the standard's path and special-query sets name. `^` in a path is
not encoded by every version of the standard: no vector holds it.

**Fixed** in WWCP_POI `5fdeb29`, with a serializer of its own, `WWCP_POI3/Verifier/WHATWGURL.cs`.

<a id="d57-timestamp-at-24-hours"></a>
## D57. ✅ A timestamp at 24:00

**Vectors:** `tariff-refused-period-end-hour-24`, `tariff-refused-tariff-valid-until-24-hours` and
`tariff-refused-tariff-created-24-hours` of `poi-tariffs.json`. WWCP_POI3 takes `2026-…T24:00:00.000Z` as 0:00 of the next day,
WWCP_POI.TS refuses it.

**Where:** `TryParseStrictTimestamp` of `WWCP_POI3/Verifier/ChargingSessionCost.cs` and `TryParseTimestamp` of
`DataStructures/POIEntityMetadata.cs` read with `DateTimeOffset.TryParseExact`, whose `HH` takes 24 under .NET 11, which
WWCP_POI is built for. Read in the code, of no vector: `Verifier/CustomerConsentReceipt.cs` reads alike.

**Why it matters:** low (interop): one moment then has two spellings, and what is hashed holds the one written.

**Fixed** in WWCP_POI `d063004`, wherever it reads a timestamp itself; SPECIFICATION.md says since then that the hour is `00` to `23`,
also of the `startTime` and `endTime` of a restriction, which both refuse at `24:00` (`tariff-refused-start-time-24-hours`,
`tariff-refused-end-time-24-hours`).

<a id="d58-period-mode-read-as-an-enum"></a>
## D58. ✅ The mode of a period read as an enum

**Vectors:** `tariff-refused-period-mode-signed-digit` (`+0`), `-two` (`charging, charging`) and `-untrimmed` (`charging `)
of `poi-tariffs.json`.

**Where:** the reader of a period in `WWCP_POI3/Verifier/ChargingSessionCost.cs` takes `Enum.TryParse`, which reads numbers, lists
and names with blanks around them; only a digit in front is refused. `POIJSON` reads the other enums by their exact names.

**Why it matters:** low (interop).

**Fixed** in WWCP_POI `d063004`: taken by its exact name only.

<a id="d59-number-above-the-range-throws"></a>
## D59. ✅ A number above the range throws

**Vectors:** `tariff-refused-period-energy-above-decimal` (an energy of 2^96) and `tariff-refused-min-duration-above-decimal`
(a `minDuration` whose count of 100 ns no decimal holds) of `poi-tariffs.json`. WWCP_POI.TS refuses both;
`ChargingSessionCost.TryCalculate` of WWCP_POI3 throws an `InvalidCastException` or an `OverflowException`.

**Where:** `TryParseDecimalValue` of `WWCP_POI3/Verifier/ChargingSessionCost.cs` catches an `OverflowException`, not the
`InvalidCastException` of an integer read as a `BigInteger`; `TrySecondsToTicks` multiplies before it compares.

**Why it matters:** medium: a `Try…` method that throws of what it was given ends whoever calls it without a `catch`, for a tariff
somebody else published. No wrong price comes of it.

**Fixed** in WWCP_POI `d063004`; 14.8 says since then that a number given, or calculated on the way, which the arithmetic does not
hold MUST be refused. Both refuse an energy whose Wh are no decimal any more, in the same words since WWCP_POI.TS `5297066`
(`tariff-refused-period-energy-largest-decimal`), and calculate with whole numbers beyond Int64 (`tariff-energy-beyond-int64`).
A session on the last day of the year 9999, which WWCP_POI3 refused as its calendar ends there, it prices since `49f2971`, as 14.8
says since (`tariff-first-day`, `tariff-last-day`, `tariff-last-day-next-in-time-zone`).

<a id="d60-basic-constraints-writing-false"></a>
## D60. ✅ Basic constraints writing FALSE

**Vector:** `meterKey-refused-leaf-basic-false` of `poi-verifier.json`: a meter certificate whose `basicConstraints` is
`SEQUENCE { BOOLEAN FALSE }`. DER omits a value that is the default (X.690, 11.5), so this is no valid DER.

**Where:** `TryReadBasicConstraints` of `WWCP_POI3/Verifier/VerifiedMeterKeyBinding.cs` takes it; WWCP_POI.TS refuses it:
"The certificate 1 of the measurement public key has an invalid basicConstraints extension!". SPECIFICATION.md 14.1 asks for "a
valid DER `basicConstraints` extension when present".

**Why it matters:** low (interop): the certificate means the same either way. Certificates in the field are known to write it.

**Decided** (Achim, 2026-12-29): such a certificate is refused, as 14.1 asks for valid DER.

**Fixed** in WWCP_POI `49f2971`; 14.1 names both since then, a `cA` of FALSE and a TRUE not written as `0xFF`
(`meterKey-refused-leaf-basic-true-1`, which both refused already).

<a id="d61-public-url-backslash-in-path"></a>
## D61. ✅ A backslash in the path of a public URL

**Vector:** `trustlist-refuse-issuer-url-backslash-path` of `poi-discovery.json`: `https://metrology.example.eu/…\eu`.
SPECIFICATION.md 14.6 says since WWCP_POI `5fdeb29` that a public URL is written without a `\`; WWCP_POI3 refuses it.

**Where:** `PUBLIC_URL` of `src/verifier/pricePublication.ts` of WWCP_POI.TS excluded a `\` before and within the host only; `URL`
made a slash of the one in the path.

**Why it matters:** low (interop): two spellings of one URL.

**Fixed** in WWCP_POI.TS `e5520d3`, which excludes it from the path and the query as well.

<a id="d62-tariff-validity-of-every-slice"></a>
## D62. ✅ The validity of a tariff, asked of every slice

**Vectors:** `tariff-past-valid-until-second-period`, `-midnight`, `-next-day` and `-reservation` of `poi-tariffs.json`, and
`tariff-refused-tariff-valid-during-offer`, which both priced. SPECIFICATION.md 14.8, since WWCP_POI `49f2971`: a session is priced by its tariff when its first period, also a reservation,
begins within `[validFrom, validUntil)`, however long it lasts and however it is cut (Achim, 2026-12-29,
[O10](#o10-session-past-the-tariff)).

**Where:** both had it, in the same words, "Period 0: slice at '...' is not before the tariff's validUntil '...'!": `TryCalculate` of
`WWCP_POI3/Verifier/ChargingSessionCost.cs` and `calculateChargingSessionCost` of `src/verifier/sessionCost.ts` compare the start of
every slice the tariff prices, not that of the session. Given without its `validUntil`, both calculate what each vector says.

**Why it matters:** medium: whether a session has a price hung on a meter reading within it, or on its passing midnight.

**Fixed** in WWCP_POI `49f2971`, in the same words, naming the start of the session, and in WWCP_POI.TS `5297066`.

<a id="d63-tariff-limits-of-zero"></a>
## D63. ✅ A tariff element whose energy or duration is limited to 0

**Vectors:** `tariff-energy-limits-of-zero` and `tariff-duration-limits-of-zero` of `poi-tariffs.json`. SPECIFICATION.md 14.8: an
element applies while `cumulativeEnergyWh < maxEnergy` and `elapsedSeconds < maxDuration`; 0 is not below 0. Decided (Achim,
2026-12-29, [O12](#o12-zero-energy-and-duration)): the text stays, the implementations follow.

**Where:** both except it alike: `ChargingSessionCost.cs` (`!PositiveEnergy && ...`, `!PositiveDuration && ...`) and `src/verifier/sessionCost.ts`
(`zeroEnergyMatch`, `zeroPointMatch`). A period without energy, at the cumulative energy 0, is priced by an element of `minEnergy` and `maxEnergy` 0,
a period without duration, at the start of the session, by one of `minDuration` and `maxDuration` 0: another cost than that of the vector, no
refusal. The harnesses hold a deviating implementation to giving another cost, or none.

**Why it matters:** low: such an element is rare, but it would bill a flat fee by a rule the text does not have.

**Fixed** in WWCP_POI `2199608` and WWCP_POI.TS `483ef10`: both compare with `maxEnergy` and `maxDuration` alone.

What both do right already: an element up to 1 Wh or 1 s applies to such a period (`tariff-no-energy-below-max-energy`,
`tariff-no-duration-below-max-duration`), one limited to 0 to no other (`tariff-energy-limits-of-zero-charged`,
`tariff-duration-limits-of-zero-half-hour`), and one of other equal limits to none at all (`tariff-energy-of-equal-limits`,
`tariff-duration-of-equal-limits`).

<a id="d64-trust-anchor-host-as-written"></a>
## D64. ✅ A trust anchor naming a host not in ASCII

**Vectors:** `trust-anchor-host-umlaut`, `-umlaut-second`, `-kelvin-sign`, `-full-stop`, `-percent` and `-percent-umlaut` of `poi-trust.json`
(`trustAnchors`), each next to its control. SPECIFICATION.md 8.6, since WWCP_POI `4f842c8`: the host of each URL is written in
ASCII and not percent-encoded, an internationalized one in Punycode; a trust anchor naming another is refused.

**Where:** `URL_PATTERN` of `src/proofs/trustAnchor.ts` takes any host without white space. WWCP_POI3 refuses each since `4f842c8` ("The host of the
URL '...' of a trust anchor must be written in ASCII, an internationalized one in Punycode, 'xn--…'!"); before, it refused an umlaut
for another reason and took a Kelvin sign, U+212A, for the letter k, as reported by WWCP_POI.

**Why it matters:** medium: a trust anchor says whom to trust and where to ask. Of a host each verifier maps by itself, two may ask
two servers. The proofs are signed, so none of them is believed for its name.

**Fixed** in WWCP_POI.TS `483ef10`, in the same words, also for a QR code and a URL.

Both take a host in Punycode, one with a port, an IPv4 address and an IPv6 address in brackets
(`trust-anchor-host-punycode`, `-port`, `-ipv4`, `-ipv6`). The vectors of the hosts give trust anchors as JSON.

<a id="d65-evtaler-price-beyond-decimal"></a>
## D65. ✅ An EV Taler price beyond the largest decimal

**Vectors:** `evtaler-step-beyond-decimal`, `evtaler-step-of-time-beyond-decimal`, `evtaler-session-beyond-decimal`,
`evtaler-session-largest-decimal`, `evtaler-session-price-beyond-decimal` and `evtaler-settlement-orders-beyond-decimal` of `poi-evtaler.json`. `concepts/EVTaler.md`, section 7, since WWCP_POI
`a275078`: where the price components are in the range of a decimal, but not what is calculated of them, the step or the settlement
statement is refused.

**Where:** `stepPrice` and `sessionPrice` of `EVTalerRates` (`src/evTaler/amounts.ts`) throw a `DecimalRangeError`, "Value was either too large or
too small for a Decimal.", which does not say what of. WWCP_POI3 threw an `OverflowException` before and refuses since `a275078`: "The price of what a
step covers, ..., exceeds the range it can be calculated in!", "The price of the session exceeds the range it can be calculated in!".

**Why it matters:** low: no price comes of it, and no session gets there; as [D59](#d59-number-above-the-range-throws), it ends whoever calls it unprepared.

**Fixed** in WWCP_POI.TS `483ef10`, in the same words.

Up to the largest decimal both price alike (`evtaler-step-below-largest-decimal`, `evtaler-session-below-largest-decimal`). A settlement statement whose orders add up to
more than a decimal holds is refused as it is read, before its signature is looked at (`evtaler-settlement-orders-beyond-decimal`): WWCP_POI3 says that what was paid
is not their sum, WWCP_POI.TS threw the same `DecimalRangeError`. What is checked after its signature would have to be signed anew: no vector holds it.

<a id="d66-trust-anchor-quorum-null"></a>
## D66. ✅ A trust anchor whose minConsensus is null

**Vector:** `trust-anchor-json-quorum-null` of `poi-trust.json`: a trust anchor of two holders in JSON, its `minConsensus` `null`.
SPECIFICATION.md 8.6: a trust anchor names its `minConsensus`, unless 1; section 2: absent values are left out.

**Where:** `TrustAnchor.fromJSON` (`src/proofs/trustAnchor.ts`) reads `get(...) ?? 1`, which takes `null` for one not given, so of 1. WWCP_POI3 refuses it,
"The minConsensus of a trust anchor must be a whole number from 1 to 255!", and so does WWCP_POI.TS itself in a QR code
(`trust-anchor-qr-code-quorum-null`).

**Why it matters:** medium: it falls to the weaker side. One holder of the two then vouches for the network alone.

**Fixed** in WWCP_POI.TS `1c829bb`: `null` is given, and no number.

<a id="d67-trust-anchor-name-no-text"></a>
## D67. ✅ A trust anchor whose name is no text

**Vector:** `trust-anchor-json-name-number` of `poi-trust.json`: the `name` is `{ "en": 1 }`. SPECIFICATION.md 8.6 and section 2: a multi-language
text, keyed by the code of a language.

**Where:** WWCP_POI3 reads the name and the description with `ImmutableI18NString.TryParse` of Styx, which takes a number, `true`, `null` or an object for a
text, the one behind [D10](#d10-text-of-no-language). WWCP_POI.TS refuses it, "The name and the description of a trust anchor are multilingual texts!",
and so does WWCP_POI3 itself in a QR code (`trust-anchor-qr-code-name-number`). `null`, `true` and an object were probed, not made vectors.

**Why it matters:** low: name and description are to show only, and not trusted (8.6).

**Fixed** in WWCP_POI `94d02a9`: what is no text is refused in the words of WWCP_POI.TS, in the name and in the description.

<a id="d68-trust-anchor-cbor-not-deterministic"></a>
## D68. ✅ A QR code whose CBOR is not deterministic

**Vectors:** `trust-anchor-qr-code-out-of-order`, `-long-integer`, `-long-length` and `-indefinite-text` of `poi-trust.json`: the keys of the map in another
order, an integer and a length in two bytes where one does, a text of indefinite length. SPECIFICATION.md 8.6: the QR code holds the
Base45 of the deterministic CBOR; decided (Achim, 2026-12-29, [O13](#o13-reading-a-trust-anchor)): another one is refused.

**Where:** `RoamingNetworkTrustAnchor.TryParse(String)` of WWCP_POI3 reads the CBOR with `CBORValue.Parse`, which takes any well-formed one.
WWCP_POI.TS refuses each, "Invalid deterministic CBOR: …".

**Why it matters:** low: it says the same trust anchor, but one of them has then many QR codes, and only one verifier of two reads them.

**Fixed** in WWCP_POI `94d02a9`: "The QR code of a trust anchor is no deterministic CBOR: …", with what its CBOR reader says of it ([O6](#o6-reasons)).

<a id="d69-trust-anchor-network-as-written"></a>
## D69. ✅ A trust anchor whose roaming network is written otherwise

**Vectors:** `trust-anchor-json-id-number`, `-json-id-upper-case`, `-json-id-with-spaces`, `-json-url-upper-case-id`, `-json-url-id-with-space`,
`-json-url-after-space` and `trust-anchor-qr-code-id-upper-case` of `poi-trust.json`: `RN1` beside `rn1`, in the `@id` or in a further URL, spaces around the `@id`, behind the
roaming network of a URL or before a URL, and the `@id` as the number 1. Decided (Achim, 2026-12-29, [O13](#o13-reading-a-trust-anchor)): refused.

**Where:** WWCP_POI3 reads the `@id` and the roaming network of each URL as `RoamingNetwork_Id`, which trims and compares without case, the
`@id` in JSON also from a number, and `URL.TryParse` trims. WWCP_POI.TS compares them as written.

**Why it matters:** low: such a trust anchor names no other keys, but two verifiers of one QR code disagree whether it is one.

**Fixed** in WWCP_POI `94d02a9`: the `@id` is a text, it and the roaming network of each URL are compared as written, and no URL is trimmed. SPECIFICATION.md 8.6 says so since `94d02a9`.

<a id="d70-trust-anchor-broken-escape"></a>
## D70. ✅ A broken percent escape in a trust anchor

**Vectors:** `trust-anchor-json-url-broken-escape` (`…/RNs/rn%1`), `trust-anchor-json-url-escape-no-utf-8` (`…/RNs/rn%FF`) and
`trust-anchor-url-key-broken-escape` (a percent sign after the last key of a URL) of `poi-trust.json`. Decided (Achim, 2026-12-29,
[O13](#o13-reading-a-trust-anchor)): refused, the first two as URLs of no roaming network, the third as a key that is none.

**Where:** WWCP_POI3 takes the first two, `Uri.UnescapeDataString` leaving what it cannot read, so the roaming network is one named `rn%1`; the third it refuses
rightly. WWCP_POI.TS ends all three in the `URIError` of `decodeURIComponent`, "URI malformed", which says nothing of a trust anchor and is no `POIError`. The TS
harness holds it to ending in anything but the reason.

**Why it matters:** low: an app that catches a `POIError` alone is ended by a QR code it scans.

**Fixed** in WWCP_POI `94d02a9` and WWCP_POI.TS `1c829bb`: in the same words. So is a further URL whose own escapes are broken, "A further URL of a trust anchor, '…', is no URL!" (`trust-anchor-url-also-at-broken-escape`, `-also-at-escape-no-utf-8`).

<a id="d71-absence-empty-complete-array"></a>
## D71. ✅ A child array given completely as an empty array proves no absence

**Vector:** `lifecycle-absence-empty-complete-array` of `poi-lifecycle.json`: the EVSEs of a station given completely, as an empty array, prove that
DE*GEF*E1*2 is none of them. SPECIFICATION.md 14.12: a complete array that contains no element of that `@id` proves its absence (`"complete-array"`),
and the root of an empty child array is defined (8.2).

**Where:** `resolveTargetAbsenceInForm` of WWCP_POI.TS (`absenceProof.ts`): "Complete child array 'EVSEs' must not be an empty JSON array; empty arrays
are omitted!". WWCP_POI3 takes it.

**Why it matters:** low: a content leaves empty arrays out (section 1), so no server of ours gives one. If it is to be refused, 14.12 has to say so.

**Fixed** in WWCP_POI.TS `1c829bb`: it takes the empty array, as 14.12 reads.

<a id="d72-absence-path-out-of-order"></a>
## D72. ✅ The path of a proof of absence goes on through a complete array out of order, or naming an entity twice

**Vector:** `lifecycle-absence-refused-path-station-twice` of `poi-lifecycle.json`: the path goes through charging stations given completely, naming
DE*GEF*S1 twice; the EVSE asked for is at the second one only. SPECIFICATION.md 14.12: the `@id`s of a complete array are in strict ordinal order.

**Where:** `findEntityInForm` of WWCP_POI.TS takes the first entity of that `@id` and never looks at the order of the array; it checks the order only of
the array the target would be in. WWCP_POI3 refuses it: "Complete child array 'chargingStations' is not in strict ordinal @id order!".

**Why it matters:** high: the proof says an EVSE is absent that the same document gives. It takes a network whose operator signed it that way, but that a proof of absence
holds whatever a server gives is what it is for.

**Fixed** in WWCP_POI.TS `1c829bb`: in the words of WWCP_POI3, on the way as at its end.

<a id="d73-absence-path-below-absent-ancestor"></a>
## D73. ✅ Below an absent ancestor, a path naming an `@id` with a space behind it is taken

**Vector:** `lifecycle-absence-refused-path-untrimmed-id-below-absent` of `poi-lifecycle.json`: below the absent charging pool DE*GEF*P9 the path goes on to
a charging station with a space behind its `@id`. SPECIFICATION.md 14.12: the rest of the request is checked all the same below an absent ancestor.

**Where:** `VerifiedAbsenceProof` of WWCP_POI3 checks the text of a step only where it reaches it, below an absent ancestor only its child array
([D22](#d22-below-an-absent-ancestor-an-unknown-child-array-is-taken) added that). WWCP_POI.TS refuses it: "Invalid absence proof path step!".

**Why it matters:** low: nothing is proven that is not so; a mistake in a request goes unnoticed.

**Fixed** in WWCP_POI `f8325c9`: in the words of WWCP_POI.TS. 14.12 says so since.

<a id="d74-absence-network-id-number"></a>
## D74. ✅ A proof of absence of a roaming network whose `@id` is a number is taken

**Vector:** `lifecycle-absence-refused-network-id-number` of `poi-lifecycle.json`: the `@id` of the roaming network of the proof is the number 1, the
network asked for `1`.

**Where:** WWCP_POI3 reads the `@id` with `Value<String>()`, which makes a text of a number. WWCP_POI.TS refuses it: "Absence proof roamingNetwork '@id'
does not match '1'!".

**Why it matters:** low: the root is that of the number, so an operator must have signed it.

**Fixed** in WWCP_POI `f8325c9`: in the words of WWCP_POI.TS.

<a id="d75-archive-hash-algorithm-default"></a>
## D75. ✅ The `hashAlgorithm` left out of a pruned base is read as `sha256`, whatever the history; `null` is read as left out

**Vectors:** of `poi-lifecycle.json`, `lifecycle-archive-pruned-base-without-hash-algorithm` (the base of a sha256 history) and
`lifecycle-archive-pruned-base-of-sha384-without-hash-algorithm`: `base.prunedRoamingNetwork` without `hashAlgorithm`, which is then the one of the first
`effectiveTree` ETag of `base.commit.eTags` (SPECIFICATION.md 10.6); and `lifecycle-archive-refused-base-hash-algorithm-null`, `null`, which is not left out.

**Where:** WWCP_POI.TS requires it: "Redacted archive segment base requires a valid 'hashAlgorithm'!" (`archiveRedaction.ts`). WWCP_POI3 reads one left
out, and `null`, as `sha256` (`ArchiveRedaction.cs`), so the base of sha384 "does not reconstruct base commit effectiveTree ETag!".

**Why it matters:** medium: a segment written as 10.6 allows is refused by one, and by both where the history is not of SHA-256. Both write it themselves.

**Fixed** in WWCP_POI.TS `1c829bb`, which takes the algorithm of the first `effectiveTree` ETag of the base commit, and in WWCP_POI `f8325c9`, which does so as well and refuses `null`; 10.6 says of
`null` that it is refused.

<a id="d76-archive-empty-statement-batches"></a>
## D76. ✅ An archive segment giving its archived statements as an empty array is taken

**Vectors:** `lifecycle-archive-refused-price-batches-empty` and `-status-batches-empty` of `poi-lifecycle.json`: `checkpointPriceStatements` or
`checkpointStatusStatements` as `[]`. SPECIFICATION.md 10.6: both omitted when empty, so that a segment without them stays as it was, byte for byte.

**Where:** WWCP_POI.TS reads an empty array as none. WWCP_POI3 refuses it: "checkpointPriceStatements must be a non-empty array when present!".

**Why it matters:** low: two writings of one segment.

**Fixed** in WWCP_POI.TS `1c829bb`: in the words of WWCP_POI3.

<a id="d77-archive-info-as-written"></a>
## D77. ✅ The `number`, `size` and `archivedAt` of an archive segment are not checked

**Vectors:** of `poi-lifecycle.json`, `lifecycle-archive-refused-info-number-zero` (segments are numbered from 1, SPECIFICATION.md 10.6),
`-info-another-size` (a `size` of 3 beside two `commitIds`) and `-info-archived-at-without-milliseconds` (section 1, timestamps).

**Where:** `ArchiveSegmentRedactor.TryVerify` of WWCP_POI3 compares the `commitIds`, the root and the end of `info` with the commits, not these three.
WWCP_POI.TS refuses each.

**Why it matters:** low: the commits are what they are; an app showing `info` shows what no one checked.

**Fixed** in WWCP_POI `f8325c9`; 10.6 names the three. The number and the size each refuses in its own words.

<a id="d78-archive-redacted-commit-context"></a>
## D78. ✅ A redacted commit of another `@context` is taken

**Vector:** `lifecycle-archive-refused-redacted-commit-another-context` of `poi-lifecycle.json`. SPECIFICATION.md 1.1: a reader refuses a context it does
not know.

**Where:** WWCP_POI3 allows `@context` on a redacted commit and does not look at it. WWCP_POI.TS: "Invalid @context on redacted archived commit!".

**Why it matters:** low.

**Fixed** in WWCP_POI `f8325c9`: in the words of WWCP_POI.TS.

<a id="d79-archive-other-elements"></a>
## D79. ✅ What is no object, or names no checkpoint, is passed over in an archive segment

**Vectors:** of `poi-lifecycle.json`, a text beside the batches of price or status statements (`lifecycle-archive-refused-price-batch-text`,
`-status-batch-text`), a batch without its `checkpointId` (`-price-batch-without-checkpoint`, `-status-batch-without-checkpoint`), a text beside the
statements of a batch (`-price-statement-text`, `-status-statement-text`), and the number 1 beside the parent of a redacted commit
(`-redacted-commit-parent-number`).

**Where:** WWCP_POI3 goes through them with `OfType<JObject>()` and reads a `checkpointId` left out as an empty text, which no checkpoint given has.
WWCP_POI.TS refuses each.

**Why it matters:** medium: that archived statements are complete is told by the root of their checkpoint, but a batch no checkpoint can be found for is passed over
without a word.

**Fixed** in WWCP_POI `f8325c9`, also in 10.6: "anything else is refused, not passed over".

<a id="d80-archive-texts-of-another-type"></a>
## D80. ✅ What was redacted is named by a number, or by an object, which throws

**Vectors:** `lifecycle-archive-refused-redacted-commit-marker-entity-id-number` and `-marker-entity-type-object` of `poi-lifecycle.json`: `redacted.entities`
naming an entity by the number 1, or its type by an object.

**Where:** WWCP_POI3 reads both with `Value<String>()`: the number is taken, at the object it throws an `InvalidCastException`, "Cannot cast
Newtonsoft.Json.Linq.JObject to Newtonsoft.Json.Linq.JToken.", from a `TryVerify`. WWCP_POI.TS: "The property 'entityId' must be a text!".

**Why it matters:** low, but a `TryVerify` that throws ends an app given a segment of a stranger.

**Fixed** in WWCP_POI `f8325c9`: in the words of WWCP_POI.TS.

<a id="d81-archive-checkpoint-twice"></a>
## D81. ✅ A checkpoint given twice beside an archive segment is taken

**Vector:** `lifecycle-archive-refused-checkpoint-elsewhere-twice` of `poi-lifecycle.json`: beside its own, the segment is given twice a checkpoint of a commit it
does not hold, which given once is passed over (`lifecycle-archive-checkpoint-elsewhere`). SPECIFICATION.md 10.6, since WWCP_POI `f8325c9`: a checkpoint given twice MUST be refused.
Until then 10.6 left it open, and the vector, `lifecycle-archive-checkpoint-elsewhere-twice`, was one to take.

**Where:** WWCP_POI.TS verifies the segment. WWCP_POI3 threw an `ArgumentException` of `ToDictionary` before and refuses since `f8325c9`: "The checkpoint '…' is given more than once!".
A checkpoint of the segment given twice both refuse, WWCP_POI.TS for the commits it finds missing (`lifecycle-archive-refused-checkpoint-twice`).

**Why it matters:** low: what is proven is proven; whoever collected the checkpoints made a mistake.

**Fixed** in WWCP_POI.TS `30aa5e6`.

<a id="d82-archive-redaction-below"></a>
## D82. ✅ Redacting an entity leaves the commits that touch what is below it

**Vectors:** of `poi-lifecycle.json`, redacting the charging pool DE*GEF*P1 or the operator DE*GEF, where a commit removes a station of that pool
(`lifecycle-archive-redacted-station-below-the-pool`, `-station-below-the-operator`), the charging station DE*GEF*S1, where a commit changes its EVSE without naming
the station (`-evse-below-the-station`), and that pool, where one commit adds a station to it and the next one names the station (`-station-added-below-the-pool`).
Decided (Achim, 2026-12-30, [O15](#o15-erasing-with-children)): what is erased is erased with all below it. Not redacted is a commit that touches a sibling alone
(`-sibling-alone`), which both keep.

**Where:** `ArchiveSegmentRedactor.TryRedact` of WWCP_POI3 and `redactArchiveSegment` of WWCP_POI.TS look for the entity itself in a change, and for its `@id` in
`oldValue` and `newValue`, not at the parent a change names nor at the place of the entity it changes. Each of these commits stays as it was.

**Why it matters:** high: who erases a private charging pool for its owner takes it as erased, while the archive still gives its stations with all they hold.

**Fixed** in WWCP_POI `f8325c9` (`ArchivePlaces.cs`) and WWCP_POI.TS `120d067` (`archivePlaces.ts`): both look for the place of an entity in every version of the segment. Where the segment no longer
tells it, 10.6 counts the entity as below every erased one that can embed it, of the operator its identification names; no vector holds that yet.

<a id="d83-archive-redaction-again"></a>
## D83. ✅ A segment redacted already is not redacted further in its base, without a word

**Vectors:** `lifecycle-archive-redacted-again-station`, `-again-evse` and `-again-pool` of `poi-lifecycle.json`: a segment from which the charging station DE*GEF*S2 is erased,
redacted once more, for the other station of its pool, for an EVSE of that station, and for the pool. Decided (Achim, 2026-12-30, [O16](#o16-redacting-again)):
the base is pruned further. Erasing DE*GEF*S2 again, or a station the segment does not hold, leaves it valid (`-again-the-same`, `-again-nothing`), as both do.

**Where:** `ArchiveSegmentRedactor.TryRedact` of WWCP_POI3 and `redactArchiveSegment` of WWCP_POI.TS prune `base.roamingNetwork` alone. Where `base.prunedRoamingNetwork`
is given in its place they go on to the commits, and return the segment as redacted. The harnesses find the entity still named in its base.

**Why it matters:** high: requests to erase come one after the other, and every one after the first is reported as done while the archive still gives the data.

**Fixed:** WWCP_POI.TS `da07eb6` prunes `base.prunedRoamingNetwork` further. WWCP_POI3 does since WWCP_POI `95731e9`, and 10.6 says it.

<a id="d84-trust-anchor-url-as-written"></a>
## D84. ✅ A trust anchor whose URL has a host or a port that is none, a control character or a backslash is taken

**Vectors:** 30 of `trustAnchors` of `poi-trust.json`, each a trust anchor whose second URL alone is changed: `trust-anchor-url-host-label-empty`, `-label-empty-first`, `-label-empty-last`,
`-underscore`, `-hyphen-first`, `-hyphen-last`, `-label-64`, `-port-alone`, `-ipv6-zone`, `-ipv6-no-brackets`, `-ipv6-more`, `-port-0`, `-port-empty`, `-port-leading-zero`, `-port-sign`,
`-port-65536` and `-port-letter`; `trust-anchor-url-null-character`, `-control-1f`, `-control-7f`, `-next-line`, `-control-9f`, `-backslash` and `-backslash-after-host`; and the port 0 and a
backslash in the other forms, a QR code (`trust-anchor-qr-code-url-…`), a URL scanned (`trust-anchor-url-scanned-…`) and a further one of it (`trust-anchor-url-also-at-…`).
SPECIFICATION.md 8.6, since WWCP_POI `94d02a9`: a URL names a host name of RFC 1123, an IPv4 address or an IPv6 address in brackets without a zone, and, if any, a port from 1 to 65535
without leading zeros; no white space, no control characters and no `\`.

**Where:** `URL_PATTERN` of `src/proofs/trustAnchor.ts` takes for a host whatever has no slash, no `?`, no `#` and no white space, and for a path whatever has no white space to JavaScript.
WWCP_POI3 refuses each since `94d02a9`: "The URL '…' of a trust anchor must name a valid host and, if any, a port from 1 to 65535!" and "… must not contain white space, control characters or
a backslash!".

**Why it matters:** medium: whom an app asks is what a trust anchor says. `https://mirror.example\@hub.example/…` is the host `mirror.example` to a browser and `hub.example` to who looks for the
last `@`. The proofs are signed, so none of the servers is believed.

Both refuse white space JavaScript knows as such, each in its own words (`trust-anchor-url-space`, `-tab`, `-no-break-space`, `-line-separator`, `-ideographic-space`, `-byte-order-mark`), and a
URL without a host (`-host-none`). Both take a dot at the end of a host, a label of 63 characters, the ports 1 and 65535, an IPv6 address with a port, and in a path a letter not in ASCII, a zero width
space and what is percent-encoded (`trust-anchor-host-trailing-dot`, `-label-63`, `-port-1`, `-port-65535`, `-ipv6-port`, `trust-anchor-url-path-…`).

**Fixed** in WWCP_POI.TS `da07eb6`: in the words of WWCP_POI3, also where both refused in their own before.

<a id="d85-network-urls-as-written"></a>
## D85. ✅ A roaming network naming URLs its trust anchor would not take is taken

**Vectors:** `urls-identification-in-another-case`, `-space-in-path`, `-backslash-in-path`, `-next-line-in-path`, `-port-0`, `-port-leading-zero`, `-port-empty` and `-ipv6-zone` of
`poi-histories.json`: a change set of rn1 naming such a URL among its `urls`, with the ETags of its result. SPECIFICATION.md 2, since WWCP_POI `94d02a9`: each is written as the trust anchor of
the roaming network takes it (8.6), its last segment the `@id` of the roaming network as written.

**Where:** `invalidNetworkURLs` of `src/network/reading.ts` reads a URL as Hermod does and compares the roaming network without case. WWCP_POI3 refuses each since `94d02a9`. The vector
`urls-in-other-forms` named `https://alpha.example/RNs/RN1` before, which both took: it is one with an escaped letter now, `RNs/r%6E1`.

**Why it matters:** medium: the two disagree on a version, and so on every one after it. A network naming such a URL has a trust anchor no verifier takes.

A percent sign behind the roaming network both refuse, each in its own words (`urls-identification-broken-escape`).

**Fixed** in WWCP_POI.TS `da07eb6`: the `urls` of a roaming network are read as those of its trust anchor (`networkURLs.ts`), in the words of WWCP_POI3.

<a id="d86-evtaler-time-after-9999"></a>
## D86. ✅ EV Taler contract terms naming a time after the year 9999 are taken

**Vectors:** `evtaler-terms-pay-deadline-after-9999`, `evtaler-terms-refund-deadline-after-9999` and `evtaler-terms-refund-deadline-2-53` of `poi-evtaler.json`. `concepts/EVTaler.md`, since
WWCP_POI `9569e9b`: contract terms naming as `timestamp`, `pay_deadline` or `refund_deadline` a `t_s` above 253402300799 are refused. Decided (Achim, 2026-12-30, [O14](#o14-taler-time-after-9999)).

**Where:** `timeOf` of `src/evTaler/contractTerms.ts` takes any whole number from 0 on. WWCP_POI3 threw an `ArgumentOutOfRangeException` before and refuses since `9569e9b`: "The '…' of
contract terms is a time after the year 9999!". Contract terms made after the year 9999 both refuse, WWCP_POI.TS as it finds no price statement of that time (`evtaler-terms-timestamp-after-9999`).

**Why it matters:** low: no merchant makes such contract terms.

**Fixed** in WWCP_POI.TS `da07eb6`: in the words of WWCP_POI3, a `timestamp` after the year 9999 as well.

<a id="d87-trust-anchor-url-user"></a>
## D87. ✅ A trust anchor whose URL names a user is taken

**Vectors:** `trust-anchor-url-user`, `-user-password`, `-user-empty`, `-user-like-a-host`, `-scanned-user`, `-also-at-user`, `trust-anchor-qr-code-url-user` of `poi-trust.json`:
a user, a user with a password, an `@` alone and the host of the first URL before the host of the second one, and the user in the other forms of a trust anchor. Decided (Achim, 2026-12-30,
[O17](#o17-user-information-in-a-trust-anchor)): refused. The `reason` is the one both give of the `urls` of a roaming network (section 2), said of a trust anchor: "The URL '…' of a trust
anchor must not name user information!".

**Where:** `POINetworkURLs.IsWellWritten` of WWCP_POI3 and `checkPlainHost` of WWCP_POI.TS look at the host behind the last `@` and pass over what is before it.

**Why it matters:** medium: `https://hub.example@evil.example/…` asks `evil.example`, and whoever reads it takes `hub.example` for the one asked. The proofs are signed, so no server is
believed for its name.

**Fixed** in WWCP_POI.TS `30aa5e6` and WWCP_POI `95731e9`; 8.6 says it since.

<a id="d88-archive-erased-statements"></a>
## D88. ✅ The archived statements of what is erased are left as they are, and an erased one is not read

**Vectors:** of `poi-lifecycle.json`, a segment whose checkpoint names the price and the status statements of three EVSEs, redacted for one of them, for the charging station of two, for their
pool, and with its statements given in another order (`lifecycle-archive-redacted-statements-of-an-evse`, `-below-a-station`, `-below-the-pool`, `-given-in-another-order`); a vector tells what the
batches hold then (`redactedStatements`), as no count of the result does. `lifecycle-archive-erased-statements` verifies such a segment, and 26 refusals
(`lifecycle-archive-refused-erased-price-*` and `-erased-status-*`) hold what is wrong of one: its digest, its marker, its place, its checkpoint. They
required a capability, `erasedStatements`, until WWCP_POI.TS read them: who reads no erased statement refuses them for that. `lifecycle-archive-redacted-effective-last-changes` is a segment whose base names the `effectiveLastChanges` of what is erased.

SPECIFICATION.md 10.6, since WWCP_POI `f8325c9` (Achim, 2026-12-30, [O15](#o15-erasing-with-children)): a statement of what is erased, or of what was below it, is replaced at its place in the batch by
`{ "digest": …, "redacted": { … } }`, and the `effectiveLastChanges` of it are left out.

**Where:** `redactArchiveSegment` of WWCP_POI.TS goes through the base and the commits alone, and `verifyArchiveSegment` reads every element of a batch as a statement. WWCP_POI3 does both since `f8325c9`.

**Why it matters:** high: when a private charging station was in use stays in the archive after it was erased. And a segment WWCP_POI3 redacted is refused by WWCP_POI.TS.

**Fixed** in WWCP_POI.TS `30aa5e6`.

<a id="d89-publication-id-control"></a>
## D89. ✅ A publication identifier holding a control character from U+007F to U+009F is taken

**Vectors:** of `poi-discovery.json`, a curator anchor and its list whose `issuerId` holds U+007F, U+0080 or U+009F or begins with U+0085 (`trustlist-refuse-curator-issuer-delete`, `-c1-control`,
`-last-c1-control`, `-next-line-before`), and a witness whose `id` holds U+0080 (`trustlist-refuse-witness-id-c1-control`). SPECIFICATION.md 14.6 and 13.4, since WWCP_POI `f8325c9`: 1 to 512
UTF-16 code units, no control character of either block, no white space nor U+FEFF at the edges, refused, not trimmed.

**Where:** WWCP_POI.TS looks for characters below U+0020 alone. WWCP_POI3 did so before `f8325c9`, but for U+0085 at an edge, which `Trim()` takes for white space and `trim()` does not.
White space and U+FEFF at the edges both refuse now, and both count as UTF-16 does (`trustlist-accept-issuer-512-in-utf-16`, `-spaces-within`, `-zero-width-space`).
The identifiers of price publications (14.6) are read the same way, which `publicationPolicy-refused-id-*` and `publicationReceipt-refused-witnessid-*` hold.

**Why it matters:** low: two identifiers that look alike.

**Fixed** in WWCP_POI.TS `30aa5e6`.

<a id="d90-trust-anchor-host-ipv4"></a>
## D90. ✅ A host whose last label is a number and which is no IPv4 address is taken

**Vectors:** of `poi-trust.json`, `trust-anchor-url-host-ipv4-256`, `-256-last`, `-leading-zero`, `-octal`, `-three-numbers`, `-five-numbers`, `-one-number`, `-hexadecimal`, `-hexadecimal-last`,
`-name` and `-256-dot`, and `256.1.1.1` in the other forms of a trust anchor (`trust-anchor-url-scanned-host-ipv4-256`, `-url-also-at-host-ipv4-256`, `trust-anchor-qr-code-url-host-ipv4-256`);
of `poi-histories.json`, `urls-host-ipv4-256` and `-host-ipv4-leading-zero`, as section 2 has the `urls` of a roaming network written as its trust anchor takes them. Decided (Achim,
2026-12-31, [O17](#o17-user-information-in-a-trust-anchor)): refused. The rule is the one of 14.6 for a public source URL: a host whose last label is a number, decimal or hexadecimal after `0x`,
a dot at its end left out, is an IPv4 address or none. An IPv4 address is written as four decimal numbers from 0 to 255 without leading zeros. The `reason` is the one of any other host that is
none: "The URL '…' of a trust anchor must name a valid host and, if any, a port from 1 to 65535!". The generator holds each of them to `new URL()` of Node.js: refused, or another host.

Taken by both, and to be taken: `0.0.0.0`, `255.255.255.255`, and the names `1.example`, `192.0.2.01.example`, `mirror.1a` and `mirror.0xg` (`trust-anchor-host-…`).

**Where:** `URLHost.TryParse` of Hermod, which `POINetworkURLs.IsWellWritten` of WWCP_POI3 asks, and `isURLHost` of WWCP_POI.TS, made after it: what is no IPv4 address is read as a host name,
the labels of which may be digits alone.

**Why it matters:** medium: 8.6 has every verifier ask the same host. Of `192.0.2.010` a browser asks `192.0.2.8`, others `192.0.2.10`, and others look up a name.

**Fixed** in WWCP_POI.TS `49d0e40` and WWCP_POI `95731e9`; 8.6 and section 2 say it since.

<a id="d91-epoch-recovery-abandoned-epoch"></a>
## D91. ✅ An epoch recovery abandoning the epoch 4294967297 is taken as one abandoning the epoch 1

**Vector:** `lifecycle-recovery-refused-abandoned-epoch-2-32-plus-1` of `poi-lifecycle.json`: an epoch recovery whose `abandonedEpoch` is 4294967297, 2^32 + 1, and whose new epoch is 2, signed
as such by its surviving holder and its witnesses. SPECIFICATION.md 14.14, invariant 1: `newEpoch.epoch` MUST equal `abandonedEpoch + 1`.

**Where:** `EpochRecovery.TryParse` of WWCP_POI3 reads the number with 64 bits and casts it to an `UInt32` without asking for its size: `(UInt32) abVal.Value<Int64>()` is 1. WWCP_POI.TS refuses
what is above 2^32 - 2: "Invalid abandonedEpoch in epoch recovery document!".

**Why it matters:** medium: what is verified is not what was signed. Nobody gains by it here, as holders and witnesses signed the document; but the two verifiers disagree on a recovery.

**Fixed** in WWCP_POI `95731e9`, in the words of WWCP_POI.TS; 14.14 names the limit, `1 ≤ abandonedEpoch ≤ 2^32 − 2`.

<a id="d92-epoch-recovery-json-types"></a>
## D92. ✅ An epoch recovery naming a number or a boolean for a text is taken, and an object throws

**Vectors:** of `poi-lifecycle.json`, a recovery whose `reason` is the number 5, `true` or an object of languages (`lifecycle-recovery-refused-reason-number`, `-reason-boolean`, `-reason-object`),
one with a signature of a witness nobody knows whose `witness` is the number 5 (`-witness-signature-witness-number`), and `abandonedEpoch` and `sequence` of 10^20
(`-abandoned-epoch-beyond-64-bit`, `-anchor-sequence-beyond-64-bit`). As [D80](#d80-archive-texts-of-another-type) for archive segments.

**Where:** `Value<String>()` of Newtonsoft in `EpochRecovery.TryParse` makes the text "5" of the number 5 and "True" of `true`, and throws an `InvalidCastException` for an object; `Value<Int64>()`
throws for an integer beyond 64 bits. `TryParse(String, …)` catches what is thrown, `TryParse(JToken, …)` does not. The other texts and numbers of it are read alike: there the number is no
hexadecimal text or no roaming network of the trust anchor, and refused.

**Why it matters:** low: the signatures are over the document as given. A server reading the JSON it received must be ready for the exception.

**Fixed** in WWCP_POI `95731e9`: refused.

<a id="d93-evidence-record-epochs"></a>
## D93. ✅ An evidence record of the source epoch 4294967297 is taken as one of the epoch 1

**Vectors:** of `poi-lifecycle.json`, `lifecycle-evidence-refused-source-epoch-2-32-plus-1`: an evidence record of the source epoch 4294967297 and the target epoch 4294967298, signed as such, of
checkpoints of the epoch 1; and `-target-epoch-2-32-plus-2`, of the epoch 1 targeting 4294967298. SPECIFICATION.md 14.13: a checkpoint is of the `sourceEpoch` of the record.

**Where:** `CheckpointEvidenceRecord.TryParse` of WWCP_POI3 compares the two numbers with 64 bits and then casts both to an `UInt32`, as [D91](#d91-epoch-recovery-abandoned-epoch): 1 and 2.
WWCP_POI.TS refuses what is above 2^32 - 1: "Invalid sourceEpoch / targetEpoch in checkpoint evidence record!".

**Why it matters:** medium: the epoch the holders signed is not the one of the checkpoints, and is said to be. A renewal compares the target epochs after the cast as well.

**Fixed** in WWCP_POI `95731e9`, in the words of WWCP_POI.TS; 14.13 names the limit, `targetEpoch ≤ 2^32 − 1`.

<a id="d94-evidence-record-json-types"></a>
## D94. ✅ An evidence record naming a number or a boolean for a text of a signature is taken, and an object throws

**Vectors:** of `poi-lifecycle.json`, `lifecycle-evidence-refused-*`. Taken: a record with, besides the signatures that count, one of a key nobody knows, whose `algorithm` is -19, `role` is `true`,
or `value` or `signer` is 5 (`signature-algorithm-number`, `signature-role-boolean`, `signature-value-number`, `signature-signer-number`). Thrown for: an object as `roamingNetworkId`,
`hashAlgorithm`, `checkpointId` of an entry or `value` of a signature (`network-object`, `hash-algorithm-object`, `entry-checkpoint-id-object`, `signature-value-object`), and 10^20 as `targetEpoch`,
`sequence`, `sequence` of an entry or `@size` (`target-epoch-beyond-64-bit`, `sequence-beyond-64-bit`, `entry-sequence-beyond-64-bit`, `archive-tree-size-beyond-64-bit`).

**Where:** `Value<String>()` and `Value<Int64>()` in `CheckpointEvidenceRecord.TryParse`, as [D92](#d92-epoch-recovery-json-types) for epoch recoveries and [D80](#d80-archive-texts-of-another-type)
for archive segments. `TryParse(String, …)` catches what is thrown, `TryParse(JToken, …)` does not.

**Why it matters:** low: such a signature counts for nothing, and the others are over the record as given. But a server reading the JSON it received must be ready for the exception.

**Fixed** in WWCP_POI `95731e9`: refused.

<a id="d95-publication-policy-numbers"></a>
## D95. A witness publication policy of a number beyond 64 bits throws

**Vectors:** `publicationPolicy-refused-organizations-beyond-64-bit` and `-clock-error-beyond-64-bit` of `poi-verifier.json`: a policy whose `requiredOrganizations`, or whose `clockErrorMs` of a
witness, is 10^20. SPECIFICATION.md 14.6: an integer from 1 to 16, and one from 0 to 300000.

**Where:** `required.Value<Int64>()` and `clockError.Value<Int64>()` in `WitnessPublicationPolicy.TryParse` of WWCP_POI3 end in an `InvalidCastException`, as in [D92](#d92-epoch-recovery-json-types)
and [D94](#d94-evidence-record-json-types). WWCP_POI.TS refuses both: "The property 'requiredOrganizations' must be a whole number from 1 to 16!".

**Why it matters:** low: a policy is the local configuration of a verifier, not what somebody sends it.

**Fixed** in WWCP_POI `464e0a1`: refused, in the words of WWCP_POI.TS; and integers beyond 64 bits as well in trust lists, trust transitions, trusted archive segments and evidence policies.

<a id="d96-publication-times"></a>
## D96. A time of a witness publication policy or a price publication receipt is taken however it is written

**Vectors:** of `poi-verifier.json`, `publicationPolicy-refused-notbefore-without-ms`, `-notbefore-with-offset`, `-notafter-without-ms`, `-notafter-with-offset`, and
`publicationReceipt-refused-observedat-without-ms`, `-observedat-with-offset`, `-signedat-without-ms`, `-signedat-with-offset`: `2026-06-01T09:59:20Z` and `2026-06-01T09:59:20.000+00:00`, the
receipts signed as they are written; and `sessionPrice-agreement-chargingstarted-without-ms`, `-with-offset`, `-signedat-without-ms`, `-signedat-with-offset`: agreements whose
price WWCP_POI3 binds and WWCP_POI.TS does not, though 14.4 refuses "timestamps not written as in 5.4". SPECIFICATION.md 2, Written forms: "UTC to the millisecond, `yyyy-MM-ddTHH:mm:ss.fffZ`"; 14.6 showed its times so, but did not say again that no other form is taken.

**Where:** `SessionPriceAgreement.TryTimestamp` of WWCP_POI3 asks `DateTimeOffset.TryParse` alone, which takes many forms. WWCP_POI.TS reads every time with one function: "The timestamp
'observedAt' must be written as yyyy-MM-ddTHH:mm:ss.fffZ, not '2026-06-01T09:59:20Z'!". The same function of WWCP_POI3 reads the times of trust transitions (13.3), held to it
since by `trustTransition-refused-signedat-…` and `-validuntil-…`, and of EV Taler settlement statements; those read in the code, and held by no vector yet.

**Why it matters:** medium (interop): a receipt that counts for one verifier is invalid for the other, so that the publication of a price is witnessed for one of them alone.

**Fixed** in WWCP_POI `464e0a1`, for trust transitions and settlement statements too; 13.3 and 14.6 say it since.

<a id="d97-archive-redaction-of-the-network"></a>
## D97. Redacting the roaming network itself, or its operator, is reported as done

**Vectors:** `lifecycle-archive-refused-redact-network` and `-redact-network-operator` of `poi-lifecycle.json`: an archive segment is to be redacted of its own roaming network, or of the
operator of it. SPECIFICATION.md 10.6, since WWCP_POI `95731e9`: what they say is part of the root of every version, and "Whoever is asked for it MUST refuse, rather than give the segment back as redacted".

**Where:** `redactArchiveSegment` of WWCP_POI.TS gives a segment back whose base still names both. WWCP_POI3 refuses since `95731e9`: "The RoamingNetwork '…' can not be erased from an archive
segment, as its base is verified with it!".

**Why it matters:** medium (GDPR): a request that can not be met is reported as met.

**Fixed** in WWCP_POI.TS `b0bfe25`, in the words of WWCP_POI3.

<a id="d98-evidence-record-checkpoint-twice"></a>
## D98. An evidence record naming a checkpoint twice is not refused

**Vectors:** `lifecycle-evidence-refused-checkpoint-twice` and `-checkpoint-twice-apart` of `poi-lifecycle.json`: two `checkpoints` entries of one `checkpointId`, each with a `sequence` of its own, so
that the entries are in order; the one with the wrong sequence is the first, or the last and of a checkpoint the verifier does not ask for. The record is signed as it is written.
**Decided** (Achim, 2026-12-31, [O18](#o18-evidence-record-checkpoint-twice)): refused when it is read. SPECIFICATION.md 14.13 had the entries "without duplicates", but did not say of what.

**Where:** neither `TryParse` of `CheckpointEvidenceRecord` in WWCP_POI3 nor its counterpart in WWCP_POI.TS compares the identifications. Once verified, `Checkpoints.ToDictionary` of WWCP_POI3 throws,
"An item with the same key has already been added"; the `Map` of WWCP_POI.TS keeps the last entry, and the record is taken. The words of the vectors, "Checkpoint evidence entries must name every
checkpoint once!", were a proposal, which WWCP_POI3 took.

**Why it matters:** medium: a record anybody may send ends one verifier in an exception, and the other says nothing of an entry that must be wrong.

**Fixed** in WWCP_POI `6eb8473`, as the record is read; 14.13 says it since; and in WWCP_POI.TS `b0bfe25`.

<a id="d99-price-proof-signed-after-checkpoint"></a>
## D99. A price statement signed after the checkpoint naming it is proven by it

**Vector:** `sessionPrice-publication-checkpoint-before-the-statement` of `poi-verifier.json`: the price evidence of a session, its checkpoint created 1 ms before its price statement was signed, both
signatures and the Merkle inclusion right. SPECIFICATION.md 12.3: the tree of a checkpoint is the one of the price statements "signed before it (`signedAt` not after `createdAt`)", which a server
checks; and of a proof, "then the statement was made before the checkpoint". That a verifier of a proof checks the times as well, 12.3 does not say in so many words.

**Where:** `RoamingNetworkPriceStatementProof.Verify` of WWCP_POI3 compares the root alone, and `SessionPriceEvidence` adds nothing: `publication` is `valid`. WWCP_POI.TS: "The price statement was signed
after the checkpoint naming it!", `invalid`. Of the proof of a status statement WWCP_POI3 checks it as well (`VerifiedStatusAvailability`, `status-avail-refuse-statement-signed-after-checkpoint`).

**Why it matters:** low: such a checkpoint is one its own server should not have made. But it is evidence that contradicts itself, taken as proof of when a price was public.

**Fixed** in WWCP_POI `a5da46b`, in the words of WWCP_POI.TS, and of the proof of a status statement as well; 12.3 and 12.6 say it since.

<a id="d100-host-0x-or-ipv4-in-ipv6"></a>
## D100. A host ending in `0x` alone, or in an IPv4 address with a leading zero inside an IPv6 one, is taken

**Vectors:** `trust-anchor-url-host-last-label-0x` (`mirror.0x`), `-last-label-0x-dot` (`mirror.0x.`) and `-ipv6-ipv4-leading-zero` (`[::ffff:192.0.2.01]`) of `poi-trust.json`, and the first and
the last of them in the `urls` of a roaming network, `urls-host-last-label-0x` and `-host-ipv6-ipv4-leading-zero` of `poi-histories.json`. SPECIFICATION.md 8.6, since WWCP_POI `464e0a1`: an IPv4
address is written without leading zeros "also at the end of an IPv6 address", and a last label that is a number "or `0x` alone" makes a host an IPv4 address or none. A browser refuses each of them.

**Where:** `isNumberButNoIPv4` of `src/network/networkURLs.ts` asks for a digit behind `0x`, and nothing looks at the IPv4 address inside the brackets for its zeros. WWCP_POI3 refuses each since `464e0a1`:
"must name a valid host and, if any, a port from 1 to 65535!". Both refuse `[::ffff:192.0.2.256]` and `[::192.0.2.1:192.0.2.1]`, and take `[::ffff:192.0.2.1]`.

**Why it matters:** low: no such host answers in a browser; a verifier taking its trust anchor asks one the other never does.

**Fixed** in WWCP_POI.TS `b0bfe25`.


<a id="d101-trust-transition-checkpoints"></a>
## D101. The `checkpoints` of a trust transition are passed over where they are no array

**Vectors:** `trustTransition-refused-checkpoints-object` (its one checkpoint without an array around it) and `-checkpoints-null` of `poi-verifier.json`, against
`trustTransition-taken-with-a-checkpoint`. SPECIFICATION.md 13.3 writes `checkpoints` as an array, "each entry" of which "MUST belong to the current `epoch` and verify as an authorized checkpoint".

**Where:** `VerifiedTrustTransition.TryVerify` of WWCP_POI3 goes through `Transition.JSON["checkpoints"] as JArray ?? []`: anything but an array is none. WWCP_POI.TS: "Transition checkpoints must
be a JSON array!". An entry that is no object both refuse, and so an `epochChange` beside such `checkpoints`, which needs the final one.

**Why it matters:** low: both quorums signed it so, and no checkpoint is taken for verified. But a checkpoint that is given is not checked, without a word, and what one verifier takes the other refuses.

**Fixed** in WWCP_POI `a5da46b`, in the words of WWCP_POI.TS; 13.3 says it since.

<a id="d102-first-checkpoint-of-another-network"></a>
## D102. The first checkpoint of an epoch change may name another roaming network

**Vector:** `trustTransition-refused-epoch-first-of-another-network` of `poi-verifier.json`, against `trustTransition-taken-epoch`: the `firstCheckpoint` of its `epochChange` gives the
`roamingNetworkId` `CHARGY-OTHER`, everything else as it must be, signed by both holders. Achim decided on 2027-01-01 that it is refused ([O20](#o20-first-checkpoint-of-another-network)); SPECIFICATION.md 13.3
says it since WWCP_POI `a5da46b`: `roamingNetworkId == basis.roamingNetworkId`.

**Where:** `VerifiedTrustTransition.TryVerify` of WWCP_POI3 compares the commit, revision, ETags, sequence, epoch and `previous` of the first checkpoint with what the final one gives, WWCP_POI.TS the same in
`verifier/trustTransitions.ts` (`first.isOf(expected)` and the lines after it): neither compared its `roamingNetworkId`. The vector expects the sentence both say of the others, "The next epoch must start from the
exact deterministic genesis and final checkpoint".

**Why it matters:** low: its `commitId` is the genesis commit, which names the right network, and the quorum of the next operator signed it. But the checkpoint contradicts itself, and one of
`checkpoints` naming another network is refused.

**Fixed** in WWCP_POI `a5da46b` and in WWCP_POI.TS `6466929`.

<a id="d103-consent-receipt-null"></a>
## D103. A `null` instead of a customer consent receipt is no receipt given

**Vectors:** `customerConsentVerification-fails-null`, a receipt verified by itself, and `consent-session-receipt-null`, the price evidence of a session giving `"consentReceipt": null`, of `poi-verifier.json`.
SPECIFICATION.md 14.9: "When no receipt is supplied, status is `"not-proven"`", otherwise "the receipt is `"invalid"` unless" it parses as a `CustomerConsentReceipt`. A `null` is given, and does not.

**Where:** `verifyCustomerConsentReceipt` of `verifier/customerConsent.ts` of WWCP_POI.TS asks for `receiptValue === undefined || receiptValue === null`: both are `not-proven`. WWCP_POI3 takes the JSON `null` for a
receipt: `invalid`, "Customer consent receipt must be a JSON object!", and so among the diagnostics of the price of a session.

**Why it matters:** low: neither says a consent is proven, and the price is bound in both. But evidence that is malformed is reported as evidence that is complete without a receipt.

**Fixed** in WWCP_POI.TS `6466929`, which says `invalid` of it.

<a id="d104-provider-keys"></a>
## D104. The keys of an e-mobility provider given as JSON are not read as those of the content

**Vectors:** `consentProvider-refused-*` of `poi-verifier.json`, a receipt of an e-mobility provider verified with the JSON of the provider, its keys changed one way each, against `customerConsentVerification-holds-roaming`.
Achim decided on 2027-01-01 ([O21](#o21-provider-keys)) that such a provider is refused for what one in the content of a roaming network is refused for (4.1); SPECIFICATION.md 14.9 says
it since WWCP_POI `63d8132`.

| | Taken by, as found |
|---|---|
| `-signing-key-twice`, `-identity-key-twice` | WWCP_POI3 |
| `-key-unknown-property`, `-identity-keys-null` | WWCP_POI.TS |
| `-key-of-both-kinds`, `-identity-key-of-usages`, `-calibration-certificates` | both |

**Where:** `CustomerConsentVerification.TryVerify` of WWCP_POI3 reads them with `POIPartyKeys.TryParse`, without the `POIPartyKeys.Check` a party of the content goes through; `verifyCustomerConsentReceipt` of WWCP_POI.TS with
`POIPublicKey.parseAll(… ?? [])`, without `checkPartyKeys` of `network/partyKeys.ts`. The reasons of the vectors are the parts both words of the content share, so to call those checks settles each.
A signing key without an array around it both refuse (`-signing-keys-object`), and a provider without `identityKeys` both take.

**Why it matters:** low: the caller gives the provider, no one else. But what the same provider is refused for within a roaming network should not pass beside it.

**Fixed** in WWCP_POI.TS `6466929`, which reads them as it reads those of a party of the content (`partyKeysOf`), and in WWCP_POI `63d8132`, which calls that check.

<a id="d105-key-statement-written-otherwise"></a>
## D105. A key statement or a certificate given otherwise than it was signed is taken

**Vectors:** of `poi-trust.json`, `chain-statement-refused-*` against `chain-statement-taken-control`, `trust-certificate-*` against `trust-valid`; each signature is the one of the control, or of what the description says:

| | Given | Signed |
|---|---|---|
| `-network-number-signed-as-text`, `-operator-number-signed-as-text` | the number 1 | the text `"1"` |
| `-keys-out-of-order-signed-in-order` | the identity keys not in the order of their `@id`s | in their order |
| `-property-unknown-not-signed`, `trust-certificate-property-unknown-not-signed` | `"colour": "blue"` besides | without it |
| `-key-property-unknown-not-signed`, `trust-certificate-signing-key-property-unknown-not-signed` | a key naming `"colour": "blue"` | without it |

SPECIFICATION.md 8.6: the signature input "is the canonical JSON of the statement without `signatures`", of a certificate "its canonical JSON without `value`", and the keys are written "in the order of their `@id`s". So what is given is
not what was signed, and no signature of it verifies.

**Where:** `RoamingNetworkKeyStatement.TryParse` and `RoamingNetworkSigningKeyCertificate.TryParse` of WWCP_POI3 pass over a property they do not know, read a number as the text of it (`ParseMandatory` of Styx) and order the keys
(`POIPublicKey.Ordered`); `GetSigningBytes` then writes what was read, not what was given. WWCP_POI.TS refuses each as it is read, but the unknown property of a key, which it signs as given: the signature is invalid.
Signed as they are given, both refuse the number, the order and the property of the statement, WWCP_POI3 for the signature.

**Why it matters:** low: nothing that is not signed is trusted, as WWCP_POI3 drops it. But two readers disagree on the same bytes, and an app showing the JSON it was given shows what nobody signed. Within a version the
comparison of its written form refuses each (section 2); these are read from a server (`GET ~/RNs/{RN_Id}/keyStatements`) and from proofs.

**Fixed** in WWCP_POI `293e5fc`, which refuses each as it is read, in the words of WWCP_POI.TS, and a certificate certifying a key with an unknown property with the whole proof; SPECIFICATION.md 8.6 says so since.

<a id="d106-key-statement-empty-id"></a>
## D106. A key statement of an empty roaming network or operator is taken

**Vectors:** `chain-statement-refused-network-empty`, `-operator-empty` of `poi-trust.json`, against `chain-statement-taken-control`: `"roamingNetworkId": ""`, `"roamingNetworkOperatorId": ""`, signed so by both holders.
An empty text identifies nothing; WWCP_POI3: "Invalid 'roaming network identification'!".

**Where:** `KeyStatement.parse` of `proofs/keyStatement.ts` of WWCP_POI.TS reads them with `trimmed(mandatoryText(…))`, which asks for a text only. `SigningKeyCertificate.parse` does the same: there the operator is compared with the one of the
proof, and the certificate counts for nothing (`trust-certificate-operator-empty`, refused by both, each in its words). One of white space alone is trimmed to none, and both refuse it where it was signed so.

**Why it matters:** low: a proof compares both with its own (8.6), and only who follows the key statements of a server by themselves takes it.

**Fixed** in WWCP_POI.TS `c85fc3b`, which refuses one of white space alone as it is read as well, in the same words.

<a id="d107-proof-operator-keys"></a>
## D107. The identity keys of the operator of a proof are not read as those of the content

**Vectors:** `trust-identity-key-twice` and `trust-identity-key-property-unknown` of `poi-trust.json`, against `trust-valid`: the operator a station proof gives names the identity key of Beta twice, which WWCP_POI3 takes, or one naming
`"colour": "blue"`, which WWCP_POI.TS takes; the key statement, the certificates and the attestations as they must be. SPECIFICATION.md section 2: "an element given twice is refused", and a key written otherwise is refused "as the
entity is read, also outside of a version".

**Where:** as of [D104](#d104-provider-keys): `RoamingNetworkProof.TryGetKeyStatement` of WWCP_POI3 calls `POIPartyKeys.TryParse` without `POIPartyKeys.Check`, and `certifiedSigningKeys` of `proofs/stationProof.ts` of WWCP_POI.TS
`POIPublicKey.parseAll` without `partyKeysOf`. What only the check of a version tells - keys out of their order, an identity key naming usages, one the key statement names and the operator does not, another `minConsensus` - both take in a
proof, which attests a root and is no version: held by no vector.

**Why it matters:** low: the root of the proof is attested with it, and a version with such an operator is refused.

**Fixed** in WWCP_POI.TS `c85fc3b` and in WWCP_POI `293e5fc`, each its part; 8.6 says so since.

<a id="d108-key-statement-strict"></a>
## D108. A key statement is not read as strictly as the content of a roaming network

**Vectors:** of `poi-trust.json`, against `chain-statement-taken-control`. Achim decided on 2027-01-01 ([O22](#o22-key-statement-not-said)) that a key statement is refused for what the content of a roaming network is refused for (section 2, 4.1);
SPECIFICATION.md 8.6 says it since WWCP_POI `c4af040`.

| `chain-statement-refused-…` | Taken by |
|---|---|
| `-signature-property-unknown`: a signature naming `"colour": "blue"` | WWCP_POI3 |
| `-key-property-unknown`: an identity key naming it, signed with it | WWCP_POI.TS |
| `-key-of-usages`: an identity key naming `usages` | both |
| `-network-spaces`, `-operator-spaces`: ` rn1 `, ` DE*RNO `, signed as `rn1`, `DE*RNO` | both |

**Where:** `RoamingNetworkKeyStatement.TryParse` of WWCP_POI3 and `KeyStatement.parse` of WWCP_POI.TS read the keys with `POIPublicKey.TryParse` and `POIPublicKey.parse`, which know neither what an identity key is nor, both, what else a key
names, and both trim the identifications; WWCP_POI3 passes over what else a signature names, as in [D105](#d105-key-statement-written-otherwise). The reasons of the vectors are those a key statement is refused with already: "Invalid key in the
identityKeys of a key statement!", "A signature of a key statement must not name the property 'colour'!", "Invalid 'roaming network identification'!"; where both take it, they are a proposal.

**Why it matters:** low: no key is trusted that would not be otherwise. But a version embedding such a key statement is refused, and the same statement given by a server is followed.

**Fixed** in WWCP_POI.TS `c85fc3b` and in WWCP_POI `c4af040`.

<a id="d109-proof-operator-signing-keys"></a>
## D109. The roaming network operator of a proof may name `signingKeys`

**Vectors:** of `poi-trust.json`, against `trust-valid`: `trust-operator-signing-keys` (the signing key of Beta, which is certified as well) and `-signing-keys-empty` (`[]`), which both take; `-signing-keys-null` and `-signing-keys-property-unknown`, which
WWCP_POI.TS takes. SPECIFICATION.md 4.1: "a reader MUST refuse an RNO naming `signingKeys`"; Achim decided on 2027-01-01 ([O25](#o25-proof-operator-signing-keys)) that this is of the reader of a proof as well.

**Where:** `RoamingNetworkProof.TryGetKeyStatement` of WWCP_POI3 reads the `signingKeys` with `POIPartyKeys.TryParse` and passes over them, so that only malformed ones are refused, in other words; `certifiedSigningKeys` of `proofs/stationProof.ts` of
WWCP_POI.TS does not look at them. Within a version both refuse them: "The signing keys of a roaming network operator are those of its signingKeyCertificates!", which the vectors expect.

**Why it matters:** low: neither trusts such a key, as what signs an attestation must be certified (8.6). But an app showing the operator of a proof would show keys as its own that nobody certified.

**Fixed** in WWCP_POI.TS `d8de3a2` and in WWCP_POI `c4af040`; SPECIFICATION.md 4.1 names the reader of a proof since.

<a id="d110-key-statement-chain-case"></a>
## D110. The key statement of `RN1` does not follow the one of `rn1`

**Vectors:** `chain-network-case` and `chain-operator-case` of `poi-trust.json`: Beta joins by a statement naming `RN1`, or `de*rno`, after one of `rn1` and `DE*RNO`. Achim decided on 2027-01-01 ([O23](#o23-key-statement-case)) that it is the
same roaming network and operator; SPECIFICATION.md 8.6 says since WWCP_POI `c4af040` that both are compared without case. Beside them, refused by both: `chain-network-sharp-s` (`RNSS` after `rnß`, as without case a
character is one character, section 2) and `chain-operator-dash` (`DE-RNO` after `DE*RNO`).

**Where:** `KeyStatement.verifyChain` of `proofs/keyStatement.ts` of WWCP_POI.TS compared both texts with `!==`; `sameId` of `history/changes/entities.ts` compares as decided.

**Why it matters:** low: nothing is trusted that should not be. But a key statement a version may hold is one WWCP_POI.TS does not follow, and an app would stay with the keys before it.

**Fixed** in WWCP_POI.TS `c2d89f3`.

<a id="d111-certificate-strict"></a>
## D111. A certificate of a signing key is not read as strictly as a key statement

**Vectors:** of `poi-trust.json`, against `trust-valid`, the last against `trust-certificate-besides`. Achim decided on 2027-01-01, in the session of WWCP_POI ([O24](#o24-certificate-not-said)), that a certificate is read as strictly as a key
statement, and that the whole proof is refused for one that is not, also where enough other certificates hold; SPECIFICATION.md 8.6 says it since WWCP_POI `c4af040`, which refuses each.

| `trust-certificate-…` | Taken by |
|---|---|
| `-signing-key-property-unknown`: the key certified names `"colour": "blue"`, signed with it | WWCP_POI.TS |
| `-operator-spaces`: of ` DE*RNO `, signed as `DE*RNO` | both |
| `-besides-signing-key-property-unknown`: a third certificate, its key naming it, signed without it, beside the two that are needed | WWCP_POI.TS |

**Where:** `SigningKeyCertificate.parse` of WWCP_POI.TS read the key with `POIPublicKey.parse`, which does not look at what else it names; both trimmed the operator. Signed without the property, as the only certificate of Beta, it counted for nothing in
WWCP_POI.TS, and the proof was refused for its quorum (`-signing-key-property-unknown-not-signed`).

The operators of a trust transition (13.3) give certificates as well, `trustTransition-refused-from-certificate-*` and `-to-certificate-*` of `poi-verifier.json`, where a transition needs none of them: the unknown property, signed without it, was taken by
WWCP_POI.TS, the spaces by both. What else such an operator names is read by both as in the content of a roaming network, held beside them: `signingKeys`, an identity key twice, of an unknown property or of usages are refused.

**Fixed** in WWCP_POI `c4af040` and in WWCP_POI.TS `c2d89f3`.

**Why it matters:** low: a key certified so is the one the identity key signed. But what one reader refuses the other takes.


<a id="d112-transition-operator-as-held"></a>
## D112. The operator of a trust transition may be written otherwise than the content holds it

**Vectors:** of `poi-verifier.json`, `trustTransition-refused-from-*` of the operator before, which the verifier holds, and `-to-*` of the next one, signed so by both quorums: `-identity-keys-out-of-order`, its identity keys not in the order of
their `@id`s, `-certificates-out-of-order`, its `signingKeyCertificates` not in the order of the `@id`s of the keys they certify, `-property-unknown`, `"colour": "blue"` besides, and `-context`, its own `@context`, which an embedded object does not name.
`trustTransition-policy-out-of-order` and `-policy-of-vectors-out-of-order` are the policy transitions of the frozen run: ChargyWebApp wrote the certificates of their next operator as it made them, out of their order. Achim decided on 2027-01-01 ([O26](#o26-operator-of-a-transition)) that keys and certificates out of their order and an unknown property are refused - the `@context`, which he was not asked about, follows of the same comparison -, as in the content of a roaming network; SPECIFICATION.md 13.3 says it since WWCP_POI `1083bac`, which refuses each.

**Where:** `TrustTransition` of WWCP_POI3 and `trustTransitions.ts` of WWCP_POI.TS read the whole operator (`RoamingNetworkOperatorTrust.TryCreate`, `OperatorTrust.fromOperatorJSON`), but what is given was compared with its written form of a whole
version only (`RoamingNetwork.WrittenForm`, `notWrittenAsHeld`). The reasons of the vectors are the sentences of that comparison, without the path before the property.

**Why it matters:** low: who delegates signed what is given, and no key is trusted that would not be. But an operator a transition delegates to can not be the one of the version it leads to, written so.

**Fixed** in WWCP_POI `1083bac` and in WWCP_POI.TS `167ea03`, both in the same words.


## What both do alike

Both implementations calculate, byte for byte, and take or refuse alike:

- what a key statement is refused for (8.6, `chain-statement-*` of `poi-trust.json`, 111 vectors): each property missing,
  null or written otherwise, its identity keys and signatures one by one, its validity at both edges, the algorithm, the Base64 and the content of a signature, and the validity of the key it names; and what the proof of a charging station
  is refused for of its operator (`trust-operator-*`, `trust-statement-*`, `trust-identity-key-*`, `trust-certificate-*`, 77 vectors): no operator or key statement, identity
  keys in the words of each fault, and a certificate as it is read, where one fault refuses the proof, and as it counts, where it leaves one holder of two;
- what operational status statements are refused for (12.6, 14.11; `status-stmt-refuse-*`, `status-pit-refuse-*`, `status-avail-refuse-*` of `poi-status.json`, 145 vectors more with the `-taken-*`
  beside them, no deviation): the fields of a statement and its reservation missing, null or written otherwise (not each in each way), its key, algorithm and Base64, the chain of an entity, and of an availability audit
  its policy, the holders and the witnesses of its checkpoints (signed before it was created, revoked, expired, one key of two witnesses) and the proofs of its statements. They word many of them
  their own way ([O6](#o6-reasons)), and WWCP_POI.TS compares the times before it reads the role and the signer, WWCP_POI3 after: of a statement wrong in one thing, that makes no difference;
- canonical JSON and deterministic CBOR: 57 vectors of Styx (section 4, its escaping table code point by code point,
  unpaired surrogates), and the refusal of decimals a `System.Decimal` can not hold, in the same words since WWCP_POI
  `07691c7` (more than 28 decimal places, a mantissa above 96 bits, an exponent no decimal holds), of properties named
  twice, in the same words since WWCP_POI `ef64372` (also two names read alike as U+FFFD, since WWCP_POI `88cc78a`), and of what RFC 8259 does not call JSON (D1), in the same words
  since WWCP_POI `731f02d` ([O6](#o6-reasons));
- Base64 as POI reads it (canonical only) and Base45 (RFC 9285);
- every example of SPECIFICATION.md section 6: content, ETags, skeletons and the effective tree, the identifications of
  the genesis of both epochs (SHA-256 and SHA-512), key thumbprints, the signatures, the digest of the price statement,
  the trust anchor and its QR code;
- custom data held as given (section 2; *csharp-review 20, 21*), in the content of the example of section 6, its
  canonical JSON and its ETags: decimals keeping their decimal places and digits a double does not hold, integers beyond
  53 and 64 bits and beyond the mantissa of a decimal, texts that look like timestamps in UTC, with an offset and
  without one, a JSON-LD context, objects and arrays nesting them, and the custom data of an address
  (`spec-2-custom-data-*`). WWCP_POI3 does since Styx `06b592d3`: against Styx `91901a9` it wrote
  `0.1000000000000000055511151231` as `0.1`, `1.50` as `1.5`, an integer of 39 digits as `1.2345678901234568E+38`,
  `"2026-10-26T07:00:00-05:00"` as `"2026-10-26T13:00:00.0000000+01:00"` in the time zone of the machine, dropped the
  custom data of the address, and its CBOR of a text that looks like a timestamp ended in an `InvalidCastException`;
- of the frozen run of the C# examples: the ETags of 14 versions, the identifications of 55 commits and 8 checkpoints,
  6 commit proofs against their checkpoints, the digests and chains of 8 price statements, 2 trust anchors and their QR
  codes, 6 station proofs (root, and verified against the trust anchor of their epoch), the key statements of OCC one
  after the other against each of its 5 trust anchors - the one of revision 0, AlphaOrg alone, leads to the keys of the
  three holders of today, as those of revision 1 and 2 and of the end of epoch 1 do, and the one of epoch 2, of other
  keys, to nothing, in the same words (8.6, Succession) -, and the **replay of the whole
  history of QA commit by commit**: every change set of both epochs applied with its owners' signatures checked, the
  checkpoints 0 to 6 of epoch 1, the genesis of epoch 2, epoch 2 up to the head;
- trust anchors by themselves (`trustAnchors` of `poi-trust.json`, 237 vectors; 8.6), as JSON, as the text of
  a QR code and as a URL: 41 taken, with the same canonical JSON and the same QR code, and the refusal of a
  context, roaming network, URLs, keys, holders, `minConsensus` and texts that are none, of Base45 and CBOR that are none, of another version
  and of parameters given twice, in the same words but where [O6](#o6-reasons) applies;
- charging tariff offer proofs (`offerProofs` of `poi-trust.json`, 132 vectors; 14.7), without a deviation: 23 taken, at the edges of time, with offers of ad hoc
  sessions beside those with a contract, groups of other providers given or proven absent, and a provider absent before the first, after the last or among all;
  and the refusal of what is asked for, of parties, groups and offers that are none, out of order, given twice or of another owner, of a station not given completely
  or twice, of time zones and tariffs, of offers overlapping, naming what they must not or a group not given, and of an absence not proven, in the same words;
- general proofs of absence (`absenceProofs` of `poi-lifecycle.json`, 51 vectors; 14.12) and archive segments, redacted or not
  (`archiveSegments`, 157 vectors; 10.6): what is asked for, every form a child array is given in, its order and its leaves; the
  information, base, commits, redaction markers, checkpoints and archived statements of a segment, and what is redacted of it, each in its own words ([O6](#o6-reasons));
- checkpoint evidence records (`evidenceRecords` of `poi-lifecycle.json`, 174 vectors; 14.13): what a record, its entries, `archiveTree` and signatures are
  refused for, each changed one signed anew; the signature algorithms it may name, all of section 4; the renewal and the record before; what of a checkpoint its entry has to match; which signatures
  count, of holders and of witnesses, at both ends of their times; in the same words but for what an ETag is refused for by itself ([O6](#o6-reasons)). The most entries there may be, 1,024, no
  vector reaches: it would be of half a megabyte;
- emergency epoch recoveries (`epochRecoveries` of `poi-lifecycle.json`, 155 vectors; 14.14): what a recovery, its anchor checkpoint, new anchor, genesis, new
  operator, reason, window and signatures are refused for, each changed one signed anew; what the verifier asks for, at both ends of the window; the versions, the holders and the witnesses, one
  vote each; in the same words but for what a trust anchor, a commit and an ETag are refused for by themselves ([O6](#o6-reasons));
- the key statements of an operator one after the other (`keyStatementChains` of `poi-trust.json`, 29 vectors; 8.6,
  Succession, WWCP_POI `bec7f08` and `5219653`): Alpha alone, Beta and Gamma joining, Gamma leaving, against the keys
  of the first, the second and the last statement, a statement left out, one signed by the holder leaving and one
  decided by it, a statement that ended since the one after it replaced it, two keys of one holder; and refused, each
  in the same words: no statement, none trusted, a quorum of the verifier above the holders it trusts, a key trusted
  as one of two holders, statements out of order, one not signed by the quorum before or by its own, of another
  operator or roaming network, the last one ended or of the future, one signed after the one before ended, a holder
  naming its second key as one of another holder; a signature exchanged and a content changed both refuse, each in
  its own words; one signed also by a key it does not name both take ([D19](#d19-a-key-statement-signed-also-by-a-key-it-does-not-name-is-refused));
- the refusal of 346 changed documents: commits, checkpoints, versions, commit proofs, station proofs, price statements
  and trust anchors, all in the words of the `reason` both name - `trustAnchor-prefix`, a QR code of another version,
  in the same words since WWCP_POI `07549ac`, and of `trustAnchor-truncated` both say alike up to what their Base45
  decoders say ([O6](#o6-reasons)); among them the URLs of QA written as no version
  holds them (19 vectors, read after its tree hash algorithms and before its operator) and the quorum of its operator
  not fitting its keys, of three holders and of AlphaOrg alone in revision 0 (5; WWCP_POI `c1b641b`), signatures of commits and checkpoints
  read in their one form only - their own
  properties alone, the signer a text, none of them empty, embedded without a JSON-LD context (5.4; WWCP_POI `b43ff1a`
  and `7c6f91c`, WWCP_POI.TS `cb53bd4`), in the same words -, a charging station, EVSE or energy meter given twice by
  its operator, which WWCP_POI3 took before WWCP_POI `e76e5d0`, keeping the first (WWCP_POI.TS refused it already; both
  in the same words since `0b6baea`), a price statement whose price status is none, refused as it is read, in the same words
  ([D16](#d16-tariff-id)), a price statement naming its EVSE in another spelling, `DE*GEF*E11` for `DE*GEF*E1*1`,
  and a checkpoint naming two statements of one EVSE and sequence, in two spellings or of two prices, a split view
  (12.1, 12.3; WWCP_POI `4680d99`, WWCP_POI.TS `6bcf7f5`), each refused by WWCP_POI3 as a history takes it and by
  WWCP_POI.TS as a client checks it, in the same words; a station proof naming another revision than its attestations
  (D2), a change set naming `rebasedFrom` rightly with a change without `oldValue`, which a rebase may have overwritten
  a concurrent change with (csharp-review 12; WWCP_POI `1717ee2`, WWCP_POI.TS `4e4ec38`), and versions naming twice an
  identification
  unique within the roaming network - an EVSE
  group of a provider and an operator of the same prefix, an energy meter, a grid connection point, an energy meter
  template, a transparency software release and a certificate, compared without case - refused for it in the same words
  (WWCP_POI.TS since `e32c2cd`), and versions naming a serial number, hardware revision or firmware version WWCP_POI
  does not read - empty, or beginning or ending with whitespace as `Char.IsWhiteSpace` tells it, U+0085 as well - of a
  charging station, an energy meter, their templates, a model and a certificate, or a model, a certificate or an
  energy meter a certificate was issued with naming one twice (WWCP_POI.TS since `24c97a6`, D7), and versions naming a
  certificate WWCP_POI does not read - for no model or for two, a model without its manufacturer and the other way
  round, without a hardware revision, a firmware version or a release, also an energy meter it was issued with without
  one of its versions, a relative `documentURL`, an empty legislation, ending before it begins, a release twice or both
  verified and compatible, compared without case, energy meters of an energy meter model, one model twice, compared
  without case (WWCP_POI.TS since `1f0d9c7`, D9), and versions naming an EV Taler merchant of a charging station
  operator WWCP_POI does not read - its base URL not HTTPS, naming a user, with a query or not ending in `/`, and so
  the URL where drivers ask for offers (EV Taler, phase 3; WWCP_POI `62390ca`, WWCP_POI.TS `a7e8775`), its
  public key in lower case or with its last 4 bits set, no exchange or one twice; of an exchange its base URL not
  HTTPS, its master public key in lower case, the currency `XXX` or no name - and a charging pool naming the payment
  option `EVTaler` while its operator names no merchant (EV Taler, phase 1; WWCP_POI `ec3dace`, WWCP_POI.TS
  `0aaf713`), refused in the same words, and a charging pool naming the authentication mode `SecureDynamicQRCode`
  without its channels, with none, with the channel `QR` or `Display` twice, `RFID` naming a channel, and its
  channels out of their ordinal order (WWCP_POI `76d3653`, WWCP_POI.TS `c822556`), and a version naming a signing key of a usage POI does not know
  (WWCP_POI.TS since `37b34f2`, D12), and a version naming a key not written as POI writes it - its `notAfter` with
  an offset, of a date only or `null`, its key in CBOR that is not deterministic (WWCP_POI since `a425530`, D13), and a
  version naming a conformity assessment body WWCP_POI does not read - a certificate under a legislation it is not
  notified for, a `notifiedBodyNumber` not of four digits, a `notifiedFor` empty or given twice (WWCP_POI.TS since
  `4ff1fc2`, D14), out of its ordinal order (WWCP_POI since `8108522`, WWCP_POI.TS since `9decdb5`), a number that is no
  text, legislations that are no array of texts, the number of another body (S32), and a version not written as the
  content holds it - out of order, untrimmed, an empty array or `null` left out, an embedded JSON-LD context, a text in
  languages keyed otherwise, a timestamp with an offset, a property a key or an EV Taler merchant does not have, a URL
  without its scheme (WWCP_POI since `3de830a` and `1de4dff`, WWCP_POI.TS since `5c534d4`, D15), and a version naming
  a charging tariff by no identification of a charging tariff, `{operatorId}*T{suffix}` (WWCP_POI.TS since `813e1d7`,
  [D16](#d16-tariff-id)), and the elements of the prices of a tariff in a price statement written otherwise than a
  charging tariff holds them, refused before the signature (12.1; WWCP_POI `5a72313`, WWCP_POI.TS `ce88620`); and 142
  versions read as WWCP_POI3 reads them, as WWCP_POI.TS does since `813e1d7`, `2cbfe60`, `7c4d16e`, `9cc620a` and
  `ce88620` (`version-read-*`, `version-ref-*`, `version-held-*` of those, `version-offers-*`,
  `version-meter-key-*`, `version-time-zone-*`),
  refused in the same words: JSON types, missing properties and values of the network, its operator and its parties,
  of pools, stations, EVSEs, connectors, meters and their templates, of identifications, tariffs, offers and discounts,
  and what the constructor of an operator, a model, a provider, a grid or a parking operator refuses of what it read;
  the references the constructor of the network checks - a manufacturer, a model, a hardware revision, a release, a
  certificate, a grid connection point, a parking space, a station or a maintainer it does not have, an EVSE above its
  model, a meter naming the certificate of a station model or a signature method its model does not have, a provider
  twice, a key of two parties -; values written otherwise than the content holds them - a `lastChange` or a name
  WWCP_POI3 makes up, a number, a boolean or a text given as another JSON type, a duration, opening times, NUTS codes,
  an address and its country -; two offers of an operator overlapping at an EVSE (9.4), by a group, the operator or a
  group of pools, for sessions or providers both apply to, at the end of one and the beginning of the other, by their
  opening times, in the time zone `Europe/Berlin` and across its change to daylight saving time ([O5](#o5-time-zones));
  a charging pool or template naming a time zone that is none of a region of the IANA time zone database as it writes
  it, or one the platform does not know (9.4, [D17](#d17-time-zones));
  and public keys of energy meters BouncyCastle does not make - not DER, a point not on its curve or of another
  encoding, an RSA key of an even exponent, an Ed25519 point of small order - or with certificates not of the key, not
  issued by the next one, or not DER;
- all 25 trust vectors: a valid proof, expired attestations, attestations of the future (D3), one holder only
  (also twice), a key that may not sign for the party, a signing key expired before it attested and one that ended
  after it attested, a key certified by another holder's identity key, an uncertified key, other identity keys pinned,
  the quorum of the key statement above the one of the trust anchor, an attestation of another network, a changed
  entity, a wrong signature, a subject attestation and one in the role of a witness counted for the quorum (D4, D5), a
  certificate and a key statement of another roaming network operator (D6), attestations without `validUntil`
  ([O4](#o4-no-valid-until)), valid for a day, and valid longer; and the holders of a quorum as the trust anchor names
  them (csharp-review 1), two identity keys of Alpha one holder, a key statement naming one of them as Beta's, and a key
  the statement does not name counted for the holder the trust anchor names;
- all 155 replays of `poi-histories.json`: histories the generator made and signed
  with keys whose seeds it gives (the Ed25519 keys of section 6, and Ed25519, Ed448 and ES256 keys of its own), every
  refusal with its control, the document refused but for what it is about, taken in its place: who signs in place of a
  party without keys and with which usages (csharp-review 13), who states a certificate (15), releases and certificates
  identified under their owners, the prefix in another case too (S36), lastChange of what embeds
  a changed EVSE (8), old values, also `150000.0` for `150000`, and rebases with and without them (12), stamped with the lastChange of the
  head they were created before, no lastChange going back (S5), a signing key
  expired before the `createdAt`, also besides a valid one of its owner (D8), and one removed in the version before (3,
  in a linear history), new values with a
  JSON-LD context, out of their order or with a timestamp not to the millisecond (10), a withdrawal together with what
  names it (18), certificates of models in hardware revisions and firmware versions, of stations and of meters (16, 17),
  the EV Taler merchant of a charging station operator signed by its key for payments, not by one for the party or for
  infrastructure, nor by the roaming network operator in place of an operator with signing keys, and a charging pool
  naming the payment option `EVTaler` only with it, checked after the last change of a change set: both added in one,
  in either order, both removed in one, the merchant first, but neither the pool naming it without the merchant nor the
  merchant removed while the pool names it (EV Taler, phase 1; WWCP_POI `ec3dace`, WWCP_POI.TS `0aaf713`), the pool
  naming `EVTaler` with the authentication mode `SecureDynamicQRCode`, in either order, but neither without it nor
  removing it while it names `EVTaler` (WWCP_POI `76d3653`, decision D8; WWCP_POI.TS `c822556`), the web
  payment page of an operator, a pool and a station signed by a key for payments, not by one for infrastructure or for
  the party, a station naming one, or a pool by one of its stations, added by one key for infrastructure and payments,
  not by one for infrastructure alone nor by two keys naming one each (WWCP_POI `848cc52`, WWCP_POI.TS `081616c`),
  two offers of an e-mobility provider added at once, overlapping at its EVSE (9.4, `NewProviderOfferOverlap`),
  with the role of the roaming network operator required, a commit signed in it only by a key the version certifies
  for it, not by a key of a party naming DE*RNO its signer nor by one signing as a witness (S24; WWCP_POI `12e993a`),
  the EV Taler merchant named with the URL where drivers ask for offers, signed by a key for payments, not by one for
  infrastructure (WWCP_POI `62390ca`), preconditions of a change set holding, the ETag of an entity over the canonical
  JSON of its representation as the roaming network embeds it, and refused where the entity changed or none has it (4),
  a change set given otherwise than WWCP_POI3 writes it again - a precondition untrimmed, no precondition in an empty
  array, metadata holding nothing -, it and its commit identified and signed as written again, and refused where the
  change set is identified as given (WWCP_POI.TS since `791219c`, which identified the commit over the change set as
  given before), a change set naming what it is not written with - a property a change set, a change or a precondition
  does not have, its `createdAt` without milliseconds or with an offset, its roaming network as a number -, which
  WWCP_POI3 took before WWCP_POI `bc554b2`, leaving it out or writing it otherwise, but for the number (WWCP_POI.TS
  refused them already): with its commit identified over it as given refused by both in the same words, with its
  commit identified over it as written again by WWCP_POI3 for what it names and by WWCP_POI.TS for the identification
  of the commit, which it calculates over a change set it does not read as given; a precondition by both as
  `Invalid precondition 0!`, neither saying what of it,
  the URLs of the copies of a roaming network (`history-operator`; 2, WWCP_POI `c1b641b`) named, in another order
  and removed by signing keys of the quorum of its operator, at a port, under a path, at an IPv6 address and with
  its identification in another case, and refused signed by one holder, as an element added or removed, with
  another old value, and as a version refuses them - none, no array, 17, twice, of 513 characters, of http, with
  user information, a query or a trailing slash, of no and of another roaming network, not given as the content
  holds them -, each in the same words; the holders of the keys of its operator joining and leaving (4.1), a third
  one to two, one of two leaving and joining again, the keys and the quorum in either order - the quorum fits the
  keys of the version after the change set, not between its changes -, signed by identity keys of the quorum of the
  version before, by every identity key entered anew and by signing keys of that quorum, refused without one of
  them and where the version after breaks the rule: the quorum kept, removed, given as 1, above its holders,
  and three
  epochs, the first checkpoint of the third one signed with an algorithm of the second one only, and with one
  of neither (14), and a history started from a snapshot of the genesis of the third one, its commit signed with an
  algorithm of the first one only (WWCP_POI `b43ff1a`); where both word a refusal alike, `reason` names it. And the 13 WWCP_POI.TS left to WWCP_POI before,
  which held WWCP_POI3 alone (`notApplicable`): the references a version holds, which WWCP_POI.TS checks since
  `813e1d7` - a station in a firmware version its model does not have, of a hardware revision its certificate does not
  cover, a certificate of the other kind named by a station or a meter, a meter its station's certificate was not
  issued with (16, 17), a manufacturer or a model withdrawn while a station names it (18), an EVSE above the maximum
  power of its model, a model lowered below an EVSE naming it, a meter signing with a method its model does not name
  (19) -, and the changes of a group of an e-mobility provider and of a grid connection point, which it applies since
  `1946013` - a provider renaming, after it removed its group, the operator's group of the same identification (9), and
  a grid connection point the roaming network operator adds in place of a grid operator without keys (13). And the
  entities a party embeds, which WWCP_POI.TS applies since `1946013` (4.1): a charging tariff offer of a charging station
  operator signed for tariffs, not for infrastructure, and none covering an EVSE another one covers for the same
  sessions at the same times (9.4); the EVSE group, the charging tariff offer, the charging station group and the
  charging pool group of an e-mobility provider, signed by it, not by the operator of its prefix; a grid connection
  point the roaming network operator hands on in place of a grid operator without keys to a charging station operator,
  in one change set with a change of it, the change after the handing on its new maintainer's, the one before still the
  grid operator's (9); the parking garage, space and product of a parking operator, the product without timestamps, and
  the parking space of a charging station operator, each signed by its own party only;
- all 24 anchored snapshots of `poi-histories.json`, a history started from another server only anchored in the trust
  anchor (10.5): of the head, attested, and of a checkpoint, signed in the role of the roaming network operator, and
  refused, each with its control, where they do not anchor it; among them, since WWCP_POI `399b7c8` and `f7b8643`, a
  checkpoint signed besides its quorum by a signature that does not verify or by a witness the trust anchor does not
  know, left out and refusing nothing (S39), and one signed by one key twice, at two times, counted once;
- all 51 vectors of the QI-Digital documents of example A14 (`poi-qidigital.json`): the two certificates of
  conformity of the PTB, the declaration of conformity of SAALE and the calibration certificate of EM-LAB, each verified
  against QA at the time of the run, signed with ML-DSA-65 and ES256; the declaration against both certificates it names,
  also one whose `@id` is written in lower case (identifications are compared without case); both certificates covering
  the meter of `DE*GEF*E2*1`; and refused, each with its control and its `reason`: changed after it was signed, not
  signed, naming a key of another party, an unknown property, another JSON-LD context, a timestamp with an offset, a
  coverage factor without its uncertainty, a certificate of module D naming a model and one of module B naming a
  manufacturer, a legislation its body is not notified for, a performance location written otherwise, a text in no
  language and one that is no text ([D10](#d10-text-of-no-language)); against QA
  changed - another notified body number, the firmware of the certificate no longer one of its model, the meter updated
  since, without the laboratory, its key for certificates only for itself or ended before it signed, without the key
  SAALE signed with -; after the approval of the quality system and after the laboratory's key ended; the declaration
  against a certificate it does not name, of another body, module or legislation, not covering its firmware, approving
  the quality system of another manufacturer; a meter the certificates do not cover, also the meter updated since; and a
  whole number beyond Int64, which both refuse while reading the quantity, in the same words (WWCP_POI `07549ac`;
  WWCP_POI.TS refused it before when it wrote the signature input), and numbers no decimal holds as written - a
  mantissa above 96 bits (1e30), more than 28 decimal places, an exponent no decimal holds at all (-1.5e1002) -,
  refused as the JSON text is read, in the words of WWCP_POI.TS, which WWCP_POI3 took in `07691c7`. And a calibration certificate of a charging station the generator signs, taken
  against QA giving EM-LAB its key, refused against QA without it, and against QA giving the station another serial
  number, or none ([D11](#d11-station-serial-number));
- trust transitions as they are read and as they are verified (13.3, `trustTransition-refused-*` and `-taken-*` of `poi-verifier.json`, 151 vectors, among them
  the one of [D102](#d102-first-checkpoint-of-another-network)): their properties, place in a chain, times and interval; what they continue; the operator before and the next one;
  no lower quorum and no holder split; their signatures one by one, those of keys the trust anchor does not name counted for nothing; the checkpoints they carry; and
  the next epoch they open, its final checkpoint, genesis commit and first checkpoint, also together with another policy;
- customer consent receipts (14.9, `customerConsentReceipt-*`, `customerConsentVerification-*` and `consentPolicy-refused-*`, `consentProvider-refused-*` of `poi-verifier.json`, 243 vectors more, among them
  the 7 of [D104](#d104-provider-keys)): as they are read, every property of a consent and of a receipt, the pairs of what it binds, nonce, ephemeral key, window and times; and as they are verified for a session,
  each with the detail both give: a key of the customer that is somebody else's, both signatures (also that of a customer in ES256 replaced by its twin, which the countersignature covers), network, EVSE and start,
  the key countersigning at both edges of its validity, its usages and compromise, the terms one by one, and what the app of the driver pinned;
- all 112 vectors of the verifier extensions of WWCP_POI.TS 0.2.0 (`poi-verifier.json`, experimental), of the
  fixtures of ChargyWebApp `fc513cd`, each normalized to what both give: the key of the meter of an EVSE a station
  proof gives, historical meter evidence of archived and witnessed checkpoints, session prices verdict by verdict, also
  of a price statement naming a charging tariff not as `{operatorId}*T{suffix}`, refused as read (WWCP_POI.TS since
  `80afec7`, [D16](#d16-tariff-id)), and of a flat fee without a step size besides a price of energy, bound (WWCP_POI
  `c4c3c5a`, WWCP_POI.TS `4ec2191`; `chargy/POIPrices/flat-fee.chargy`, made here alone), and of a session started
  through an e-mobility provider of the profile of contracts (`chargy-contract-gross-rates/v1`), bound, a session paid
  ad hoc or of another charging mode of it unsupported (WWCP_POI `b414296`, WWCP_POI.TS `f8b3992`; made here alone),
  receipts of witnesses
  under the policy a verifier accepted, trust transitions, the keys a CPO signs charging
  documents with, policy identities, key statement digests, offer hashes and the digests of receipts; and 32 refusals,
  each against its control, 31 in the words of the `reason` both name: a meter key asked for ambiguously, by an unknown
  identification or of another meter, serial number or EVSE, or read as a COSE key it is not, historical evidence of conflicting assignments, of another
  period, of a tampered checkpoint or without what the local policy requires, a price of another EVSE, started after
  the verification or before the key statement, a trust transition without a quorum, tampered, out of order or accepted
  before it was signed, keys of a CPO for prices only, of another CPO or after the verification, a receipt of a private
  source;
- witness publication policies and price publication receipts (`poi-verifier.json`, 194 vectors; 14.6): what a policy and a receipt are
  refused for as they are read - names, identifiers, networks, keys, times, numbers, digests, and 26 URLs that are no public source -, 13 receipts taken at their limits,
  and which receipts count for the price of a session, 35 cases: the organizations and not the keys, no witness that is a party of the price, the validity of a witness
  to its end excluded and of its key included, its clock error on both sides, the checkpoint, the network and the EVSE of the receipt; and price evidence of 65 receipts refused.
  An empty label in the host of a source, `prices..example`, both refuse, where 14.6 does not name it;
- session price evidence and agreements (`poi-verifier.json`, 142 vectors; 14.4, 14.5): what evidence is refused for as it is
  read, and the verdicts of price statements, agreements, their keys and what was compromised when, of the price selected, the
  gross-rate profiles, and the publication, up to the line of checkpoints of an after-link - each for the cause its diagnostics name;
- all 260 vectors of EV Taler (`poi-evtaler.json`; `concepts/EVTaler.md` of WWCP_POI, sections 5 to 9 and open point 3,
  no part of SPECIFICATION.md): 64 vectors of the amounts, calculated by the generator with fractions of integers and
  anchored on the EV Taler session of the frozen run - the gross rates of the simple profile, with VAT, not rounded, and
  14 tariffs that have none, in the same words; what a step costs, rounded up to the minor unit - half a cent and a tenth
  of a cent up, an exact amount not a cent more, an hour in minutes at 0.40 € not a cent more (multiplied before divided,
  WWCP_POI `a374855`), the yen without a minor unit, the dinar with a thousandth, the Unidad de Fomento with four places,
  and a step of a unit the tariff does not price; and the price of a session, to the nearest minor unit, a half away from
  zero and not to the even digit, its energy and time billed in whole step sizes, a minute begun by a second or a
  millisecond, steps that do not divide a kWh or an hour -, plus 196 document vectors anchored on
  `driver/evidence-DE_GEF_E1_1-evTaler.json` and `published/QA-trustAnchor-mldsa.txt`: `taler://pay` URIs (12),
  `EVTalerStep` documents and canonical round-trips including non-canonical 22-character base64url `sessionId` bits (14),
  `EVTalerSignedMeterValue` OCMF P-256 verification against the station proof (14), `EVTalerContractTerms` verification of
  step 1 and chained step 2 (90), and `EVTalerSettlement` ML-DSA-65 verification against verified steps and OCMF meter
  values (66).


## Observations

<a id="o1-internal-reader"></a>
### O1. ✅ A C# client can not read JSON as POI requires

SPECIFICATION.md section 1: "Whoever reads JSON in order to hash it again MUST read numbers with a fraction as
decimals …, MUST be refused …; so MUST an object that names a property twice." WWCP_POI3 does so in `POIJSON.Read`,
which is `internal`. A C# client verifying documents itself - or this harness - has no public way to read them as POI
does: `RoamingNetworkCommit.TryParse(String)` and others call it, `RoamingNetwork.TryParse` has no `String` overload,
and the pattern of the C# examples (`examples/csharp/helpers.cs`, `ReadJSON`) lacks the duplicate and decimal checks.
The harness calls `POIJSON.Read` by reflection (`VectorFiles.cs`). Making it public, or giving `RoamingNetwork` a
`TryParse(String)`, would close this.

**Closed** in WWCP_POI `33df473`, both: `POIJSON` is public with its reading alone - `Read(String, Int32)`,
`Read(Stream, Int32)`, `Reader` and `ReadFrom` - and `RoamingNetwork` has `Parse(String)` and `TryParse(String)`, read
with it, as the key statement, the signing key certificate, the withdrawal of a change set and the proofs of a commit
and of a price statement have; the examples read their files with it (`Helpers.ReadJSON`, `ReadJSONArray`). The
harness calls `POIJSON.Read` directly.

<a id="o2-etag-tryparse"></a>
### O2. ✅ `ETag.TryParse(String)` is less strict than `ETag.Parse(String)`

`WWCP_POI3/ChangeSet/ETag/ETag.cs`: `Parse` refuses non-canonical Base64 digests, `TryParse` (`:224`) does not check
the round trip. Read in the code, not shown by a vector: the text form of an ETag is C# API, no wire format both
implementations share.

**Closed** in WWCP_POI `7ee8c7d`: `TryParse(String)` reads the four parts with `FromTextParts`, as `Parse(String)` does,
and refuses what it refuses, in its words. It took a Base64 digest with whitespace in it, or with the two unused bits of
its last character set, which `Convert.FromBase64String` decodes to the same bytes
(`ETagTests.The_text_form_is_read_by_TryParse_as_strictly_as_by_Parse`, red without the change). Nothing in WWCP_POI3
calls it; the ETags of JSON and CBOR are read by `Parse(JToken)` and `Parse(CBORValue)`.

<a id="o3-unchecked-history"></a>
### O3. ✅ A history without a verifier of signatures

`RoamingNetworkHistory.TryAppend` of WWCP_POI3 refuses a signed commit when it is given no verifier of commit
signatures ("is signed, but there is no verifier of commit signatures!"); `History` of WWCP_POI.TS appends it, its
signatures unchecked, when `HistoryOptions.verifyCommit` is left out (the same for checkpoints). Not a difference in
what either calculates - the replay vector checks content and says so (`commitAndCheckpointSignatures: "unchecked"`) -
but in what an API takes by default: WWCP_POI.TS could refuse signed commits without a verifier, as WWCP_POI3 does.

**Closed** in WWCP_POI.TS `161692b`: a signed commit or checkpoint without `verifyCommit` / `verifyCheckpoint` is
refused, also the commit of a snapshot, in the words of WWCP_POI3 ("The commit '…' is signed, but there is no verifier
of commit signatures!", the same for checkpoints). A snapshot is taken only anchored in a trust anchor, or unanchored
when asked for explicitly (`unanchored`). The replays, `commitAndCheckpointSignatures: "unchecked"`, pass verifiers
taking every signature and start unanchored, as they always checked content alone.

<a id="o4-no-valid-until"></a>
### O4. ✅ Attestations without `validUntil` are valid forever, in both

`trust-no-valid-until` (`poi-trust.json`, expected `accepted`): both implementations take attestations without
`validUntil` two weeks after they were signed. SPECIFICATION.md 8.5 lets `validUntil` out; *csharp-review 7* proposes
to require it. The vector pins the agreement: should one implementation start refusing them, it turns red, and the
specification has to decide first.

**Decided** in WWCP_POI `be07037`: SPECIFICATION.md 8.5 requires `validUntil`, at most 24 hours after `signedAt`. The
vector expects `refused` now, and both implementations refuse it when they read the attestations.

<a id="o5-time-zones"></a>
### O5. ✅ Whether offers overlap depends on the time zones of the platform

WWCP_POI3 compares the offers of an operator in the time zone of the EVSE's charging pool, as
`TimeZoneInfo.TryFindSystemTimeZoneById` finds it, else in UTC (`ChargingStationOperator.Offers.cs`). What it finds is
the platform's: under invariant globalization .NET on Windows finds no IANA name, so that `Europe/Berlin` is UTC there,
and two offers overlapping in Berlin do not - `version-offers-overlap-time-zone` and `-daylight-saving` were taken by the
C# harness, which ran with `InvariantGlobalization` until then; and .NET on Linux finds `CET`, on Windows it does not
(WWCP_POI.TS `7c4d16e`, which finds an IANA or a Windows name as `TimeZoneInfo` does with ICU, `timeZones.ts`). A
version may so be valid on one server and invalid on another. The C# harness runs WWCP_POI3 with ICU now, as a server
does, and in the invariant culture, so that its words are those of every machine (`Directory.Build.props`,
`VectorFiles.cs`). Open: whether SPECIFICATION.md names the time zones a reader knows, and what a version naming
another one is.

**Decided** in WWCP_POI `d1c41ca`, by Achim on 2026-11-04: SPECIFICATION.md 9.4 names them - a time zone of a region
of the IANA time zone database, as the database writes it - and a reader refuses a version naming another, or one its
database does not know, rather than taking it as UTC; how old its database is stays open (9.5, point 7). WWCP_POI3
refuses them (`POITimeZones`), WWCP_POI.TS since `9cc620a` ([D17](#d17-time-zones)). A server running WWCP_POI3 on Windows under
invariant globalization refuses every version naming a time zone now, in place of comparing its offers in UTC.

**Not covered** by the vectors of reading: a decimal
with places in a `reason`, which WWCP_POI3 words in the culture of its machine; the `(Parameter '...')` .NET appends,
which names a parameter of a constructor; and what WWCP_POI.TS lists as agreed differences of its probes against
WWCP_POI3 at `89d2e02` (identifications of the network given as numbers, messages of the CBOR and COSE libraries, a
number with an exponent). (A change set of an e-mobility provider making two of its offers overlap,
`NewProviderOfferOverlap`, is covered by `offer-of-a-provider-overlapping` in `poi-histories.json`.)

<a id="o7-ordinal-ignore-case"></a>
### O7. What `OrdinalIgnoreCase` folds depends on the platform

[D40](#d40-case-beyond-ascii) made "without case" what WWCP_POI3 does,
`StringComparison.OrdinalIgnoreCase` of .NET. What that folds is not the same everywhere: within the BMP .NET takes the
simple case mappings of the ICU it runs with, beyond it a table of its own. With .NET 11.0.1, as WWCP_POI Analyse
measured it on 2026-12-20 (all code points grouped by their hash under `OrdinalIgnoreCase`, pairs without direction):

| Platform | Pairs | |
|---|---|---|
| Debian 13 (ICU 76), with ICU or invariant; Windows under invariant globalization | 1502 | Unicode 16.0 in full |
| Windows with ICU (of the system, Unicode 15.1) | 1497 | without ƛ/Ƛ (U+019B/U+A7DC), ɤ/Ɤ (U+0264/U+A7CB), Ᲊ/ᲊ (U+1C89/U+1C8A), U+A7CC/U+A7CD, U+A7DA/U+A7DB; Garay of Unicode 16 still, beyond the BMP |
| Windows with `UseNls` | 973 | not even µ/Μ; an opt-in |

No mode folds ı to I or ſ to S. The table of WWCP_POI.TS was written on Windows with ICU, so it holds the 1497 pairs;
on Windows .NET under invariant globalization fails fast before writing one, so the 1502 come only from Linux. A version
naming two identifications that differ only in one of the five pairs is so taken by one server and refused by another
- the C# harness here runs on both, with ICU.

**Decided** by Achim on 2026-12-20: "without case" stays `OrdinalIgnoreCase`, and the difference of Windows is taken
as it is - no Unicode version is written into SPECIFICATION.md section 2, and WWCP_POI3 keeps no table of its own.
No vector names a character of the five pairs, as no answer to it holds on every platform; the vectors of D40 name
only characters every mode folds alike (or, ı and ſ, none folds).

<a id="o6-reasons"></a>
### O6. Refusals each implementation words its own way

Every refusal of the vectors names why it is refused (`validate.mjs` of the generator stops on one that does not), and
both harnesses expect it in the message of the refusal as written, case and all - it was a part of the message, compared
without case by some lists, or nothing, until 2026-12-05. Of the 693 refusals both ran then, 468 were refused by both in
the same words, 223 in other words, and two were taken by WWCP_POI.TS, [D21](#d21-an-evidence-record-no-trusted-party-signed-is-taken)
and [D22](#d22-below-an-absent-ancestor-an-unknown-child-array-is-taken). Where both say the same, `reason` is the whole
sentence; where they say otherwise, the part both say alike, if it says why; where nothing they share says why, each
its own, `reasons` by the name of the implementation. Of 25 such vectors, WWCP_POI.TS took the words of WWCP_POI3 for 18
(on 2026-12-06; `key-removed` names the part both share, without the revision the C# harness puts
before it), and for the five `*-commit-as-written` replays of `poi-histories.json` on 2026-12-07, reading the change set
before it calculates the identification of the commit, as WWCP_POI3 does. The last two WWCP_POI3 took on 2026-12-07,
WWCP_POI `07549ac`, in words agreed with WWCP_POI.TS: `qid-calibration-number-beyond-int64`, a whole number beyond
Int64 refused as it is read ("The coverage factor 9223372036854775808 is beyond the whole numbers WWCP_POI holds
(Int64)!", where WWCP_POI3 ended in "Object must implement IConvertible." and WWCP_POI.TS called the signature invalid
with the words of .NET), and `trustAnchor-prefix`, a QR code text of another version, `WWCP/TA-1:`, said to be of
another version rather than read as a URL. So 0 of 25 remain: every refusal names one `reason`, and none was a
deviation - both refused, for the same cause.

The JSON text a reader must refuse (`invalidInputs` of `poi-canonical-json.json`) names a `reason` for a number no
decimal holds, which both word alike since WWCP_POI `07691c7`, in the words of `Decimal.parse` of WWCP_POI.TS (6
vectors; the generator calculates the sentence from the number), and for a property named twice, which both word alike
since WWCP_POI `ef64372`, in the words of the reader of WWCP_POI.TS (4 vectors, two of them names read alike as U+FFFD
since WWCP_POI `88cc78a`; the generator calculates the position, the UTF-16 index right after the name read the second
time), and for what RFC 8259 does not call JSON, which both word
alike since WWCP_POI `731f02d`, in the words of the reader of WWCP_POI.TS, whose error states POIJSON ports (17
vectors; the vector gives the sentence, the position where the reader of WWCP_POI.TS stops). Before, WWCP_POI3 gave the
words of System.Text.Json and Newtonsoft ("'N' is an invalid start of a value. LineNumber: 0 | BytePositionInLine:
1."), and these vectors named none. So all 27 name one `reason`.

Where the part both say alike is the reason, the rest differs so: WWCP_POI.TS adds why each attestation does not count
to "Valid attestations of trusted keys of … holders attest the root … of the proof, not of 2!", in parentheses (the
station proofs of `poi-trust.json`, `lifecycle-absence-refused-expired-attestation`), and puts the context before it
("The snapshot is not anchored in the trust anchor of the roaming network 'rn1': …", "The change set of the commit '…'
can not be applied: …"), as WWCP_POI3 does elsewhere ("Invalid reservation of the status statement: …", "Invalid
signature: …"); the absence proofs of `poi-lifecycle.json` say the same of the array and the target, then each its own
detail; `trust-too-long` names the times of the attestation in another order; `status-pit-refuse-sequence-gap` names
"statement 0" or "the one before"; `trustAnchor-truncated` ends with what each Base45 decoder says.


<a id="o8-final-checkpoint-not-of-the-head"></a>
### O8. ✅ A final checkpoint that is not of the head

The specification did not say what a server does with a final checkpoint that does not name its head, as it holds a commit
the RNO did not have when it closed the epoch. Achim decided that it takes it, SPECIFICATION.md 11.2 since WWCP_POI
`9826377`: such commits stay behind in the ending epoch. WWCP_POI3 always did, WWCP_POI.TS does since `b4b6e70`
([D49](#d49-final-checkpoint-not-of-the-head)).

<a id="o9-spelling-of-texts-and-urls"></a>
### O9. What a trimmed text is and which hosts a URL may name

Probed with both on trust lists (13.4), of no vector as SPECIFICATION.md does not say which is right:

- **How a URL is normalized** before it is hashed is decided, see [D56](#d56-url-normalized-otherwise).
- **The host of a trust anchor** not in ASCII or percent-encoded is decided, see [D64](#d64-trust-anchor-host-as-written).
- **How a URL of a trust anchor is written** else is decided, see [D84](#d84-trust-anchor-url-as-written).
- **A host of mixed writing directions** (`\u0663.example`, an Arabic digit): Node refuses it, as UTS #46 checks the rule of
  writing directions (CheckBidi); WWCP_POI3 takes it, as `IdnMapping` of .NET does not, reported by WWCP_POI with `5fdeb29`.
- **A trimmed text:** .NET trims U+0085, not U+FEFF; JavaScript U+FEFF, not U+0085. Of an identifier ending with one of
  them, one of the two takes what the other one refuses.
- **Control characters:** both take U+007F to U+009F in an identifier; 14.6 excludes what is below U+0020, 13.4 says
  "without control characters".
- **An integer beyond Int64** (`sequence`, `clockErrorMs`, `minConsensus`): both refuse it, WWCP_POI3 with "Object must
  implement IConvertible." in place of its own words.

<a id="o10-session-past-the-tariff"></a>
### O10. A session running past the `validUntil` of its tariff

SPECIFICATION.md 14.8 said of a slice of a session that it "MUST lie within `[tariff.validFrom, tariff.validUntil)`". Both
implementations checked only its start, so a session of one slice was priced whole and one cut after `validUntil` - at the next
period, at a local midnight - refused. **Decided** (Achim, 2026-12-29): the start of the session counts, nothing else, and a reservation begins it.

| Session | Tariff valid until | Vector | Both before |
|---|---|---|---|
| one period, 11:30 to 12:00 | 11:45 | `tariff-past-valid-until` | priced whole |
| the same | a millisecond after 11:30 | `tariff-past-valid-until-at-once` | priced whole |
| the same with a meter reading at 11:50, two periods | 11:45 | `tariff-past-valid-until-second-period` | refused ([D62](#d62-tariff-validity-of-every-slice)) |
| one period, 23:50 to 0:10 | midnight | `tariff-past-valid-until-midnight` | refused (D62) |
| one period, 11:00 to 2:00 of the next day | noon | `tariff-past-valid-until-next-day` | refused (D62) |
| a reservation, 9:45 to 10:00, and the charging, 10:00 to 10:30 | 10:00 | `tariff-past-valid-until-reservation` | refused (D62) |

The other way round, `tariff-refused-reservation-before-tariff-valid-from`: a tariff valid only from a time within the reservation
is refused, as both do.

14.8 says so since WWCP_POI `49f2971`, and decides what follows of an offer (Achim, 2026-12-29):

- one pricing the beginning of a session, its tariff becoming valid only before the offer ends: refused
  (`tariff-refused-tariff-valid-during-offer`, which both priced before);
- one of a price of its own throughout the session: the validity of the tariff is not evaluated (`tariff-offer-throughout-tariff-over`);
- a discount throughout the session, of a tariff that is over: refused (`tariff-refused-discount-of-tariff-over`).

<a id="o11-equal-power-limits"></a>
### O11. A tariff element whose least and greatest power are one

SPECIFICATION.md 14.8 lets a power be below `maxPower`, with one exception: `minPower == maxPower == 0` and `powerW == 0`; of
`minCurrent` and `maxCurrent` alike. Found by WWCP_POI (2026-12-29): both implementations take the exception for any two equal
limits. An element of `minPower` and `maxPower` 11000 prices a period of 11000 W, where the text says that it never applies; the
same of 16 A. Probed with WWCP_POI.TS and read in both (`sessionCost.ts`, `ChargingSessionCost.cs`); one of 10000 to 11000 W
does not apply at 11000 W, as the text says.

**Decided** (Achim, 2026-12-29): the text follows the implementations, an element that never applies is meant by nobody. 14.8 is
changed in WWCP_POI `02881da`, neither implementation. The vectors, of `poi-tariffs.json`, hold both as they are:

| Limits | Applies | Does not apply |
|---|---|---|
| 11000 W to 11000 W | 11000 W: `tariff-power-of-equal-limits`, `tariff-power-equal-limits-written-otherwise` (`11000.0`, `11000.00`) | `tariff-power-above-equal-limits`, `tariff-power-below-equal-limits` |
| 0 W to 0 W | 0 W: `tariff-power-zero-of-equal-limits` | |
| 10000 W to 11000 W | 10000 W: `tariff-power-at-min-power` | 11000 W: `tariff-power-at-max-power` |
| up to 11000 W | | 11000 W: `tariff-power-at-max-power-alone` |
| 16 A to 16 A | 16 A: `tariff-current-of-equal-limits` | `tariff-current-above-equal-limits` |
| 0 A to 0 A | 0 A: `tariff-current-zero-of-equal-limits` | |
| 6 A to 16 A | | 16 A: `tariff-current-at-max-current` |

<a id="o12-zero-energy-and-duration"></a>
### O12. A tariff element whose energy and duration are limited to 0

Found with the vectors of O11 (2026-12-29): both implementations have an exception 14.8 does not name. An element of
`minEnergy == maxEnergy == 0` applies to a period without energy at the cumulative energy 0, one of `minDuration == maxDuration == 0`
to a period without duration as the session starts. By the text (`cumulativeEnergyWh < maxEnergy`, `elapsedSeconds < maxDuration`)
neither ever applies. Any other equal limits of energy or duration never apply, in the text as in both.

**Decided** (Achim, 2026-12-29): unlike the limits of power and current (O11), the text stays and both implementations drop their
exception ([D63](#d63-tariff-limits-of-zero)).

<a id="o13-reading-a-trust-anchor"></a>
### O13. How leniently a trust anchor is read

Found with the vectors of the trust anchors by themselves (2026-12-29): SPECIFICATION.md 8.6 does not say how a trust anchor written otherwise is read, and the
two differed:

| Trust anchor | WWCP_POI3 | WWCP_POI.TS |
|---|---|---|
| a QR code of CBOR that is not deterministic: its keys out of order, an integer or a length not in the shortest form, a text of indefinite length | taken | refused |
| the `@id` `RN1`, or a further URL of `RN1`, beside a URL of `rn1` | taken, compared without case | refused |
| the `@id` in JSON is the number 1, the URL of the roaming network `1` | taken | refused |
| the `@id` ` rn1 `, a URL ending with `rn1%20`, a URL beginning with a space | taken, trimmed | refused |
| the roaming network `rn%1` or `rn%FF`, no valid percent encoding | taken as written | a `URIError`, "URI malformed", in place of its own words |

**Decided** (Achim, 2026-12-29): each is refused, so that every verifier reads one trust anchor alike ([D68](#d68-trust-anchor-cbor-not-deterministic),
[D69](#d69-trust-anchor-network-as-written), [D70](#d70-trust-anchor-broken-escape)). 8.6 says so since WWCP_POI `94d02a9`. Outside a trust anchor and the
`urls` of a roaming network ([D85](#d85-network-urls-as-written)), identifications are compared as before.

<a id="o14-taler-time-after-9999"></a>
### O14. A time of GNU Taler after the year 9999

Contract terms give their times as `{ "t_s": … }`, seconds since 1970. Up to the last second of the year 9999, 253402300799, both take a refund
deadline (`evtaler-terms-refund-deadline-9999`). For a later one `EVTalerContractTerms.TryParse` of WWCP_POI3 throws an `ArgumentOutOfRangeException` of
`DateTimeOffset.FromUnixTimeSeconds` instead of answering, WWCP_POI.TS takes it (probed with 253402300800 and 2^53 - 1, 2026-12-29).

**Decided** (Achim, 2026-12-30): refused, as `concepts/EVTaler.md` says since WWCP_POI `9569e9b` ([D86](#d86-evtaler-time-after-9999)). WWCP_POI3 refuses as well an
auto refund longer than its times can be, above 922337203685477580 microseconds; GNU Taler goes up to 2^53 - 1, which both take, so no vector holds it.

<a id="o15-erasing-with-children"></a>
### O15. What the redaction of an archive segment leaves of the children of what it erases

Found with the vectors of archive segments (2026-12-30), in both alike. SPECIFICATION.md 10.6 redacts "any commit whose `changeSet` touched an erased entity", so that
personal data can be erased (GDPR Art. 17). Both take a commit as touching it where a change names the entity itself, or holds its `@id` as that of an entity in
`oldValue` or `newValue`. In `base` an erased entity goes with all its children. Not so in the commits: redacting the charging pool DE*GEF*P1 of the segment of
`poi-lifecycle.json` erases it with its stations from `base`, but no commit is redacted, though the first one removes its station DE*GEF*S2 - the commit names the pool
as `parentEntityId` and holds the whole station as `oldValue`. The same with the operator DE*GEF, whose archived price
statements stay as well.

What is erased can so be read on in the commits, unless every child is named by whoever redacts.

**Decided** (Achim, 2026-12-30): erasing an entity erases all below it, in the commits as well ([D82](#d82-archive-redaction-below)). The vectors read it so: a commit
touches what is erased where it touches an entity that is below it, at any depth, in the version before the commit or in the one after it, whether the change names its
parent or not. 10.6 says so since WWCP_POI `f8325c9`. A redacted commit goes on naming the entity asked for, which 10.6 says as well; no vector looks at that.

**Decided as well** (Achim, 2026-12-30): the archived price and status statements of an entity erased, or of one below it, are erased too
([D88](#d88-archive-erased-statements)). 10.6 has a writing for it since WWCP_POI `f8325c9`: at its place in the batch stands the `digest` of the statement with a `redacted` marker as that of a commit.

- The root of a checkpoint (12.3, 12.6) is made of the digests of its statements, in the order of entity types, identifications and sequences. The order of an erased one can not be calculated
  any more, so a batch holding one is given in the order of the tree, that of the others is still checked, and the checkpoint must be given: nothing else tells the digest from an invented one.
- The digest goes on being the `previous` of the next statement of its entity.
- It is no anonymous rest, which 10.6 says: a status statement holds an entity, a few possible states, times to the millisecond, a sequence and the digest before, so whoever knows the rest can try
  the times. Leaving out the digests as well would take the check against the checkpoint from every other statement of the batch. That the digest stays was decided in WWCP_POI (2026-12-30).

A `base` or a batch of archived statements naming a property POI does not know was refused by WWCP_POI.TS and taken by WWCP_POI3, as 10.6 did not say. It says so since WWCP_POI `95731e9`, and both
refuse it (`lifecycle-archive-refused-base-unknown-property`, `-pruned-base-unknown-property`, `-price-batch-unknown-property`, `-status-batch-unknown-property`).

<a id="o16-redacting-again"></a>
### O16. Redacting a segment that is redacted already

Found by WWCP_POI.TS while fixing D82 (2026-12-30), in both alike: a segment whose base is given as `prunedRoamingNetwork` is not pruned for what is to be erased next, and
nothing says so. SPECIFICATION.md 10.6 speaks of an entity in `base.roamingNetwork` alone.

**Decided** (Achim, 2026-12-30): the pruned base is pruned further ([D83](#d83-archive-redaction-again)). It has all that takes: the hash of what is erased goes into the
`@auditPath`s of what stays, so its root stays the `effectiveTree` ETag of the commit. 10.6 says so, and WWCP_POI3 does so, since WWCP_POI `95731e9`.

<a id="o17-user-information-in-a-trust-anchor"></a>
### O17. A trust anchor whose URL names a user

Probed with the vectors of D84 (2026-12-30), in both alike: `https://user@mirror.example/poi/RNs/rn1` is taken as a URL of a trust anchor. SPECIFICATION.md 8.6 says that a URL is written with
`http://` or `https://`, a host and, if any, a port, which leaves no room for a user, but does not name it as refused; section 2 refuses user information in the `urls` of a roaming network. In
`https://hub.example@evil.example/…` a reader takes the first host for the one asked.

**Decided** (Achim, 2026-12-30): refused ([D87](#d87-trust-anchor-url-user)). 8.6 names it since WWCP_POI `95731e9`.

Both took `256.1.1.1` and `192.0.2.01` for host names as well, which are no IPv4 addresses, and which a browser refuses or reads as `192.0.2.1`. **Decided** (Achim, 2026-12-31): refused
([D90](#d90-trust-anchor-host-ipv4)). 8.6 names it since WWCP_POI `95731e9`.

`mirror.0x`, a last label of `0x` without a digit, and `[::ffff:192.0.2.01]`, a leading zero in the IPv4 address ending an IPv6 one, 8.6 refuses since WWCP_POI `464e0a1` ([D100](#d100-host-0x-or-ipv4-in-ipv6)).
Still open, and held by no vector: an IPv4 address with a dot at its end, `192.0.2.1.`, which a browser reads as `192.0.2.1`. WWCP_POI.TS takes it, WWCP_POI3 does not (read by WWCP_POI in `95731e9`).

<a id="o18-evidence-record-checkpoint-twice"></a>
### O18. An evidence record naming a checkpoint twice

Probed beside the vectors of D93 (2026-12-31): the `checkpoints` of an evidence record are in order of their `sequence`, but two entries name the same `checkpointId`, one of them with a `sequence`
the checkpoint does not have. SPECIFICATION.md 14.13 has them "strictly ordered by checkpoint `sequence` without duplicates", which may mean the sequences alone. An `@id` is the one of a content,
so one of two such entries is always wrong.

- WWCP_POI3 throws, once it is verified: `Checkpoints.ToDictionary` of `CheckpointEvidenceRecord.TryVerify`, "An item with the same key has already been added", from a record anybody may send.
- WWCP_POI.TS takes the last of the two: the record is taken where the last one is right, and refused for its `fullCheckpointDigest` where the first one is.

**Decided** (Achim, 2026-12-31): refused when it is read ([D98](#d98-evidence-record-checkpoint-twice)). 14.13 says it since WWCP_POI `6eb8473`, and WWCP_POI3 refuses it, WWCP_POI.TS since `b0bfe25`.

Held by no vector either, as 14.13 says nothing of it: the `sequence` of an entry beyond 2^53 - 1, which WWCP_POI3 takes and WWCP_POI.TS refuses; and a `role` of U+0085 or U+FEFF alone, a space for
.NET or for JavaScript, but not for both.

<a id="o19-step-size-beyond-2-53"></a>
### O19. A price in steps beyond 2^53 - 1

Probed beside the vectors of 14.4 (2026-12-31): a price statement of energy in steps of 9007199254740993 (2^53 + 1) Wh. SPECIFICATION.md 14.4 asks of the gross-rate profiles "an integer `stepSize` ≥ `1`"
and names no highest one. WWCP_POI3 reads it as an `Int64` and binds the price; WWCP_POI.TS asks for a safe integer, so the price is `unsupported`. Up to 2^53 - 1 both bind it
(`sessionPrice-rates-step-size-2-53-1`), of 10^20 WWCP_POI3 takes no price statement at all.

**Decided** (Achim, 2027-01-01, in the session of WWCP_POI): a step size is at most 2^53 - 1, and a price in larger ones is `unsupported`, as in WWCP_POI.TS; SPECIFICATION.md 14.4 and WWCP_POI3 say so since WWCP_POI `293e5fc`
(`sessionPrice-rates-step-size-2-53`, `-time-step-size-2-53`).

<a id="o20-first-checkpoint-of-another-network"></a>
### O20. The first checkpoint of an epoch change naming another roaming network

Probed beside the vectors of 13.3 (2026-12-31): an `epochChange` whose `firstCheckpoint` gives another `roamingNetworkId` than the transition, everything else as it must be, signed by the quorum of the
next operator. **Both take it.** SPECIFICATION.md 13.3 lists what the first checkpoint must have - `sequence`, `epoch`, `commitId`, `revision`, ETags and `previous` - and the roaming network is not among
them, while a checkpoint of `checkpoints` of another network is refused by both ("Foreign or future checkpoint", `trustTransition-refused-checkpoints-of-another-network`). Its `commitId` is the genesis
commit, which names the right network, so nothing of another one can be brought in this way; but the checkpoint contradicts itself.

**Decided** (Achim, 2027-01-01): refused, `roamingNetworkId` being among what 13.3 asks of the first checkpoint ([D102](#d102-first-checkpoint-of-another-network)), as it says since WWCP_POI `a5da46b`.

Nor does 13.3 limit the `signatures` of a transition but by its 2 MiB: WWCP_POI.TS takes a configured number at most (`maxSignatures`), WWCP_POI3 as many as fit; held by no vector.

<a id="o21-provider-keys"></a>
### O21. The keys of an e-mobility provider given as JSON

Probed beside the vectors of 14.9 (2027-01-01): both let a caller give the e-mobility provider of a session as its JSON (`Provider`, `provider`), of which they read `signingKeys` and `identityKeys`. SPECIFICATION.md 14.9
names `providerId` and `providerSigningKeys` alone, so it does not say what such JSON is refused for, and they differ:

| The provider gives | WWCP_POI3 | WWCP_POI.TS |
|---|---|---|
| a signing key twice | taken | refused: "A key of the EMSP signing keys must not be given twice!" |
| a key naming an unknown property | refused: "The public key '…' must not name the property 'colour'!" | taken |
| `null` for its `identityKeys` | refused: "The identity key must be a JSON array!" | taken, as none |
| a key both as a signing and an identity key, which 4.1 forbids | taken | taken |
| a signing key that may sign `calibrationCertificates`, which 4.1 leaves to calibration laboratories | taken | taken |

**Decided** (Achim, 2027-01-01): all five are refused, as of a provider in the content of a roaming network, where both are strict (4.1): [D104](#d104-provider-keys), which adds an identity key given twice or naming usages.

<a id="o22-key-statement-not-said"></a>
### O22. What section 8.6 does not say of a key statement

Probed beside the vectors of 8.6 (2027-01-01), each against both holders of a quorum of two:

| A key statement | WWCP_POI3 | WWCP_POI.TS |
|---|---|---|
| a signature of which names an unknown property (`"colour": "blue"`), which is no part of what is signed | taken | refused: "A signature of a key statement must not name the property 'colour'!" |
| an identity key of which names an unknown property, signed with it | refused: the signature is invalid, as it drops the property | taken |
| an identity key of which names `usages`, which 4.1 knows of signing keys only | taken | taken |
| naming ` rn1 `, with spaces, signed as `rn1` | taken, trimmed | taken, trimmed |
| of the `minConsensus` `2e0`, signed as `2`, which canonical JSON writes of both | refused: no whole number | taken |

In the content of a roaming network the first four are refused (section 2, 4.1).

**Decided** (Achim, 2027-01-01): the first four are refused, as there: [D108](#d108-key-statement-strict). The `minConsensus` `2e0` stays one of the agreed differences of numbers with an exponent, held by no vector.

<a id="o23-key-statement-case"></a>
### O23. Is the key statement of `RN1` the next one of `rn1`?

Probed as well (2027-01-01): a second key statement naming the roaming network `RN1`, or the operator `de*rno`, everything else as it must be, after one of `rn1` and `DE*RNO`. WWCP_POI3 compares them as their types do, without case, and
follows it; WWCP_POI.TS compares the texts: "The key statement 2 of 2 is one of the roaming network operator 'DE*RNO' of 'RN1', not of 'DE*RNO' of 'rn1'!". SPECIFICATION.md 8.6 asks for "the same roaming network and operator". Section 2
says that what is not said to be compared without case is compared ordinally, and the verification of a proof does so in both; but within a version both compare the two without case (`KeyStatementError`, `sameId`), as read in their code,
so that a key statement a version may hold is one WWCP_POI.TS does not follow.

**Decided** (Achim, 2027-01-01): it follows, compared without case as section 2 defines it: [D110](#d110-key-statement-chain-case). That both verify a proof with an ordinal comparison of the key statement with the proof is not part of it, and
held by no vector.

<a id="o24-certificate-not-said"></a>
### O24. What section 8.6 does not say of a certificate of a signing key

Probed in a station proof (2027-01-01), beside [O22](#o22-key-statement-not-said), which is of key statements: a certificate whose `signingKey` names an unknown property, signed with it, counts in WWCP_POI.TS and for nothing in WWCP_POI3, which
drops the property and finds the signature invalid; one of the operator ` DE*RNO `, signed as `DE*RNO`, counts in both.

**Decided** (Achim, 2027-01-01, in the session of WWCP_POI): both are refused, and the whole proof with them: [D111](#d111-certificate-strict).

<a id="o25-proof-operator-signing-keys"></a>
### O25. The operator of a proof naming `signingKeys`

Read by WWCP_POI.TS in the code of both, then probed (2027-01-01): a station proof whose roaming network operator names `signingKeys` besides its certificates, everything else as it must be. SPECIFICATION.md 4.1: "a reader MUST refuse an RNO naming `signingKeys`", as its
signing keys are those its `signingKeyCertificates` certify.

| `signingKeys` | WWCP_POI3 | WWCP_POI.TS |
|---|---|---|
| `null`, a text, a key without an array around it | refused: "The signing key must be a JSON array!" | taken |
| a key under the `@id` of another, or naming an unknown property | refused: "Invalid signing key …" | taken |
| none in an array, one or the same key twice, an identity key of the operator | taken | taken |

Neither trusts such a key: what an attestation is signed with must be certified (8.6). `TryGetKeyStatement` of WWCP_POI3 reads them along with the identity keys, `certifiedSigningKeys` of WWCP_POI.TS does not look at them. 4.1 does not say whether the reader of a proof,
which attests a root and is no version, is meant as well.

**Decided** (Achim, 2027-01-01): it is, and a proof with such an operator is refused, whatever its `signingKeys` are: [D109](#d109-proof-operator-signing-keys).

<a id="o26-operator-of-a-transition"></a>
### O26. The operator of a trust transition written otherwise than the content holds it

Probed beside [D111](#d111-certificate-strict) (2027-01-01), of the operator before and the next one each: its `identityKeys` not in the order of their `@id`s, or a property of the operator POI does not know, are taken by both, signed with the transition where it
is the next one. Within a version both refuse them, as the comparison with its written form does (section 2).

**Decided** (Achim, 2027-01-01): both are refused: [D112](#d112-transition-operator-as-held). Asked again the same day, as the comparison with the written form finds it as well: `signingKeyCertificates` not in the order of the `@id`s of the keys they certify are refused too,
though the policy transition both implementations share as `trust-transitions.json` was written so. The generator makes that file now, `chargy/POIPrices/trust-transition-shared.json`: the certificates in their order, both quorums signing again. The proof of the next version in it,
which neither reads, still holds the operator out of order; the run stays as it is. WWCP_POI and WWCP_POI.TS made the same file, byte for byte. The operator of a station proof is not part of it: keys out of their order are taken there by both as well ([D107](#d107-proof-operator-keys)), held by no vector.

## The findings of csharp-review and their vectors

What of the 23 findings of *csharp-review* a verifier reaches, and which vectors hold the implementations to it. All are
fixed in WWCP_POI, and 23 in WWCP_POI.TS as well ([D11](#d11-station-serial-number)); what is a server's (a witness,
its journal, the clock taking a change set, change sets waiting, rebasing and merging) no verifier vector reaches.
Most findings needed a history signed anew, which the keys of the frozen run, random and private, do not allow:
`poi-histories.json` holds small histories the generator signs itself (the replays named below are of it), every
refusal with its control. Every vector below holds both implementations: the 13 replays WWCP_POI.TS left to WWCP_POI
(`notApplicable`), as its review said, hold it as well - the references a version holds, which it checks since
`813e1d7`, and the changes of a group of an e-mobility provider and of a grid connection point, which it applies since
`1946013`.

| # | Finding | Vectors | Not covered, and why |
|---|---|---|---|
| 1 | The holders counted for a quorum | `trust-holder-keys`, `trust-holder-renamed`, `trust-holder-unnamed-key` (`poi-trust.json`) | |
| 2 | ECDSA twins of price statements | `priceStatement:proofs/QA-priceStatement-malleated-twin.json#` (`poi-history.json`): the twin of a statement of the run has the digest of the genuine one | |
| 3 | A removed or expired key still signs, through an older version | `key-expired`, `key-removed`, in a linear history; `key-expired-besides` ([D8](#d8-expired-signature)); through an older version, `merge-refused-key-removed-on-the-other-branch` and `merge-refused-key-expired-on-the-other-branch` of `history-merges` (`poi-histories.json`) | The clock of the server taking a change set (4.1) is a server's. |
| 4 | A change set counts as committed by its `@id` alone | `changeSet-id`, `changeSet-rebasedFrom`, `changeSet-without-changes`, `changeSet-merge-id` (`poi-refusals.json`) | `alreadyCommitted` and the change sets waiting (4.2) are a server's. |
| 5 | A witness signs the first checkpoint of a history started from a snapshot | | A witness and its journal are a server's. |
| 6 | A subject attestation verifies a whole proof | `trust-subject`, `trust-role` ([D4](#d4-subject-attestation), [D5](#d5-attestation-role)) | |
| 7 | Attestations without `validUntil`, keys checked at a self-chosen `signedAt` | `stationProof-before-signed`, `trust-future` ([D3](#d3-future-attestation)), `trust-no-valid-until`, `trust-a-day`, `trust-too-long`, `trust-key-ended` | |
| 8 | `lastChange` of what embeds a changed entity | `lastChange-and-old-value`, `lastChange-of-what-embeds-it` (as section 4 said before WWCP_POI `8e6a1fa`, refused); the replay of the run, `replay-QA-both-epochs` | |
| 9 | A provider's change of an operator's group, by a stale owner record | `owner-of-what-was-removed`; a grid connection point handed on within a change set, `grid-connection-point-handed-on`, `grid-connection-point-handed-on-unsigned-by-its-maintainer`, `grid-connection-point-named-then-handed-on` | Energy meter templates and groups: there a stale record reaches only changes that applying refuses, in both, so no vector tells the owner rule from it. |
| 10 | What a signed change set says is not what the content holds | `new-value-context`, `new-value-keys-out-of-order`, `new-value-timestamp`; the replay of the run takes the values of its change sets as the content holds them | The written forms WWCP_POI.TS can not tell without the types of the values (an identification in another case, a country, a URL without its scheme, …) end in other afterETags there: refused as well, but for that. |
| 11 | Epoch 1 checkpoints name their epoch | `checkpoint-epoch` (`poi-refusals.json`); every checkpoint of the run and of `history-epochs` | |
| 12 | A change without `oldValue` is not checked at all | `old-value-other`, `old-value-decimal` (`150000.0` for `150000`), `old-value-none`, `rebased-with-old-values`, `rebased-without-old-value`, `rebased-add`; `changeSet-rebased-without-old-value` (`poi-refusals.json`) | The rebase itself (`TryRebase`) is a server's. |
| 13 | The RNO can not sign in place of a body or grid operator without keys | `rno-states-certificate`, `rno-states-certificate-with-keys-for-certificates`, `rno-states-certificate-with-keys-for-tariffs`, `rno-states-certificate-one-holder`; `rno-adds-grid-connection-point`, `rno-adds-grid-connection-point-with-keys-for-tariffs` | The models of a manufacturer without keys a version names from before: a manufacturer is added with keys now. |
| 14 | The first checkpoint of a later epoch takes signatures of any algorithm | `epoch-first-checkpoint-algorithms-of-either`, `epoch-first-checkpoint-algorithm-of-neither`, `epoch-later-checkpoint-algorithm-of-before`, `epochs` | A snapshot of the third epoch naming the profiles of the second (`previousProfiles`): the replays start their epochs themselves. |
| 15 | Who stated a certificate can not be told once its body has keys | `rno-states-certificate-unsaid`, `body-certificate-said-by-rno`, `body-changes-certificate-said-by-rno`, `body-states-certificate-itself` | What a verifier tells of a station proof, the `statedBy` of its certificates: the vectors check what a proof is, not what an app shows of it. |
| 16 | A certificate is for a version of a model, but no station or meter names one | `parties-models-and-certificates`, `parties-station-and-meter`; `station-firmware-of-no-model`, `station-revision-not-certified` | Templates naming them: the generator calculates no effective content of templates. |
| 17 | An energy meter names the certificate of a station model, and has none of its own | `parties-station-and-meter`; `station-certificate-of-a-meter`, `meter-certificate-of-a-station`, `meter-not-of-the-certificate` | |
| 18 | What one party names blocks what another party withdraws | `withdrawn-with-what-names-it`; `withdrawn-while-named-party`, `withdrawn-while-named-model` | |
| 19 | Smaller points | The quorum of a trust anchor by holders (see 1); certificates and a key statement of another operator, `trust-certificate-operator`, `trust-statement-operator` ([D6](#d6-foreign-operator)); a conformity assessment body and a grid operator added without keys, `parties-added`; what a model rates, `evse-above-its-model`, `model-below-what-names-it`, `meter-signing-not-as-its-model` | The roles of checkpoint signatures and the key statements the examples trust are the verifier's and the examples'; which price statements an epoch takes along, decided in WWCP_POI `1964903`, is a server's; the other data of a model, which describe it and are compared with nothing, no vector reaches, nor a station above its model by a template; building the examples and the dependencies of COSE.TS no vector reaches. |
| 20 | Custom data: numbers as binary floating-point numbers, timestamps in the time zone of the server | `spec-2-custom-data-decimals`, `-integers`, `-texts`, `-nested` (`poi-specification.json`) | |
| 21 | The custom data of an address is lost | `spec-2-custom-data-address` (`poi-specification.json`) | |
| 22 | A peer starting from a snapshot passes over attestations it can not read | `anchored-head-unreadable-attestation`, `anchored-head-attestation-not-an-object` (`poi-histories.json`), against `TryFromAnchoredSnapshot`, which the peer uses | The peer itself, its connection and what it asks for |
| 23 | The calibration certificate of a charging station is compared with its own serial number | `qid-calibration-station`, `qid-calibration-station-replaced`, `qid-calibration-station-without-serial-number` ([D11](#d11-station-serial-number)): a calibration certificate of a station the generator signs, with a key QA patched gives EM-LAB | |

No finding of the review, and not covered either: of the texts WWCP_POI reads as given since `c31e5e3` and `3672b06`,
that it takes them so - whitespace inside, case, a leading U+FEFF, which `Char.IsWhiteSpace` does not take for
whitespace -, as `poi-refusals.json` holds refusals only; and a change set leading to a text it refuses, which a
history of `poi-histories.json` could hold.
