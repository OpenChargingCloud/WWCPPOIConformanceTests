# Golden test vectors of WWCP POI 3

Language-neutral vectors that every implementation of [WWCP POI 3](https://github.com/OpenChargingCloud/WWCP_POI) runs:
the C# implementation (WWCP_POI3) and the TypeScript port (WWCP_POI.TS) in this repository, any other by reading
these files.

**Generated, never edited by hand.** `tools/generate-test-vectors.mjs` writes `poi-*.json` from their sources and
refuses to write when a source no longer says what a vector takes from it, or when one of the anchors it re-derives
with `node:crypto` alone mismatches. `--check` is the drift guard of CI. The files are kept byte for byte
(`.gitattributes`: `-text`).

| File | Source | What it holds |
|---|---|---|
| `poi-canonical-json.json` | Styx `Illias/JSON/README.md` (section 4) and its escaping table; SPECIFICATION.md section 1; RFC 8259 | `vectors`: JSON text, its canonical JSON and its deterministic CBOR (hex). `invalidInputs`: JSON text a reader must refuse, with `expectedError` (`decimalOutOfRange`, `duplicateProperty`, `syntax`); each with its `reason`, which both implementations word alike: why a decimal does not hold a number, which property an object names twice, and where a text stops being JSON. `invalidUTF8Inputs`: bytes (`inputHex`) that are no UTF-8 - a lone continuation byte, overlong forms, a surrogate, a truncated sequence, beyond U+10FFFF - and a byte order mark, which a reader must refuse (RFC 8259 8.1), each with the `reasons` of both. |
| `poi-encodings.json` | RFC 4648, RFC 9285 | `base64`/`base64Invalid`: canonical Base64 as POI reads keys and signature values; `base45`/`base45Invalid`: Base45, as the QR code of a trust anchor holds its CBOR. |
| `poi-specification.json` | SPECIFICATION.md section 6, every value verbatim; section 2 for custom data | `contents` (content, ETags; also the content of section 6 with custom data, held as given, its ETags calculated by the generator), `skeletons` (skeleton, digest), `commits` (commit, content, identification), `keys` (COSE key, thumbprint), `signatures` (input, value, key, private seed) and `invalidSignatures`, `priceStatements` (statement, digest), `trustAnchors` (JSON, QR code). |
| `poi-trust.json` | SPECIFICATION.md sections 8.4 to 8.6 and 14.7 | `stationProofs`: proofs of the example network of section 6, its operator holding the quorum of section 6, signed with its Ed25519 keys: trust anchor and proof (JSON text), the time `at`, the `root` the proof leads to, and `expected` `accepted` or `refused`. `keyStatementChains`: the key statements of its operator one after the other, the oldest first, as a server gives them (`keyStatements`, the JSON text of `{ "keyStatements": [ ... ] }`), against the `@id`s of the identity keys a verifier trusts per holder (`trustedHolders`), the `minConsensus` it requires (1 where not given), at `at`, with `otherIdentityKeys` it was given (JSON texts): `expected` `accepted` with `holderOf`, the holder of every identity key of the last statement, or `refused` with the `reason` both give, or the `reasons` each gives (8.6, Succession). `offerProofs`: charging tariff offer proofs (`proof/v1`, 8.4 and 14.7) of `DE*GEF*E1*1`, optionally including an `eMobilityProviderId`, proving all covering and applicable operator and provider offers, precedence (`notBefore`, then `@id`), strong operator groups, weak provider groups and bounding-leaf provider absence proofs: `accepted` with normalized `result` (`timeZone`, `regularTariffIds`, `providerPresent`, covering/applicable offer `@id`s), or `refused` with `control` and `reason` or `reasons`; the control is asked for the same `evseId` and `eMobilityProviderId`, or for those of `controlQuery` (`evseId`, optionally `eMobilityProviderId`) where given. `trustAnchors`: trust anchors by themselves (8.6), `trustAnchor` as its `form` says, `json`, its JSON text, or `text`, what is scanned, the text of its QR code or its URL: `accepted` with its canonical `json` and its `qrCode`, or `refused` as it is read, with `control` (of the same form) and `reason` or `reasons`. |
| `poi-history.json` | `runs/csharp-9634070`, the frozen run | Documents of the run and what an implementation must calculate of them: `versions` (ETags), `commits`, `checkpoints` (identifications and fields), `checkpointProofs`, `priceStatements` (digests, chains), `trustAnchors`, `stationProofs` (root, verified against the trust anchor at `at`), `keyStatementChains` (the key statements of its operator, `file`, against the trust anchor `trustAnchor` of the run, at `at`: `expected`, `holderOf` or `reason`, as in `poi-trust.json`), `replays` (the history commit by commit). |
| `poi-refusals.json` | the frozen run; SPECIFICATION.md | `vectors`: a document of the run with a JSON patch applied, checked at another time, against another trust anchor or checkpoint, or a text: each must be refused. |
| `poi-histories.json` | SPECIFICATION.md sections 4, 5, 8.5, 10 and 11; histories the generator signs | `histories`: small histories of the roaming network `rn1` of section 6, made and signed by the generator, their documents as JSON text. `replays`: a history taken step by step, `accepted`, or its last step `refused`, with its `control`. `anchoredSnapshots`: a history started from a snapshot of another server, of the head or of a checkpoint, only anchored in the trust anchor at `at` (10.5, Anchored), with its `control`. `headSelections`: the head of a branching history of a `root`, its `commits`, `checkpoints` and `attestations` at `at` (5.3), its `result` the head and the tips ranked; one `refused` gives in `control` its `root`, `commits` or `checkpoints` otherwise, as they are taken. |
| `poi-qidigital.json` | `concepts/QIDigital.md`, SPECIFICATION.md sections 4.1, 8.4 and 14.10, examples A14 and A17 of WWCP_POI and `WWCP_POI3/RoamingNetwork/QIDigital`; the frozen run | `vectors`: the QI-Digital documents example A14 published - two digital certificates of conformity, a declaration of conformity, a calibration certificate of the calibration laboratory EM-LAB - each checked as example A14 checks it, against QA (`verify`), against a certificate it names (`certificate`) or covering a meter (`cover`), and the calibration certificate of the PTB as XML example A17 published (`ptbCalibrationCertificate`, concepts/QIDigital.md 3.4), `accepted` or `refused` with its `control`. `bundles`: complete and partial QI-Digital document bundles, JSON-LD `documents` and XML `xmlDocuments`, checked against both `QA` (`network`) and RNO-quorum-attested `ChargingStationProof`s (`stationProof` + `trustAnchor`, `?conformityAssessmentBodyIds=` and `?calibrationLaboratoryIds=`), `accepted` with normalized `result` (`trustSource`, `complianceLevel`, `targetItemType`, `targetItemId`, `validUntil`, `documentIds`, `requiredBodyIds`, `requiredLaboratoryIds`), or `refused` with positive `control` and shared `reason`. |
| `poi-verifier.json` | SPECIFICATION.md sections 13 and 14, `WWCP_POI3/Verifier` of WWCP_POI and WWCP_POI.TS; `runs/chargy-fc513cd`, the fixtures of ChargyWebApp | `vectors`: local trust contexts, compact trust transitions and session, meter and price publication verification (sections 13 and 14), each a `kind` of check with its inputs as documents of the fixtures and what both give of it (`result`, normalized), `accepted`, or `refused` with its `control`, the `reason` both name and what it `changes`. |
| `poi-evtaler.json` | `concepts/EVTaler.md` of WWCP_POI, sections 5 to 9 and open point 3; the EV Taler session of the frozen run | `vectors` (amounts: gross `rates`, `step` rounding up, `session` rounding half away from zero), `payURIs` (`EVTalerPayURI` parsing and merchant verification), `steps` (`EVTalerStep` parsing and canonical round-trip), `signedMeterValues` (`EVTalerSignedMeterValue` parsing and OCMF verification against the station proof), `contractTerms` (`EVTalerContractTerms` verification of step 1 and chained step 2), and `settlements` (`EVTalerSettlement` parsing and ML-DSA-65 verification against steps and OCMF meter values). |
| `poi-tariffs.json` | SPECIFICATION.md section 14.8 (`"wwcp-poi-tariff-calculation/v1"`); the settled EV Taler session of the frozen run | `vectors`: deterministic session cost calculations over effective `ChargingTariff`s, `PriceStatement` element overrides and `ChargingTariffOffer`s (`chargingTariff` or `discount`), with `request` as canonical JSON text: `accepted` with exact BigInt-derived `result` (`lines`, `subtotalExcludingVAT`, `subtotalIncludingVAT`, `minPriceApplied`, `maxPriceApplied`, `totalExcludingVAT`, `totalIncludingVAT`, `totalVAT`), or `refused` with unpatched `control` and shared `reason`. |
| `poi-status.json` | SPECIFICATION.md sections 4.1, 10.1, 12.6 and 14.11 (`statusStatement/v1`, `statusReservation/v1`, `statusStatementProof/v1`) | `statements`: CPO-signed operational status statements and privacy-preserving reservation commitments (`holderCommitment`, `expiresAt`), `accepted` with `result` (`digest`, `usable`, reservation fields) or `refused` with `control` and `reason`. `pointInTime`: active status selection (`verifyStatusStatements`) across EVSE/Station chains, successor superseding and signing-key `notAfter` clamping. `availability`: deterministic AFIR/SLA windowed availability (`verifyStatusAvailability`) with exact BigInt `availabilityBasisPoints`, `upMs`/`downMs`/`unknownMs`, `requireCompleteCoverage`, and witnessed `Checkpoint` + `StatusStatementProof` verification. Each of the three has its refusals, one change of its `control` each. |
| `poi-discovery.json` | SPECIFICATION.md sections 8.8, 10.7, 13.4 and 14.15 (`trustList/v1`, `trustListCuratorAnchor/v1`) | `trustLists`: curator-signed roaming-network trust-anchor and witness discovery lists verified against locally pinned `TrustListCuratorAnchor`s at the time `at` each gives, which a verifier must give (13.4) (1-of-1 and 2-of-3 Ed25519/ES256 quorums, sequence succession, anti-rollback, anti-Sybil organization separation, RNO/witness key separation, public HTTPS URL checks), `accepted` with `result` (`listDigest`, `curatorFingerprint`, `requiredConsensus`, `signedByHolderIndices`, `networkPolicyIds`, `witnessFingerprints`) or `refused` with `control` and `reason`. `reviews`: review-before-trust diffing (`new`, `unchanged`, `updated`, `quorum-downgrade-warning`, `organization-conflict-warning`) and explicit selection materialization (`TrustAnchor`s, checkpoint `TrustedWitness` sets, `WitnessPublicationPolicy`), `accepted` or `refused` with `control` and `reason`. |
| `poi-lifecycle.json` | SPECIFICATION.md sections 8.4, 8.6, 10.6, 11.6, 12.7 and 14.12-14.14 (`proof/v1`, `archiveSegment/v1`, `checkpointEvidenceRecord/v1`, `epochRecovery/v1`) | `absenceProofs`: general proofs of absence over ordinal-sorted `effectiveTree` child arrays (`empty-array`, `complete-array`, `before-first`, `after-last`, `between-adjacent`, `absentAncestor`, attestation- and ETag-anchored). `archiveSegments`: archived `checkpointPriceStatements`/`checkpointStatusStatements` and GDPR Art. 17 redaction (`base.prunedRoamingNetwork` and `commits[i].redacted` stubs proven by checkpoint `commits` Merkle roots, erased statements as `{ digest, redacted }` proven by their own). A case with `redactTargets` and `erasedAt` is redacted first, after which its base must not name a target; `redactedStatements`, where given, is what its `checkpointPriceStatements` and `checkpointStatusStatements` must then be (canonical JSON of both). Both `refused` with `control` and `reason`, or the `reasons` each gives. `evidenceRecords`: stronger-hash (`sha384`/`sha512`) `checkpointEvidenceRecord/v1` verification and `previousRecordDigest` renewal chaining, which signatures count (14.13), with `revocations` (`keyId`, `invalidFrom`: keys the verifier was told are compromised from then on), `targetOperator: false` (the operator makes the trust context, but the verifier is given no target operator) and `acceptedAlgorithms` (the algorithms the verifier counts signatures of; `ML-DSA-65` and `ML-DSA-87` where not given). `epochRecoveries`: witness-anchored emergency `epochRecovery/v1` ceremonies preserving network infrastructure across catastrophic RNO identity-key loss, the anchor checkpoint carrying the quorum of the old operator and the recovery genesis that of `newAnchor`, `anchorVersion`, `recoveryVersion` and the time `at` it is verified at required. `evidenceChains` (`requires: evidenceChain`; `verifyCheckpointEvidenceChain` of WWCP_POI.TS, P9 of its parity decisions 0.8.0, no part of SPECIFICATION.md yet): long-term checkpoint evidence, the trust anchor and operator (JSON texts), the time `at` of the evaluation, the `checkpoints` and the evidence records of the `chain` (JSON texts, in sequence order), one independent `observations` entry per record (`observedAt`, `fullRecordSHA512`: the SHA-512 of the record as given, signatures and all) and the local `policy` (`version`; `hashes` and `signatures`, lifetimes by algorithm, `from`, `until`, `renewBefore` as ISO 8601, creation in [`from`, `until`), preservation strictly before `renewBefore`, `minPublicKeyBytes` per signature algorithm; `recordAlgorithms`, the algorithms counted on records; `witnesses`, `requiredWitnesses`, `revocations`): `accepted` with `result` (`policyVersion`, `evaluatedAt`, and for every checkpoint and record its `hashAlgorithm`, `protectedThrough`, `holders` and `witnesses` in ordinal order, and the `signatures` that verified, in the order of the document, each with `algorithm`, `keyId`, `signedAt`, `publicKeyBytes` and its `result`, `eligible` or the reason code that denied it; records also with `sequence`, `recordDigest`, `observedAt`, `fullRecordSHA512`; times as ISO 8601), or `refused` with `control` and `reason`. `trustedArchiveSegments` (`requires: trustedArchive`; `verifyTrustedArchiveSegment` of WWCP_POI.TS, P10, no part of SPECIFICATION.md yet): an archive segment against the authenticated checkpoints of `evidence` (JSON texts, each verified with the quorum of the operator and the `witnesses` and `requiredWitnesses` given, `revocations` optional), which must form a line covering the base, every commit and every archived statement batch: `accepted` with the `result` of `archiveSegments` plus `priceCoverage` and `statusCoverage` (`supplied`, `parsed`, `integrityVerified`, `authorityVerified`, `missingCheckpointIds`), `uncoveredCommitIds` and `authorities` (`checkpointId`, `signedBy`, `witnessedBy`, names in ordinal order; a checkpoint whose head is the base of a later segment stands here, not among `verifiedCheckpointIds`), or `refused` with `control` and `reason`. |

## The frozen run

`runs/csharp-9634070/` is what one run of the C# examples A1 to A17 of WWCP_POI at commit `9634070` published (public
data only; its console output is `csharp-output.log`), and in `proofs/`, what `proofs/MakeProofs.cs.txt` made of the
same history with the C# implementation, at `at`, built side by side with the libraries the CI of WWCP_POI built it
with (Styx `4d5a165f`, Hermod `60bc12ab`, COSE.NET `cac66df`, DCC.NET `3267aa4`, MetrologicalCBOR.NET `4eeb8cd`,
WWCP_Node `8ab6e7d`, WWCP_Core `0e05393`, Norn `93ee10f`, Urdr `5154f89`). It replaces `csharp-c94c762`, since
`9634070` makes calibration laboratories a party of their own: example A14 adds EM-LAB to QA as a calibration
laboratory (`calibrationLaboratories`) with its accreditation by the DAkkS for energy meters, its keys for
`calibrationCertificates`, and an ES256 key for XML certificates; example A17 publishes the calibration certificate of
the PTB as XML (`published/EM-LAB-DCC-2026-0815.xml`). A commit signature of the run names the signatures of its
change set (`commitSignature/v2`, 5.4) for the first time. `proofs/MakeProofs.cs.txt` names the namespace of COSE,
which moved out of Styx. `csharp-c94c762` had replaced `csharp-039303b`, since example A15 of `c94c762` gives
the EV Taler merchant of DE*GEF its `offersURL`, where an app asks for offers, and DE*GEF and its pool P1 a
`webPaymentURL`, in the change set of revision 10 of epoch 2; the same files, the head of epoch 2 stays revision 11,
WWCP_POI3 is the one of `039303b`. `proofs/MakeProofs.cs.txt` reads the arrays of the run as written since: a
timestamp ending in a zero, `.560Z`, `JArray.Parse` read as a date and wrote again as `.56Z`, which POI refuses.
`csharp-039303b` had replaced `csharp-c1b641b` with the same documents, file for
file, made by the WWCP_POI whose key statements pass over a signature by a key they do not name (`5219653`) and whose
example A1 tries what it took if GammaOrg left again, QA staying at revision 2 with its three holders; Hermod
`c46c8045` and Styx `ff807a46`, as the RoamingHubCLI `233c482` pins them. `csharp-c1b641b` had replaced
`csharp-76d3653`, since example A1 of `c1b641b` begins
with AlphaOrg alone, the only holder of the identity and signing keys of OCC (revision 0, `QA-genesis.json`, checked
against `QA-trustAnchor-revision0.txt`), BetaOrg joins in revision 1 (two of two) and GammaOrg in revision 2 (two of
three), each with the version, its commit and its trust anchor (`QA-revision{0,1,2}.json`, `-commit.json`,
`QA-trustAnchor-revision{0,1,2}.txt`): every revision of epoch 1 is two later - the checkpoints 0 to 6 at the
revisions 9, 11, 12, 14, 15, 16 and 18, the proofs `QA-proof-revision-6`, `-10` and `-12` -, epoch 2 as before, its
head revision 11. QA names the `urls` of its copies, three, which its trust anchors give, and
`QA-keyStatements.json` its key statements one after the other, the oldest first. `csharp-76d3653` had replaced
`csharp-c4c3c5a`, since `76d3653` refuses a charging
pool naming the payment option `EVTaler` without the authentication mode `SecureDynamicQRCode` (decision D8): Jena
Paradies, revision 11 of epoch 2, names both now, `{ "type": "SecureDynamicQRCode", "channels": [ "Display" ] }`; the
head of epoch 2 stays revision 11. `csharp-c4c3c5a` had replaced `csharp-045e180`, since example A16 charges a session
of DE*GEF*E1*1 by EV Taler in two steps (`driver/evidence-DE_GEF_E1_1-evTaler.json`: its station proof, no
checkpoints, and a price statement, whose digest `poi-history.json` calculates); the head of epoch 2 stays revision
11. `csharp-045e180` had replaced `csharp-33447ac`, since `045e180` identifies a
transparency software release under its manufacturer and a certificate under the body issuing it
(`GraphDefined:chargy-1.5.0`, `PTB:2026-0017`, `PTB:2026-0042`; POI3-ISSUES.md S36), which a version of
`csharp-33447ac` is refused for, and example A15 gives DE*GEF its EV Taler merchant
(`published/QA-DE-GEF-E1-1-evTaler-proof.json`): the head of epoch 2 is revision 11, which
`proofs/QA-epoch-2-commits-to-head.json` goes on to - `QA.json` and `QA-commit.json` stay revision 8, the head
examples A13 and A14 left. `csharp-33447ac` had replaced `csharp-987fa26`, since example A14 publishes the
QI-Digital documents of a meter (`published/EM-LAB-DCC-2026-0815.json`, `PTB-DE-26-M-PTB-0108.json`,
`PTB-DE-26-QS-PTB-0042.json`, `SAALE-DoC-SM-3-2026-01.json`) and adds the calibration laboratory EM-LAB to QA, so that
the head was revision 8 of epoch 2; `csharp-987fa26` had replaced `csharp-80e4ccc`, since `987fa26` gave models,
stations, meters and certificates hardware revisions and firmware versions, and certificates for station and meter
models with their components (docs/csharp-review.md, 16 and 17). WWCP_POI.TS keeps a vendored copy of it, of
`runs/chargy-fc513cd` and of the `poi-*.json` for its own suite (`tests/conformance.test.ts`); `VendoredCopiesTests` of the C# harness fails when a copy drifts. Every
run of the examples makes new keys, so every digest of another run differs: this run is frozen, not regenerated.

`poi-history.json` names `at`, a point in time at which its key statements, keys and the attestations of its station
proofs are valid. A document is named by `file` (relative to the run) and `pointer`, a JSON pointer (RFC 6901) into
it, `""` for the whole file.

## The fixtures of ChargyWebApp

`runs/chargy-fc513cd/` holds what ChargyWebApp at commit `fc513cd` has in `tests/fixtures/POISession`, `POIHistory`,
`POIPrices`, `POIPublication` and `POITrustTransitions`, byte for byte: the documents of the verifier extensions of
WWCP_POI.TS 0.2.0, which WWCP_POI3 has since WWCP_POI `89d2e02` (`WWCP_POI3/Verifier`) - the key of the meter of an
EVSE, historical meter evidence, prices bound to a session, receipts of witnesses, trust transitions, the keys a CPO
signs its documents with (`SPECIFICATION.md`, sections 13 and 14). The generators of ChargyWebApp
(`build-tools/generatePOI*.mjs`) made them with WWCP_POI.TS itself, with keys of public seeds (Ed25519 41 to 44 and
others, ML-DSA-65) and the published P-256 test key of a meter, whose ECDSA signatures differ every time: the fixtures
are frozen, not regenerated. Each directory keeps its `README.md`, which says what each counterexample is, and its
`provenance.json`, with the hashes of its files.

Seven of them are the vector files WWCP_POI.TS 0.2.0 (`tests/vectors`) and WWCP_POI3 (`WWCP_POI3_Tests/Vectors/TS`)
share, byte for byte: `history-session.json` is `POIHistory/archived-session.chargy`, `history-witnesses.json`
`POIHistory/trusted-witnesses.json`, `session-price-ed.json`, `-pqc.json` and `-decimal.json` are
`POIPrices/session-with-price.chargy`, `pqc-price.chargy` and `decimal-price.chargy`, `price-publication.json` is
`POIPublication/vectors.json`, `trust-transitions.json` was `POITrustTransitions/vectors.json`, whose policy transition is refused, its next operator
giving its certificates out of their order (D112): WWCP_POI3 has `chargy/POIPrices/trust-transition-shared.json` for it
since WWCP_POI `1083bac`, WWCP_POI.TS once it refuses it as well. Their `meter-session.json`
is of an older run of ChargyWebApp (`97da24d`), not of this one.

## The documents the generator makes (`chargy/`)

`chargy/` holds documents of the verifier extensions the generator makes itself (its section 9a), GENERATED like the
vector files and drift guarded by `--check`, never frozen: deterministic, they are the same bytes every time.
`chargy/POIPrices/` are the cases of `POIPrices` of ChargyWebApp, made as its `build-tools/generatePOIPriceExample.mjs`
made them, of the same public seeds, on `POIHistory/archived-session.chargy` of the run - but the readings of the meter
are signed by an ES256 key of a seed of the generator (RFC 6979), not by the published test key, and two counterexamples
show what their README says: `foreign-tariff.chargy` a tariff of the pattern `{operatorId}*T{suffix}` none of the
references of the EVSE names (`DE*POI*T2`), `conditional-price.chargy` an element restricted by `maxEnergy`. Each case is
anchored first: made with the readings of its fixture, it is that fixture, as canonical JSON. `pqc-price.chargy` is not
made here (node:crypto signs ML-DSA-65 with randomness). Each set has its `README.md` and `provenance.json`, written by
the generator. ChargyWebApp may vendor them, as WWCP_POI.TS does (`--mirror`).

Before anything is taken of them, the generator checks with `node:crypto` alone what they claim (its section 9): the
hashes of their provenance and that the shared copies are the same bytes; every signature over its input - key
statements, certificates, attestations, checkpoints of the operator and of witnesses, price statements in Ed25519 and
ML-DSA-65, agreements, receipts, both sides of a trust transition -; the OCMF readings with the key of their container;
the identifications of checkpoints and commits, the root of every proof of a station, the inclusion of a commit and of
a price statement in a checkpoint, the identification of a meter key, the digest of the start document an agreement
binds, the statement, its SHA-256 and the tariff a receipt binds, the policy identity and the key statement a trust
transition continues. What does not hold is exactly what the READMEs name broken; anything else stops the generator.

A vector of `poi-verifier.json` names a `kind`, the check, and its inputs; a document is `file` (relative to the run)
and `pointer`, read on into a string, which is a JSON document of its own (a fixture keeps signed decimals so); a
document the generator makes names its directory as well, `documents` (`"chargy"`: `file` relative to `chargy/`). `trust`
is the local trust a verification starts from: the QR code of a trust anchor (`anchor`), a key statement
(`keyStatement`), every identity key of the anchor trusted, at `at`, as a context of now (`current`) or of a key
statement saved before (`historical`); `clock`, where given, is the time of the operation a historical context is
bounded to, from `at` for 60 s (`at` where not given). `result` is what both implementations give, normalized - identifications, the
words of the verdicts, counts:

| `kind` | Check | `result` |
|---|---|---|
| `meterKey` | the key of the meter of an EVSE a station proof gives (`proof`, `request`: EVSE, serial number, key format, a key by its identification; of its X.509 `certificateChain`, `trustedCertificates`, `requireCertificateChain` and `acceptedCertificateAlgorithms`: the algorithms of the keys that may sign its certificates, those of 14.1 where not given) | the station, meter and serial number, `keyId`, `keyIdScheme`, `canonicalKeyId` (the COSE thumbprint), `association` |
| `meterKeyValidity` | the same check | the `certificateTrust` of the binding and the validity of the certificates of its key, `certificateNotBefore` and `certificateNotAfter` (ISO 8601, `null` without certificates) |
| `historicalMeterEvidence` | the keys of a meter at the signed times of its readings (`evidence`, `request` with `measurementTimes`, `policy`: trusted witnesses of checkpoints, how many required, whether a publication is, and the keys compromised, `revocations` of `keyId` and `invalidFrom`) | `bindings` (meter, key, association), the `publications` of each version, `independentTime` |
| `sessionPrice` | a price bound to a session (`evidence`, `request`: EVSE, serial number, `chargingStarted`, the SHA-256 of the start document; `policy`: optional `publicationPolicy` of witnesses and optional `consentPolicy` of caller-pinned consent) | the verdicts `signatures`, `agreement`, `applicability`, `publication`, `publicationBeforeStart`, `customerConsent`, `witnessedBy`, the `selected` statement (digest, algorithm, energy price as written), the `organizations` that witnessed it, `requiredPublicationIncomplete`: whether "Required price publication evidence is incomplete" is among the diagnostics (`requirePublication` of the `policy`) |
| `trustTransition` | a transition (`transition`) of the operator `operator`, accepted at `acceptedAt` as `sequence`, from `sequence` 1 on following the one of the digest `previous` | `requiredConsensus`, how many holders signed of the old and of the next quorum, the policy identity of the next anchor, the epoch |
| `chargingDocumentKeys` | the keys a CPO signs its documents with, of a station proof (`request`: EVSE, operator, `at`) | the station, the keys (identification, algorithm) |
| `publicationReceipt` | a receipt of a witness read alone (`receipt`) | its `digest`, which the generator calculates as well |
| `customerConsentReceipt` | a customer consent receipt read alone (`receipt`, section 14.9) | its `digest`, `ephemeralKeyId`, `role` and `signer` |
| `customerConsentVerification` | standalone verification of a customer consent receipt (`trust`, `proof`, `receipt`, optional `tariff`, `priceStatement`, `offer` and `provider`, `request`, which may give `excludedKeyMaterial`, the thumbprints of further keys a customer can not sign with, optional `policy.consentPolicy` and `policy.revocations`, section 14.9; `diagnosis`, where it names one, is what the detail says) | `status`, `customerIdentity`, `driverOrigin`, `role`, `signer`, `ephemeralKeyThumbprint`, `receiptDigest` |
| `trustPolicyId`, `keyStatementDigest`, `offerHashes` | calculated alone: the policy identity of a trust anchor, the digest of a key statement, what a receipt binds of a statement and a tariff | the value, which the generator calculates as well |

A `refused` vector has no `result`. Its `control` is the same check, of what the refusal is about given otherwise -
the document the counterexample changes, the request or policy as the accepted case has it -, which both take first;
`reason` is what both name, where they word it alike (WWCP_POI3 ends it with "!"), else `reasons` (see [Common
fields](#common-fields)). `changes` are the JSON pointers in
which the case differs from its control, all of them; where a document of the run is another one (a `file` or
`pointer` among the changes), `documentChanges` are prefixes covering every pointer in which that document differs,
each of one at least - the serial number of a meter and the attestations signed again over it, say. The generator
calculates both and stops where a vector claims otherwise, so a refusal cannot be of something its control already has.

## Common fields

- `id`: stable, never reused. `description`: what the vector shows.
- `source` / `basis`: where the specification (or Styx, an RFC) says so. `(proposed)` marks a rule the specification does
  not state yet, taken from a review finding.
- `knownDeviations`: implementations known to do otherwise, by name - `wwcp-poi3` (C#), `wwcp-poi.ts` (TypeScript).
  The harness of a named implementation holds it to its deviation (the opposite outcome: taken where the vector refuses,
  refused where it takes, another result than its `result`), so that a fix turns it red; `deviation` links the analysis
  in `docs/implementation-deviations.md`.
- `reason` / `reasons`: why a `refused` vector is refused, as the implementations word it - every refusal names one of
  the two, never both (the generator refuses to write a vector without). `reason` is a text both give: a whole
  sentence where both say the same, else the part both say alike. `reasons`, where they word it otherwise, gives the
  text of each implementation by its name, `wwcp-poi3` and `wwcp-poi.ts`. A harness takes the text of its own
  implementation from `reasons`, else `reason`, and expects it in the message of the refusal as written: ordinal, case
  and all. The differences are listed in `docs/implementation-deviations.md`, O6.
- `diagnosis` / `diagnoses`: of an accepted `sessionPrice` vector whose price does not hold, or only in part, what the diagnostics beside its
  verdicts say, as `reason` / `reasons` of a refusal: a price is judged, not refused, and many causes give one verdict. Optional; a harness may
  pass over it, and does of a vector it deviates in (`knownDeviations`).
- `notApplicable`: implementations the vector does not apply to; their harness skips it.
- `requires`: capabilities an implementation needs to run the vector: `signing` (the C# implementation signs,
  the TypeScript port only verifies), `evidenceChain` and `trustedArchive` (long-term checkpoint evidence chains and
  trusted archive segments of `poi-lifecycle.json`, which both verify, WWCP_POI3 since WWCP_POI `aa474ac`), and
  `ptbCalibrationCertificate`. A harness skips a vector requiring a capability it lacks, and fails on a capability it does not know: the vector files are then newer
  than the harness.

## Reading the documents

Everything that is hashed is read as SPECIFICATION.md section 1 requires: numbers with a fraction as decimals,
keeping their scale; strings as strings, never as points in time; an object naming a property twice refused. The
documents of `poi-trust.json` and the inputs of `poi-canonical-json.json` and `poi-specification.json` are JSON
**text** for that reason. The `value` of a patch is small JSON - integers, strings, a decimal like `0.01`, and objects
and arrays of them - that every reader takes exactly.

## Refusals and their kinds

A vector of `poi-refusals.json` names a `kind`, what is checked:

| `kind` | Check | Also given |
|---|---|---|
| `commit` | the commit is read: its `@id` the digest of its content, ETags in hex | |
| `checkpoint` | the checkpoint is read: its `@id` the digest of its content | |
| `version` | the roaming network is read as WWCP_POI3 reads it: the `eTags` it lists are those of its content, every entity and value as it reads them, as the content holds them, the references among them, no identification twice that is unique within the roaming network, no two offers of an operator overlapping (9.4), the time zone of a charging pool or template one of a region of the IANA time zone database the reader knows (9.4), the public keys of energy meters as BouncyCastle makes them | |
| `checkpointProof` | the commit proof verifies against the checkpoint | `checkpoint` |
| `stationProof` | the station proof verifies against the trust anchor at `at` | `trustAnchor` (a file of the run), `at` |
| `priceStatement` | the price statement verifies with the signing keys of its charging station operator | `keysFrom` (the version) |
| `entityPriceStatement` | the price statement is taken against the roaming network as it names its entity (12.1), by the route each implementation has: a history started from `snapshot` takes it at `at` (a server), a client takes it with the proof of its station `stationProof`, verified against `trustAnchor` at `at` | `snapshot`, `stationProof`, `trustAnchor`, `at` |
| `checkpointPriceStatements` | the price statements `priceStatements` are those the checkpoint names, no two of one entity, in any spelling, and sequence that differ (12.3): taken along with it by a history started from `snapshot` of its commit, its signatures unchecked, or checked against it | `priceStatements` (with its own `patch`), `snapshot` |
| `trustAnchor` | the text of a QR code is read | `text` |

`document` gives the document: `file`, `pointer`, and `patch`, a JSON patch (RFC 6902; `add`, `replace`, `remove`). A
harness checks the unpatched document first, the control, so that a refusal is the patch's doing; of a
`checkpointPriceStatements`, the checkpoint and its `priceStatements` as published. `reason` (or `reasons`)
is a text the refusal names, as both implementations word it: a harness checks that it does, so that the vector is
refused for what it is about.

## Histories the generator signs

The keys of the frozen run are random and private: nothing of it can be changed and signed anew. `poi-histories.json`
holds histories `tools/generate-test-vectors.mjs` makes itself (its section 7), of the roaming network `rn1` and its
operator `DE*RNO` with the quorum of SPECIFICATION.md section 6, and of parties with keys of seeds of their own:
Ed25519 and Ed448 sign deterministically, ES256 with the nonces of RFC 6979, so regenerating changes no byte. What the
generator calculates of them - deterministic CBOR, the effective tree, identifications, signature inputs, ES256 - it
first calculates of the frozen run and of RFC 6979, against what is written there, and refuses to write on a mismatch.

- `histories`: `id`, `description`, and `documents`, JSON text by name: `genesis`, a snapshot (`{commit, roamingNetwork}`)
  of revision 0, then commits and checkpoints, to be read as POI reads JSON.
- `replays`: `history` names the history, `steps` its documents, as the replay of `poi-history.json` names files of the
  run: `fromSnapshot`, `append`, `takeCheckpoint` with `document` (and `priceStatements`, the document of the price
  statements the checkpoint names, given along with it as `GET …/checkpoints/{checkpointId}/priceStatements` gives
  them, checked against it, 12.3; `statusStatements` likewise, the status statements it names, 12.6), `startNextEpoch` with the `genesisCommitId` every
  implementation makes of the final checkpoint, `expectHead`. Commit and checkpoint signatures are taken unchecked
  (`commitAndCheckpointSignatures`); the signatures of change sets are their owners' and checked, and the algorithms of
  every signature are checked against the profiles of the epoch. `requiredSignatureRoles`, where given, are the roles
  every commit of the replay must be signed in, by a key the version it leads to lets sign in it (SPECIFICATION.md 5.4,
  POI3-ISSUES.md S24): `RequiredSignatureRoles` of `TryAppend` of WWCP_POI3, `requiredSignatureRoles` of the options of
  a history of WWCP_POI.TS - a harness ignoring it takes what such a replay refuses.
- `expected`: `accepted` takes every step. `refused` takes every step but the last, which it refuses; and takes
  `control` in place of the last one, a document of the history refused but for what the replay is about, so that the
  refusal is that document's doing; or, an object, the fields of the last step it gives otherwise (`{document,
  priceStatements}`, `{document, statusStatements}`). `reason` (or `reasons`) is a text the refusal names: as both implementations word
  it, or, of a replay one implementation does not apply to (`notApplicable`), as the one it applies to words it.
- `anchoredSnapshots`: a server or client starting a history from another server (SPECIFICATION.md 10.5, Anchored).
  `document` names a snapshot among the documents of `history`: of the head (`snapshot: "head"`, `{commit,
  roamingNetwork, attestations?}`), taken only when the attestations it carries attest its head as a proof of its root
  is verified (8.4 to 8.6), or of a checkpoint (`"checkpoint"`, `{commit, roamingNetwork, checkpoint}`), taken only when
  the checkpoint is signed in the role `roamingNetworkOperator` as the trust anchor and the key statement of its version
  require. `trustAnchor` is JSON text, `at` the time the keys and attestations must be valid at. The other signatures of
  commits and checkpoints are taken unchecked (`commitAndCheckpointSignatures`). `expected` is `accepted` or `refused`;
  a refusal has a `control`, `{document, trustAnchor, at}` with what the vector is about given otherwise, which is
  taken, and `reason` as of a replay.

`poi-evtaler.json` (a concept of WWCP_POI, `concepts/EVTaler.md`, no part of SPECIFICATION.md):

- `currency`, an ISO 4217 code, and `tariff`, a charging tariff with the `elements` that price it, as JSON text read as
  POI reads JSON: the text of its numbers matters. Every number is calculated exactly, by the generator with fractions
  of integers.
- `check: "rates"`: the gross rates of the simple profile - one element without restrictions, of `ENERGY`, `TIME` and
  `FLAT` components each at most once, no minimum or maximum price. `priced` with `rates`, decimals as texts without
  trailing zeros, each where the tariff has it: `energyPerKWh` billed by `energyStepWh`, `timePerHour` billed by
  `timeStepSeconds`, `flatFee`; or `notPriced` with the `reason` both implementations name.
- `check: "step"`: what a step covering `covers` (`from`, `to`, decimals as texts, and `unit`, `kWh` or `min`) costs:
  its quantity at the gross price of its dimension, minutes at the sixtieth of the price of an hour, rounded UP to the
  minor unit of the currency - `price`, with the digits of the minor unit (none for `JPY`, three for `BHD`, four for
  `CLF`). `notPriced` with its `reason` where the tariff does not price the unit, or what is calculated is
  no decimal any more.
- `check: "session"`: the price of a session of `energy` kWh (a decimal as a text) in `durationMs` milliseconds: the
  flat fee, the energy and the time each billed in whole step sizes, the sum rounded to the NEAREST minor unit, half
  away from zero - `price`. `notPriced` with its `reason` where what is calculated is no decimal any more.
- `payURIs`: `taler://pay/...` URIs parsed by `EVTalerPayURI` (case-insensitive scheme and host, optional prefix path,
  session, claim token, fragment; `taler+http://` and malformed URIs refused) and optionally verified against
  `merchantBaseURL` (host case-insensitive, path case-sensitive).
- `steps`: `extra.wwcp` documents of `EVTalerStep` (step 1 and step 2 of the frozen run patched), accepted with their
  expected `canonical` JSON round-trip, or refused with `reason` (including non-canonical 22-character base64url
  `sessionId` unused bits).
- `signedMeterValues`: `EVTalerSignedMeterValue` objects (the OCMF start and end meter values of
  `driver/evidence-DE_GEF_E1_1-evTaler.json` patched), verified against the station proof (`trustAnchor`, `at`,
  `evseId`) with an OCMF P-256 verifier; accepted with `verified` (`keyId`, `signedBy`, `meterSerialNumber`,
  `timestamp`, `energy`), or refused with `reason`.
- `contractTerms`: `EVTalerContractTerms` documents of step 1 and chained step 2 (patched), verified against the station
  proof, price statements, optional previous step (`stepIndex`), OCMF verifier, and optional `payURI`; accepted with
  `verified` (`orderId`, `currency`, `amount`, `amountCheck`, `stepPrice`, optional `flatFee`, `reserve`,
  `startEnergy`), or refused with `reason` or `reasons`.
- `settlements`: `EVTalerSettlement` documents (the ML-DSA-65 signed settlement of the run patched), verified against
  the station proof, `stepCount` verified steps, and OCMF verifier; accepted with `verified` (`energy`, `computedPrice`,
  `priceCheck`, `paid`, `refunded`, `startEnergy`, `endEnergy`), or refused with `reason` or `reasons`.

`poi-qidigital.json` (a proof of concept of WWCP_POI3, no part of SPECIFICATION.md; example A14 says what is checked):

- `kind`: `certificateOfConformity`, `declarationOfConformity` or `calibrationCertificate`; `document` a document of the
  run with a JSON patch (`{file, pointer, patch}`), or JSON text (`{text}`) where the text of a number matters, read as POI
  reads JSON. A refusal while reading it is a refusal. Or `ptbCalibrationCertificate`, the calibration certificate of the
  PTB as XML (concepts/QIDigital.md 3.4; `requires: ["ptbCalibrationCertificate"]`): `document` the file of the run as it
  is (`{file}`, `published/EM-LAB-DCC-2026-0815.xml` of example A17), or a text (`{text}`), read as it is given - its
  digest is the one of its bytes; checked by `verify` alone, reading it, then against `network` at `at`, in the order of
  3.4, whose sentences are the `reason`s.
- `check`: `verify` the document against the roaming network `network` (QA of the run, patched; a patched one leaves out
  its `eTags`) at `at`: its issuer, signing key, validity and what it names; `certificate` the declaration against the
  certificate of conformity `certificate` (no signature is looked at, the certificate's own check tells whether it is
  valid); `cover` the certificate of conformity covering the energy meter of the EVSE `evseId` of
  `chargingStationOperatorId`, as `network` names it at runtime. These other inputs must read: if one does not, the
  harness fails.
- The keys of the run are private: what needs a valid signature over other content, a patched QA gives instead. The
  one document signed anew, a calibration certificate of the charging station `DE*GEF*S2` (`qid-calibration-station*`),
  is the one of the run patched, signed by the generator with an Ed25519 key of a seed of its own for calibration
  certificates, which QA patched gives EM-LAB, accredited for charging stations as well. `expected` is `accepted` or `refused`; a refusal has a `control`, the same check of the
  documents of the run against QA as published at `at` - of the certificate of the station, against QA with its key and
  the station of its serial number -, which is taken, and `reason` as of a replay. The generator verifies the signature
  of each document over its input as WWCP_POI3 writes it (its context, content and signature without the value,
  canonical JSON) before it writes a vector.
- EM-LAB is a calibration laboratory of QA (`calibrationLaboratories`, SPECIFICATION.md 4.1), accredited by the DAkkS
  for energy meters: a calibration certificate is signed by a key of it for `calibrationCertificates`, and its code is
  the number of an accreditation for its item valid when it was signed (`qid-calibration-accreditation-*`); a
  certificate naming no code counts as accredited where its laboratory names such an accreditation, else only where
  the bundle's `policy` says `requireAccreditedCalibration: false`.
- The XML certificate of example A17 is signed by DCC.NET, one enveloped signature, Exclusive XML Canonicalization; the
  generator canonicalizes it with `tools/lib/xml.mjs` and verifies its signature with `node:crypto` first. Where a
  vector needs a valid signature over other content, it signs anew as DCC.NET writes a signature (`ptb-calibration-
  signed-anew-*`, `-dual`: ES256 after RFC 6979, RSA as `DEREncodedKeyValue` and as `RSAKeyValue`, ML-DSA-65, and two
  signatures of XPath Filter 2.0), with keys of seeds of its own QA patched gives EM-LAB; an ML-DSA signature the files
  hold already is taken again.

## Adding vectors

Add them to the generator, with a fresh `id`, run it, and make sure both harnesses run them (or mark `requires` /
`notApplicable` deliberately). A vector enters only when at least two implementations agree on it - the generator's
anchors and one harness, at the least - or carries the `knownDeviations` of the one that does not. A change of what a
vector file holds touches three harnesses: the C# one and the TypeScript one of this repository, and
`tests/conformance.ts` with `tests/conformance.test.ts` of WWCP_POI.TS, which vendors the files.
