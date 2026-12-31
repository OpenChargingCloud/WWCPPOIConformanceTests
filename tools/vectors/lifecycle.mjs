/*
 * Copyright (c) 2014-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of WWCPPOIConformanceTests <https://github.com/OpenChargingCloud/WWCPPOIConformanceTests>
 *
 * Licensed under the Affero GPL license, Version 3.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.gnu.org/licenses/agpl.html
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

import { createHash } from 'node:crypto';

import { CSHARP, SPEC, TYPESCRIPT, deviation, fail, without } from '../lib/config.mjs';
import { sha256, sha512, utf8 } from '../lib/crypto.mjs';
import {
    CHILD_PARENTS,
    canonical,
    childArrays,
    copyOf,
    eTagsOf,
    effectiveTreeOf,
    hashOf,
    mth,
    parseRaw,
    skeletonOf,
} from '../lib/encoding.mjs';
import { ids, quoted, vectorFile } from '../lib/io.mjs';
import { epochRecoveryControl, evidenceChainControl, evidenceRecordControl, trustedArchiveSegmentControl } from '../lib/lifecycle-control.mjs';
import { absenceRefusals } from './absence-refusals.mjs';
import { archiveRefusals } from './archive-refusals.mjs';
import { evidenceRefusals } from './evidence-refusals.mjs';
import { recoveryRefusals } from './recovery-refusals.mjs';
import { changeSetIdOf, checkAgainstControl, commitIdOf, commitSignatureInput, keyOf, policyIdOf, seedOf } from '../lib/poi.mjs';


// =====================================================================================================================
//  14. Lifecycle retention: absence proofs, GDPR archive redaction, PQ evidence records & epoch recovery (WP 4.2)
// =====================================================================================================================
//
// Every effectiveTree digest, RFC 9162 audit path, commit/checkpoint identification, archived statement Merkle root,
// sha384/sha512 checkpoint evidence record digest, renewal chain link, and witness-anchored epoch recovery signature
// below is derived from first principles with node:crypto + tools/lib/encoding.mjs alone.

const ROAMING_NETWORK_CONTEXT           = 'https://open.charging.cloud/contexts/wwcp/roamingNetwork/v1';
const TRUST_ANCHOR_CONTEXT              = 'https://open.charging.cloud/contexts/wwcp/roamingNetwork/trustAnchor/v2';
const KEY_STATEMENT_CONTEXT             = 'https://open.charging.cloud/contexts/wwcp/roamingNetwork/keyStatement/v3';
const SIGNING_KEY_CERTIFICATE_CONTEXT   = 'https://open.charging.cloud/contexts/wwcp/roamingNetwork/signingKeyCertificate/v2';
const PROOF_CONTEXT                     = 'https://open.charging.cloud/contexts/wwcp/roamingNetwork/proof/v1';
const ATTESTATION_CONTEXT               = 'https://open.charging.cloud/contexts/wwcp/roamingNetwork/attestation/v1';
const COMMIT_CONTEXT                    = 'https://open.charging.cloud/contexts/wwcp/roamingNetwork/commit/v3';
const CHANGE_SET_CONTEXT                = 'https://open.charging.cloud/contexts/wwcp/roamingNetwork/changeSet/v3';
const CHECKPOINT_CONTEXT                = 'https://open.charging.cloud/contexts/wwcp/roamingNetwork/checkpoint/v1';
const CHECKPOINT_SIGNATURE_CONTEXT      = 'https://open.charging.cloud/contexts/wwcp/roamingNetwork/checkpointSignature/v1';
const ARCHIVE_SEGMENT_CONTEXT           = 'https://open.charging.cloud/contexts/wwcp/roamingNetwork/archiveSegment/v1';
const ARCHIVE_SEGMENT_INFO_CONTEXT      = 'https://open.charging.cloud/contexts/wwcp/roamingNetwork/archiveSegmentInfo/v1';
const PRICE_STATEMENT_CONTEXT           = 'https://open.charging.cloud/contexts/wwcp/roamingNetwork/priceStatement/v1';
const STATUS_STATEMENT_CONTEXT          = 'https://open.charging.cloud/contexts/wwcp/roamingNetwork/statusStatement/v1';
const EVIDENCE_RECORD_CONTEXT           = 'https://open.charging.cloud/contexts/wwcp/roamingNetwork/checkpointEvidenceRecord/v1';
const EVIDENCE_SIGNATURE_CONTEXT        = 'https://open.charging.cloud/contexts/wwcp/roamingNetwork/checkpointEvidenceRecordSignature/v1';
const EPOCH_RECOVERY_CONTEXT            = 'https://open.charging.cloud/contexts/wwcp/roamingNetwork/epochRecovery/v1';

const ordinal = (a, b) => a < b ? -1 : a > b ? 1 : 0;
const sha384  = (bytes) => createHash('sha384').update(bytes).digest('hex');

function auditPathOf(hashFn, leafBytes, index) {
    if (leafBytes.length === 1)
        return [];
    let k = 1;
    while (k * 2 < leafBytes.length)
        k *= 2;
    return index < k
        ? [ ...auditPathOf(hashFn, leafBytes.slice(0, k), index),     mth(hashFn, leafBytes.slice(k)).toString('hex') ]
        : [ ...auditPathOf(hashFn, leafBytes.slice(k),    index - k), mth(hashFn, leafBytes.slice(0, k)).toString('hex') ];
}

function partialArrayOf(hashFn, fullChildren, arrayName, leafEntries) {
    const childParent = CHILD_PARENTS[arrayName];
    const leafBytes   = fullChildren.map(child => utf8(canonical(skeletonOf(child, childParent, hashFn))));
    const sorted      = [ ...leafEntries ].sort((a, b) => a.index - b.index);
    return {
        '@size':   leafBytes.length,
        '@leaves': sorted.map(l => ({
            '@index':     l.index,
            '@auditPath': auditPathOf(hashFn, leafBytes, l.index),
            '@entity':    l.entity,
        })),
    };
}

function embeddedKey(k) {
    return without(k.json, '@context');
}

function signKeyStatement(rnId, rnoId, identityKeys, minConsensus, signedAt, validUntil, signerKeys) {
    const orderedKeys = [ ...identityKeys ].sort((a, b) => ordinal(a.id, b.id));
    const content = {
        '@context':               KEY_STATEMENT_CONTEXT,
        roamingNetworkId:         rnId,
        roamingNetworkOperatorId: rnoId,
        identityKeys:             orderedKeys.map(embeddedKey),
        minConsensus,
        signedAt,
        validUntil,
    };
    const signatures = signerKeys.map(s => ({
        algorithm: s.algorithm,
        keyId:     s.id,
        value:     s.sign(canonical({ ...content, algorithm: s.algorithm, keyId: s.id })),
    }));
    return { ...without(content, '@context'), signatures };
}

function signSigningKeyCert(rnoId, signingKey, signedAt, identitySigner) {
    const content = {
        '@context':               SIGNING_KEY_CERTIFICATE_CONTEXT,
        roamingNetworkOperatorId: rnoId,
        signingKey:               embeddedKey(signingKey),
        signedAt,
        algorithm:                identitySigner.algorithm,
        keyId:                    identitySigner.id,
    };
    return {
        ...without(content, '@context'),
        value: identitySigner.sign(canonical(content)),
    };
}


export function lifecycleVectors() {

    quoted(SPEC, '### 14.12 General proofs of absence', 'section 14.12 of SPECIFICATION.md');
    quoted(SPEC, '### 14.13 Post-quantum checkpoint evidence records', 'section 14.13 of SPECIFICATION.md');
    quoted(SPEC, '### 14.14 Emergency epoch recovery', 'section 14.14 of SPECIFICATION.md');
    quoted(SPEC, EVIDENCE_RECORD_CONTEXT, 'checkpointEvidenceRecord/v1 context in SPECIFICATION.md');
    quoted(SPEC, EPOCH_RECOVERY_CONTEXT, 'epochRecovery/v1 context in SPECIFICATION.md');
    quoted('libs/WWCP_POI/WWCP_POI3/Verifier/VerifiedAbsenceProof.cs', 'public sealed record VerifiedAbsenceProof', 'VerifiedAbsenceProof in WWCP_POI3');
    quoted('libs/WWCP_POI/WWCP_POI3/Verifier/ArchiveRedaction.cs', 'public static class ArchiveSegmentRedactor', 'ArchiveSegmentRedactor in WWCP_POI3');
    quoted('libs/WWCP_POI/WWCP_POI3/Verifier/CheckpointEvidenceRecord.cs', 'public sealed class CheckpointEvidenceRecord', 'CheckpointEvidenceRecord in WWCP_POI3');
    quoted('libs/WWCP_POI/WWCP_POI3/Verifier/EpochRecovery.cs', 'public sealed class EpochRecovery', 'EpochRecovery in WWCP_POI3');
    quoted('libs/WWCP_POI.TS/src/verifier/absenceProof.ts', 'export function verifyAbsenceProof(', 'verifyAbsenceProof in WWCP_POI.TS');
    quoted('libs/WWCP_POI.TS/src/verifier/archiveRedaction.ts', 'export function verifyArchiveSegment(', 'verifyArchiveSegment in WWCP_POI.TS');
    quoted('libs/WWCP_POI.TS/src/verifier/checkpointEvidenceRecord.ts', 'export function verifyCheckpointEvidenceRecord(', 'verifyCheckpointEvidenceRecord in WWCP_POI.TS');
    quoted('libs/WWCP_POI.TS/src/verifier/epochRecovery.ts', 'export function verifyEpochRecovery(', 'verifyEpochRecovery in WWCP_POI.TS');
    quoted('libs/WWCP_POI.TS/src/verifier/longTermEvidence.ts', 'export function verifyCheckpointEvidenceChain(', 'verifyCheckpointEvidenceChain in WWCP_POI.TS');
    quoted('libs/WWCP_POI.TS/src/verifier/archiveRedaction.ts', 'export function verifyTrustedArchiveSegment(', 'verifyTrustedArchiveSegment in WWCP_POI.TS');

    const BASIS_ABSENCE  = `${SPEC}, 8.4, 8.8 p. 5 & 14.12; WWCP_POI3 VerifiedAbsenceProof; WWCP_POI.TS verifyAbsenceProof`;
    const BASIS_ARCHIVE  = `${SPEC}, 10.6, 10.7 p. 1 & 12.7 p. 1; WWCP_POI3 ArchiveSegmentRedactor; WWCP_POI.TS redactArchiveSegment & verifyArchiveSegment`;
    const BASIS_EVIDENCE = `${SPEC}, 11.6 p. 1 & 14.13; WWCP_POI3 CheckpointEvidenceRecord; WWCP_POI.TS verifyCheckpointEvidenceRecord`;
    const BASIS_RECOVERY = `${SPEC}, 11.6 p. 2 & 14.14; WWCP_POI3 EpochRecovery; WWCP_POI.TS verifyEpochRecovery`;

    const T_CREATED = '2026-01-01T00:00:00.000Z';
    const T0        = '2026-10-20T12:00:00.000Z';
    const T0_EVAL   = '2026-10-20T12:05:00.000Z';
    const T0_EXP    = '2026-11-20T12:00:00.000Z';
    const KEY_END   = '2027-10-20T12:00:00.000Z';

    // Deterministic keys
    const alphaId = keyOf('Ed25519', seedOf('lifecycle-alpha-id'),  { holder: 'Alpha', notAfter: KEY_END });
    const betaId  = keyOf('Ed25519', seedOf('lifecycle-beta-id'),   { holder: 'Beta',  notAfter: KEY_END });
    const gammaId = keyOf('Ed25519', seedOf('lifecycle-gamma-id'),  { holder: 'Gamma', notAfter: KEY_END });

    const alphaSig = keyOf('Ed25519', seedOf('lifecycle-alpha-sig'), { holder: 'Alpha', usages: [ 'party' ], notAfter: KEY_END });
    const betaSig  = keyOf('ES256',   seedOf('lifecycle-beta-sig'),  { holder: 'Beta',  usages: [ 'party' ], notAfter: KEY_END });
    const gammaSig = keyOf('Ed25519', seedOf('lifecycle-gamma-sig'), { holder: 'Gamma', usages: [ 'party' ], notAfter: KEY_END });

    const gefSig = keyOf('Ed25519', seedOf('lifecycle-gef-sig'), { usages: [ 'party', 'priceStatements', 'statusStatements' ], notAfter: KEY_END });
    const wit1   = keyOf('Ed25519', seedOf('lifecycle-wit-1'),   { notAfter: KEY_END });
    const wit2   = keyOf('Ed25519', seedOf('lifecycle-wit-2'),   { notAfter: KEY_END });
    const wit3   = keyOf('ES256',   seedOf('lifecycle-wit-3'),   { notAfter: KEY_END });

    const orderedRnoIds   = [ alphaId, betaId ].sort((a, b) => ordinal(a.id, b.id));
    const rnoKs           = signKeyStatement('rn-life', 'DE*RNO', orderedRnoIds, 2, T0, T0_EXP, [ alphaId, betaId ]);
    const rnoCertA        = signSigningKeyCert('DE*RNO', alphaSig, T0, alphaId);
    const rnoCertB        = signSigningKeyCert('DE*RNO', betaSig,  T0, betaId);
    const orderedRnoCerts = [ rnoCertA, rnoCertB ].sort((a, b) => ordinal(a.signingKey['@id'], b.signingKey['@id']));

    const operatorJson = {
        '@id':                  'DE*RNO',
        name:                   { en: 'Lifecycle Operator' },
        created:                T_CREATED,
        lastChange:             T0,
        minConsensus:           2,
        identityKeys:           orderedRnoIds.map(embeddedKey),
        keyStatement:           rnoKs,
        signingKeyCertificates: orderedRnoCerts,
    };

    // The post-quantum keys of evidence records (14.13): the signing keys of Alpha (ML-DSA-65) and Beta (ML-DSA-87),
    // certified by their identity keys besides the classical ones, and two witnesses. A verifier counts signatures of
    // ML-DSA-65 and ML-DSA-87 unless told otherwise.
    quoted(SPEC, 'also one of the verifier\'s `acceptedAlgorithms`, by default `ML-DSA-65` and `ML-DSA-87`, for the RNO quorum and for', 'the algorithms a verifier of an evidence record accepts by default, 14.13');
    quoted(SPEC, 'declares the signature algorithms accepted on this record, and MUST name at least one post-quantum algorithm', 'that an evidence record names a post-quantum algorithm, 14.13');
    const alphaPq = keyOf('ML-DSA-65', seedOf('lifecycle-alpha-pq'), { holder: 'Alpha', usages: [ 'party' ], notAfter: KEY_END });
    const betaPq  = keyOf('ML-DSA-87', seedOf('lifecycle-beta-pq'),  { holder: 'Beta',  usages: [ 'party' ], notAfter: KEY_END });
    const witPq1  = keyOf('ML-DSA-65', seedOf('lifecycle-wit-pq-1'), { notAfter: KEY_END });
    const witPq2  = keyOf('ML-DSA-87', seedOf('lifecycle-wit-pq-2'), { notAfter: KEY_END });

    const evidenceOperatorJson = {
        ...operatorJson,
        signingKeyCertificates: [ ...orderedRnoCerts, signSigningKeyCert('DE*RNO', alphaPq, T0, alphaId), signSigningKeyCert('DE*RNO', betaPq, T0, betaId) ]
                                    .sort((a, b) => ordinal(a.signingKey['@id'], b.signingKey['@id'])),
    };

    const trustAnchorJson = {
        '@context':   TRUST_ANCHOR_CONTEXT,
        '@id':        'rn-life',
        urls:         [ 'https://poi.example.org/RNs/rn-life' ],
        keys:         orderedRnoIds.map(k => k.id),
        minConsensus: 2,
    };
    const trustAnchorText = canonical(trustAnchorJson);

    // Sample network v0: CSO DE*GEF -> Pool DE*GEF*P1 -> Stations DE*GEF*S1 (EVSEs E1*1, E1*3, E1*5) and DE*GEF*S2 (EVSE E2*1)
    const tariffT1 = parseRaw('{"@id":"DE*GEF*T1","created":"2026-01-01T00:00:00.000Z","lastChange":"2026-10-20T12:00:00.000Z","currency":"EUR","elements":[{"priceComponents":[{"type":"ENERGY","price":0.40,"stepSize":1}]}]}');
    const makeEvse = (evseId) => ({
        '@id':              evseId,
        created:            T_CREATED,
        lastChange:         T0,
        chargingTariffIds:  [ 'DE*GEF*T1' ],
        chargingConnectors: [ { '@id': '1', type: 'IEC_62196_T2_COMBO', format: 'CABLE' } ],
    });

    const stationS1 = {
        '@id':      'DE*GEF*S1',
        created:    T_CREATED,
        lastChange: T0,
        EVSEs:      [ makeEvse('DE*GEF*E1*1'), makeEvse('DE*GEF*E1*3'), makeEvse('DE*GEF*E1*5') ],
    };
    const stationS2 = {
        '@id':      'DE*GEF*S2',
        created:    T_CREATED,
        lastChange: T0,
        EVSEs:      [ makeEvse('DE*GEF*E2*1') ],
    };
    const poolP1 = {
        '@id':             'DE*GEF*P1',
        name:              { en: 'Lifecycle Pool 1' },
        created:           T_CREATED,
        lastChange:        T0,
        chargingStations:  [ stationS1, stationS2 ],
    };
    const csoGef = {
        '@id':            'DE*GEF',
        name:             { en: 'GEF Charging' },
        created:          T_CREATED,
        lastChange:       T0,
        signingKeys:      [ embeddedKey(gefSig) ],
        chargingTariffs:  [ tariffT1 ],
        chargingPools:    [ poolP1 ],
    };

    const net0 = {
        '@context':               ROAMING_NETWORK_CONTEXT,
        '@id':                    'rn-life',
        name:                     { en: 'Lifecycle Conformance Network' },
        created:                  T_CREATED,
        lastChange:               T0,
        treeHashAlgorithms:       [ 'sha256' ],
        operator:                 operatorJson,
        chargingStationOperators: [ csoGef ],
    };

    const sha256Fn    = hashOf('sha256');
    const net0ETags   = eTagsOf(net0);
    const net0EffHex  = effectiveTreeOf(net0, 'sha256');
    const net0EffETag = [ 'effectiveTree', 'sha256', 'hex', net0EffHex ];
    const net0EffText = `effectiveTree:sha256:hex:${net0EffHex}`;

    // Genesis commit (revision 0)
    const genUnsigned = {
        '@context':       COMMIT_CONTEXT,
        roamingNetworkId: 'rn-life',
        revision:         0,
        eTags:            net0ETags,
    };
    const genId   = sha256(utf8(canonical(genUnsigned)));
    const genJson = { '@id': genId, ...genUnsigned };

    // Attestations of net0 at T0 (valid until T0 + 1h) by both RNO holders (Alpha + Beta)
    const signAttestation = (signerKey, signedAt, validUntil) => {
        const content = {
            '@context':       ATTESTATION_CONTEXT,
            algorithm:        signerKey.algorithm,
            keyId:            signerKey.id,
            role:             'roamingNetworkOperator',
            signer:           'DE*RNO',
            signedAt,
            validUntil,
            roamingNetworkId: 'rn-life',
            commitId:         genId,
            revision:         0,
            eTag:             net0EffETag,
        };
        return { ...content, value: signerKey.sign(canonical(content)) };
    };
    const net0Attestations = [
        signAttestation(alphaSig, T0, '2026-10-20T13:00:00.000Z'),
        signAttestation(betaSig,  T0, '2026-10-20T13:00:00.000Z'),
    ];

    // Helper to wrap pruned roamingNetwork in proof/v1
    const makeProof = (prunedNetwork, includeAttestations = true) => ({
        '@context':     PROOF_CONTEXT,
        hashAlgorithm:  'sha256',
        commitId:       genId,
        revision:       0,
        roamingNetwork: prunedNetwork,
        ...(includeAttestations ? { attestations: net0Attestations } : {}),
    });

    // Build reusable skeletons for net0 -> DE*GEF -> DE*GEF*P1 -> DE*GEF*S1
    const rootSkel = skeletonOf(net0,      'roaming network',           sha256Fn);
    const csoSkel  = skeletonOf(csoGef,    'charging station operator', sha256Fn);
    const poolSkel = skeletonOf(poolP1,    'charging pool',             sha256Fn);
    const s1Skel   = skeletonOf(stationS1, 'charging station',          sha256Fn);
    const s2Skel   = skeletonOf(stationS2, 'charging station',          sha256Fn);

    const wrapStationS1WithEvsesForm = (evsesForm) => {
        const s1Node   = { ...s1Skel, EVSEs: evsesForm };
        const poolNode = { ...poolSkel, chargingStations: partialArrayOf(sha256Fn, poolP1.chargingStations, 'chargingStations', [ { index: 0, entity: s1Node } ]) };
        const csoNode  = { ...csoSkel,  chargingPools:    partialArrayOf(sha256Fn, csoGef.chargingPools,    'chargingPools',    [ { index: 0, entity: poolNode } ]) };
        return { ...rootSkel, chargingStationOperators: partialArrayOf(sha256Fn, net0.chargingStationOperators, 'chargingStationOperators', [ { index: 0, entity: csoNode } ]) };
    };

    const pathToS1 = [
        { childArray: 'chargingStationOperators', id: 'DE*GEF' },
        { childArray: 'chargingPools',            id: 'DE*GEF*P1' },
        { childArray: 'chargingStations',         id: 'DE*GEF*S1' },
    ];

    // ---- 1. absenceProofs (12 vectors) ------------------------------------------------------------------------------

    const proofEmptyGrid = makeProof(rootSkel, true);
    const proofCompleteEvses = makeProof(wrapStationS1WithEvsesForm(stationS1.EVSEs), true);
    const proofBeforeFirst = makeProof(wrapStationS1WithEvsesForm(
        partialArrayOf(sha256Fn, stationS1.EVSEs, 'EVSEs', [ { index: 0, entity: stationS1.EVSEs[0] } ])
    ), true);
    const proofAfterLast = makeProof(wrapStationS1WithEvsesForm(
        partialArrayOf(sha256Fn, stationS1.EVSEs, 'EVSEs', [ { index: 2, entity: stationS1.EVSEs[2] } ])
    ), true);
    const proofBetweenAdjacent = makeProof(wrapStationS1WithEvsesForm(
        partialArrayOf(sha256Fn, stationS1.EVSEs, 'EVSEs', [
            { index: 0, entity: stationS1.EVSEs[0] },
            { index: 1, entity: stationS1.EVSEs[1] },
        ])
    ), true);
    const proofGapNonAdjacent = makeProof(wrapStationS1WithEvsesForm(
        partialArrayOf(sha256Fn, stationS1.EVSEs, 'EVSEs', [
            { index: 0, entity: stationS1.EVSEs[0] },
            { index: 2, entity: stationS1.EVSEs[2] },
        ])
    ), true);
    const proofPrunedEvses = makeProof(wrapStationS1WithEvsesForm(s1Skel.EVSEs), true);

    // Absent ancestor station DE*GEF*S15 between S1 (index 0) and S2 (index 1)
    const poolBoundingStations = {
        ...poolSkel,
        chargingStations: partialArrayOf(sha256Fn, poolP1.chargingStations, 'chargingStations', [
            { index: 0, entity: s1Skel },
            { index: 1, entity: s2Skel },
        ]),
    };
    const csoForAbsentStation = {
        ...csoSkel,
        chargingPools: partialArrayOf(sha256Fn, csoGef.chargingPools, 'chargingPools', [ { index: 0, entity: poolBoundingStations } ]),
    };
    const proofAbsentAncestor = makeProof({
        ...rootSkel,
        chargingStationOperators: partialArrayOf(sha256Fn, net0.chargingStationOperators, 'chargingStationOperators', [ { index: 0, entity: csoForAbsentStation } ]),
    }, false);

    const baseBetweenCase = {
        roamingNetworkId: 'rn-life',
        trustAnchor:      trustAnchorText,
        proof:            canonical(proofBetweenAdjacent),
        path:             pathToS1,
        childArray:       'EVSEs',
        targetIds:        [ 'DE*GEF*E1*2' ],
        at:               T0_EVAL,
    };

    const absentAncestorCase = {
        roamingNetworkId: 'rn-life',
        expectedETag:     net0EffText,
        proof:            canonical(proofAbsentAncestor),
        path: [
            { childArray: 'chargingStationOperators', id: 'DE*GEF' },
            { childArray: 'chargingPools',            id: 'DE*GEF*P1' },
            { childArray: 'chargingStations',         id: 'DE*GEF*S15' },
        ],
        childArray: 'EVSEs',
        targetIds:  [ 'DE*GEF*E15*1' ],
    };

    const absenceProofs = [
        {
            id:               'lifecycle-absence-empty-array',
            description:      'Proves absence of DE*GRID in omitted empty gridOperators child array on the roamingNetwork root.',
            basis:            BASIS_ABSENCE,
            expected:         'accepted',
            roamingNetworkId: 'rn-life',
            trustAnchor:      trustAnchorText,
            proof:            canonical(proofEmptyGrid),
            childArray:       'gridOperators',
            targetIds:        [ 'DE*GRID' ],
            at:               T0_EVAL,
            result: {
                trustSource: 'attestation',
                resolutions: [ { targetId: 'DE*GRID', proofForm: 'empty-array', arraySize: 0 } ],
            },
        },
        {
            id:               'lifecycle-absence-complete-array',
            description:      'Proves absence of DE*GEF*E1*2 via a complete ordinal-sorted EVSEs child array.',
            basis:            BASIS_ABSENCE,
            expected:         'accepted',
            roamingNetworkId: 'rn-life',
            trustAnchor:      trustAnchorText,
            proof:            canonical(proofCompleteEvses),
            path:             pathToS1,
            childArray:       'EVSEs',
            targetIds:        [ 'DE*GEF*E1*2' ],
            at:               T0_EVAL,
            result: {
                trustSource: 'attestation',
                resolutions: [ { targetId: 'DE*GEF*E1*2', proofForm: 'complete-array', arraySize: 3 } ],
            },
        },
        {
            id:               'lifecycle-absence-before-first',
            description:      'Proves absence of DE*GEF*E1*0 strictly preceding leaf @index 0 (DE*GEF*E1*1).',
            basis:            BASIS_ABSENCE,
            expected:         'accepted',
            roamingNetworkId: 'rn-life',
            trustAnchor:      trustAnchorText,
            proof:            canonical(proofBeforeFirst),
            path:             pathToS1,
            childArray:       'EVSEs',
            targetIds:        [ 'DE*GEF*E1*0' ],
            at:               T0_EVAL,
            result: {
                trustSource: 'attestation',
                resolutions: [ { targetId: 'DE*GEF*E1*0', proofForm: 'before-first', arraySize: 3, upperBoundId: 'DE*GEF*E1*1' } ],
            },
        },
        {
            id:               'lifecycle-absence-after-last',
            description:      'Proves absence of DE*GEF*E1*9 strictly following final leaf @index @size - 1 (DE*GEF*E1*5).',
            basis:            BASIS_ABSENCE,
            expected:         'accepted',
            roamingNetworkId: 'rn-life',
            trustAnchor:      trustAnchorText,
            proof:            canonical(proofAfterLast),
            path:             pathToS1,
            childArray:       'EVSEs',
            targetIds:        [ 'DE*GEF*E1*9' ],
            at:               T0_EVAL,
            result: {
                trustSource: 'attestation',
                resolutions: [ { targetId: 'DE*GEF*E1*9', proofForm: 'after-last', arraySize: 3, lowerBoundId: 'DE*GEF*E1*5' } ],
            },
        },
        {
            id:          'lifecycle-absence-between-adjacent',
            description: 'Proves absence of DE*GEF*E1*2 between adjacent leaves @index 0 (DE*GEF*E1*1) and @index 1 (DE*GEF*E1*3).',
            basis:       BASIS_ABSENCE,
            expected:    'accepted',
            ...baseBetweenCase,
            result: {
                trustSource: 'attestation',
                resolutions: [ {
                    targetId:     'DE*GEF*E1*2',
                    proofForm:    'between-adjacent',
                    arraySize:    3,
                    lowerBoundId: 'DE*GEF*E1*1',
                    upperBoundId: 'DE*GEF*E1*3',
                } ],
            },
        },
        {
            id:               'lifecycle-absence-absent-ancestor-etag',
            description:      'Proves absence of EVSEs below absent station DE*GEF*S15 against a checkpoint effectiveTree ETag.',
            basis:            BASIS_ABSENCE,
            expected:         'accepted',
            ...absentAncestorCase,
            result: {
                trustSource:    'checkpoint-etag',
                absentAncestor: { stepIndex: 2, childArray: 'chargingStations', absentId: 'DE*GEF*S15', proofForm: 'between-adjacent' },
                resolutions:    [],
            },
        },
        {
            id:          'lifecycle-absence-refused-pruned-array',
            description: 'Refuses absence proof when target child array is pruned (@merkleRoot only).',
            basis:       BASIS_ABSENCE,
            expected:    'refused',
            reason:      "Child array 'EVSEs' is pruned",
            ...baseBetweenCase,
            proof:       canonical(proofPrunedEvses),
            control:     baseBetweenCase,
        },
        {
            id:          'lifecycle-absence-refused-non-adjacent-gap',
            description: 'Refuses partial child array leaving an unrevealed index gap (@index 0 and @index 2) around target.',
            basis:       BASIS_ABSENCE,
            expected:    'refused',
            reason:      "Partial child array 'EVSEs' does not bound target 'DE*GEF*E1*4'",
            ...baseBetweenCase,
            proof:       canonical(proofGapNonAdjacent),
            targetIds:   [ 'DE*GEF*E1*4' ],
            control:     baseBetweenCase,
        },
        {
            id:          'lifecycle-absence-refused-target-present',
            description: 'Refuses absence proof when the queried target @id is actually present in the revealed leaves.',
            basis:       BASIS_ABSENCE,
            expected:    'refused',
            reason:      "Target 'DE*GEF*E1*1' is present",
            ...baseBetweenCase,
            targetIds:   [ 'DE*GEF*E1*1' ],
            control:     baseBetweenCase,
        },
        {
            id:          'lifecycle-absence-refused-unknown-child-array',
            description: 'Refuses absence query naming an unknown childArray on the target entity kind.',
            basis:       BASIS_ABSENCE,
            expected:    'refused',
            reason:      "Unknown target child array 'nonExistentChildren'",
            ...baseBetweenCase,
            childArray:  'nonExistentChildren',
            control:     baseBetweenCase,
        },
        {
            id:          'lifecycle-absence-refused-unknown-child-array-below-absent-ancestor',
            description: 'Refuses an absence query naming an unknown target childArray below the absent station DE*GEF*S15: the query is checked to its end, also where an ancestor on its path is proven absent.',
            basis:       BASIS_ABSENCE,
            expected:    'refused',
            reason:      "Unknown target child array 'nonExistentChildren'!",
            ...absentAncestorCase,
            childArray:  'nonExistentChildren',
            control:     absentAncestorCase,
        },
        {
            id:          'lifecycle-absence-refused-expired-attestation',
            description: 'Refuses attestation-anchored absence proof evaluated after attestation validUntil.',
            basis:       BASIS_ABSENCE,
            expected:    'refused',
            reason:      `Valid attestations of trusted keys of 0 holders attest the root ${net0EffText} of the proof, not of 2!`,
            ...baseBetweenCase,
            at:          '2026-10-20T15:00:00.000Z',
            control:     baseBetweenCase,
        },
        {
            id:               'lifecycle-absence-refused-wrong-etag',
            description:      'Refuses ETag-anchored absence proof whose calculated root differs from expectedETag.',
            basis:            BASIS_ABSENCE,
            expected:         'refused',
            reason:           `Absence proof leads to '${net0EffText}', not 'effectiveTree:sha256:hex:${'0'.repeat(64)}'!`,
            roamingNetworkId: 'rn-life',
            expectedETag:     `effectiveTree:sha256:hex:${'0'.repeat(64)}`,
            proof:            canonical(proofAbsentAncestor),
            path: [
                { childArray: 'chargingStationOperators', id: 'DE*GEF' },
                { childArray: 'chargingPools',            id: 'DE*GEF*P1' },
                { childArray: 'chargingStations',         id: 'DE*GEF*S15' },
            ],
            childArray: 'EVSEs',
            targetIds:  [ 'DE*GEF*E15*1' ],
            control: {
                roamingNetworkId: 'rn-life',
                expectedETag:     net0EffText,
                proof:            canonical(proofAbsentAncestor),
                path: [
                    { childArray: 'chargingStationOperators', id: 'DE*GEF' },
                    { childArray: 'chargingPools',            id: 'DE*GEF*P1' },
                    { childArray: 'chargingStations',         id: 'DE*GEF*S15' },
                ],
                childArray: 'EVSEs',
                targetIds:  [ 'DE*GEF*E15*1' ],
            },
        },
        ...absenceRefusals({
            basis:   BASIS_ABSENCE,
            network: net0,
            makeProof,
            partial: (children, array, leaves) => partialArrayOf(sha256Fn, children, array, leaves),
            pruned:  (entity, parent) => skeletonOf(entity, parent, sha256Fn),
            pathToS1,
        }),
    ];


    // ---- 2. archiveSegments (10 vectors) ----------------------------------------------------------------------------
    // Build commit 1 (removes DE*GEF*S2) and commit 2 (updates description) + checkpoints cp0 (rev 1) and cp1 (rev 2)

    const net1 = copyOf(net0);
    net1.chargingStationOperators[0].chargingPools[0].chargingStations = [ copyOf(stationS1) ];
    const net1ETags = eTagsOf(net1);

    const cs1Body = {
        roamingNetworkId: 'rn-life',
        createdAt:        '2026-10-20T12:02:00.000Z',
        beforeETags:      net0ETags.slice(0, 2),
        afterETags:       net1ETags.slice(0, 2),
        changes: [
            {
                kind:             'Remove',
                entityType:       'ChargingStation',
                entityId:         'DE*GEF*S2',
                parentEntityType: 'ChargingPool',
                parentEntityId:   'DE*GEF*P1',
                oldValue:         stationS2,
            },
        ],
    };
    const cs1 = { '@id': changeSetIdOf(cs1Body), ...cs1Body };
    const c1Body = {
        '@context':       COMMIT_CONTEXT,
        roamingNetworkId: 'rn-life',
        revision:         1,
        eTags:            net1ETags,
        parentIds:        [ genId ],
        changeSet:        cs1,
    };
    const c1Id   = commitIdOf(c1Body, 'sha256');
    const c1Json = { '@id': c1Id, ...c1Body };

    const net2 = { ...copyOf(net1), dataSource: 'step-2' };
    const net2ETags = eTagsOf(net2);
    const cs2Body = {
        roamingNetworkId: 'rn-life',
        createdAt:        '2026-10-20T12:03:00.000Z',
        beforeETags:      net1ETags.slice(0, 2),
        afterETags:       net2ETags.slice(0, 2),
        changes: [
            {
                kind:         'UpdateProperty',
                entityType:   'RoamingNetwork',
                entityId:     'rn-life',
                propertyName: 'dataSource',
                newValue:     'step-2',
            },
        ],
    };
    const cs2 = { '@id': changeSetIdOf(cs2Body), ...cs2Body };
    const c2Body = {
        '@context':       COMMIT_CONTEXT,
        roamingNetworkId: 'rn-life',
        revision:         2,
        eTags:            net2ETags,
        parentIds:        [ c1Id ],
        changeSet:        cs2,
    };
    const c2Id   = commitIdOf(c2Body, 'sha256');
    const c2Json = { '@id': c2Id, ...c2Body };

    // PriceStatement + StatusStatement for Checkpoint 0
    const psUnsigned = parseRaw('{"@context":"https://open.charging.cloud/contexts/wwcp/roamingNetwork/priceStatement/v1","roamingNetworkId":"rn-life","entityType":"EVSE","entityId":"DE*GEF*E1*1","priceStatus":{"prices":[{"chargingTariffId":"DE*GEF*T1","elements":[{"priceComponents":[{"type":"ENERGY","price":0.42,"stepSize":1}]}]}]},"validFrom":"2026-10-20T12:01:00.000Z","sequence":0,"role":"chargingStationOperator","signer":"DE*GEF","signedAt":"2026-10-20T12:01:00.000Z","algorithm":"Ed25519","keyId":"' + gefSig.id + '"}');
    const psJson     = { ...psUnsigned, value: gefSig.sign(canonical(psUnsigned)) };
    const psDigest   = createHash('sha256').update(utf8(canonical(psUnsigned))).digest();

    const ssUnsigned = {
        '@context':       STATUS_STATEMENT_CONTEXT,
        roamingNetworkId: 'rn-life',
        entityType:       'EVSE',
        entityId:         'DE*GEF*E1*1',
        status:           'charging',
        validFrom:        '2026-10-20T12:01:00.000Z',
        sequence:         0,
        role:             'chargingStationOperator',
        signer:           'DE*GEF',
        signedAt:         '2026-10-20T12:01:00.000Z',
        algorithm:        'Ed25519',
        keyId:            gefSig.id,
    };
    const ssJson   = { ...ssUnsigned, value: gefSig.sign(canonical(ssUnsigned)) };
    const ssDigest = createHash('sha256').update(utf8(canonical(ssUnsigned))).digest();

    const commitLeafBytes = (id, eTags, revision) => utf8(canonical({ commitId: id, eTags, revision }));

    const signCheckpoint = (cpUnsigned, signedAt) => {
        const cpId = sha256(utf8(canonical(cpUnsigned)));
        const cpWithId = { '@id': cpId, ...cpUnsigned };
        const mkSig = (role, signer, key) => {
            const sigInput = {
                '@context': CHECKPOINT_SIGNATURE_CONTEXT,
                algorithm:  key.algorithm,
                keyId:      key.id,
                role,
                signedAt,
                signer,
                checkpoint: cpWithId,
            };
            return {
                role,
                signer,
                signedAt,
                algorithm: key.algorithm,
                keyId:     key.id,
                value:     key.sign(canonical(sigInput)),
            };
        };
        return {
            ...cpWithId,
            signatures: [
                mkSig('roamingNetworkOperator', 'DE*RNO',    alphaSig),
                mkSig('roamingNetworkOperator', 'DE*RNO',    betaSig),
                mkSig('witness',                'WITNESS-1', wit1),
                mkSig('witness',                'WITNESS-2', wit2),
            ],
        };
    };

    const cp0Json = signCheckpoint({
        '@context':       CHECKPOINT_CONTEXT,
        roamingNetworkId: 'rn-life',
        epoch:            1,
        sequence:         0,
        commitId:         c1Id,
        revision:         1,
        eTags:            net1ETags,
        commits: {
            '@merkleRoot': mth(sha256Fn, [ commitLeafBytes(genId, net0ETags, 0), commitLeafBytes(c1Id, net1ETags, 1) ]).toString('hex'),
            '@size':       2,
        },
        priceStatements: {
            '@merkleRoot': mth(sha256Fn, [ psDigest ]).toString('hex'),
            '@size':       1,
        },
        statusStatements: {
            '@merkleRoot': mth(sha256Fn, [ ssDigest ]).toString('hex'),
            '@size':       1,
        },
        createdAt: '2026-10-20T12:04:00.000Z',
    }, '2026-10-20T12:04:00.000Z');

    const cp1Json = signCheckpoint({
        '@context':       CHECKPOINT_CONTEXT,
        roamingNetworkId: 'rn-life',
        epoch:            1,
        sequence:         1,
        previousId:       cp0Json['@id'],
        commitId:         c2Id,
        revision:         2,
        eTags:            net2ETags,
        commits: {
            '@merkleRoot': mth(sha256Fn, [ commitLeafBytes(c2Id, net2ETags, 2) ]).toString('hex'),
            '@size':       1,
        },
        createdAt: '2026-10-20T12:05:00.000Z',
    }, '2026-10-20T12:05:00.000Z');

    // Unredacted segment 1 (gen -> c1 -> c2) with archived cp0 statements
    const unredactedSegment = {
        '@context': ARCHIVE_SEGMENT_CONTEXT,
        info: {
            '@context':   ARCHIVE_SEGMENT_INFO_CONTEXT,
            number:       1,
            rootId:       genId,
            endId:        c2Id,
            fromRevision: 0,
            toRevision:   2,
            size:         2,
            archivedAt:   '2026-10-20T12:06:00.000Z',
            commitIds:    [ c1Id, c2Id ],
        },
        base: {
            commit:         genJson,
            roamingNetwork: net0,
        },
        commits: [ c1Json, c2Json ],
        checkpointPriceStatements:  [ { checkpointId: cp0Json['@id'], priceStatements:  [ psJson ] } ],
        checkpointStatusStatements: [ { checkpointId: cp0Json['@id'], statusStatements: [ ssJson ] } ],
    };

    // Pre-computed GDPR-redacted segment (erasing DE*GEF*S2 from base and c1)
    const prunedBaseForS2 = (() => {
        const poolPruned = {
            ...poolSkel,
            chargingStations: partialArrayOf(sha256Fn, poolP1.chargingStations, 'chargingStations', [ { index: 0, entity: stationS1 } ]),
            name: poolP1.name,
        };
        const csoPruned = {
            ...csoSkel,
            chargingTariffs: csoGef.chargingTariffs,
            chargingPools:   partialArrayOf(sha256Fn, csoGef.chargingPools, 'chargingPools', [ { index: 0, entity: poolPruned } ]),
        };
        return {
            ...rootSkel,
            chargingStationOperators: partialArrayOf(sha256Fn, net0.chargingStationOperators, 'chargingStationOperators', [ { index: 0, entity: csoPruned } ]),
        };
    })();

    const c1RedactedStub = {
        '@id':              c1Id,
        '@context':         COMMIT_CONTEXT,
        roamingNetworkId:   'rn-life',
        revision:           1,
        eTags:              net1ETags,
        parentIds:          [ genId ],
        redacted: {
            erasedAt: '2026-10-20T12:10:00.000Z',
            entities: [ { entityType: 'ChargingStation', entityId: 'DE*GEF*S2' } ],
            reason:   'GDPR Art. 17 erasure',
        },
    };

    const preRedactedSegment = {
        ...unredactedSegment,
        base: {
            commit:               genJson,
            hashAlgorithm:        'sha256',
            prunedRoamingNetwork: prunedBaseForS2,
        },
        commits: [ c1RedactedStub, c2Json ],
    };

    const baseArchiveCase = {
        segment:     canonical(preRedactedSegment),
        checkpoints: [ canonical(cp0Json), canonical(cp1Json) ],
    };

    const archiveSegments = [
        {
            id:          'lifecycle-archive-unredacted-with-statements',
            description: 'Verifies an unredacted archiveSegment/v1 carrying checkpointPriceStatements and checkpointStatusStatements.',
            basis:       BASIS_ARCHIVE,
            expected:    'accepted',
            segment:     canonical(unredactedSegment),
            checkpoints: [ canonical(cp0Json), canonical(cp1Json) ],
            result: {
                segmentNumber:                 1,
                baseRedacted:                  false,
                redactedCommitIds:             [],
                verifiedCheckpointIds:         [ cp0Json['@id'], cp1Json['@id'] ],
                archivedPriceCheckpointCount:  1,
                archivedStatusCheckpointCount: 1,
            },
        },
        {
            id:            'lifecycle-archive-redacted-base-and-commit',
            description:   'Redacts ChargingStation DE*GEF*S2 across base and commit 1, then verifies ETag and checkpoint Merkle coverage.',
            basis:         BASIS_ARCHIVE,
            expected:      'accepted',
            segment:       canonical(unredactedSegment),
            redactTargets: [ { entityType: 'ChargingStation', entityId: 'DE*GEF*S2' } ],
            erasedAt:      '2026-10-20T12:10:00.000Z',
            reasonText:    'GDPR Art. 17 erasure',
            checkpoints:   [ canonical(cp0Json), canonical(cp1Json) ],
            result: {
                segmentNumber:                 1,
                baseRedacted:                  true,
                redactedCommitIds:             [ c1Id ],
                verifiedCheckpointIds:         [ cp0Json['@id'], cp1Json['@id'] ],
                archivedPriceCheckpointCount:  1,
                archivedStatusCheckpointCount: 1,
            },
        },
        {
            id:          'lifecycle-archive-pre-redacted-verified',
            description: 'Verifies a pre-redacted archiveSegment/v1 directly against signed checkpoints.',
            basis:       BASIS_ARCHIVE,
            expected:    'accepted',
            ...baseArchiveCase,
            result: {
                segmentNumber:                 1,
                baseRedacted:                  true,
                redactedCommitIds:             [ c1Id ],
                verifiedCheckpointIds:         [ cp0Json['@id'], cp1Json['@id'] ],
                archivedPriceCheckpointCount:  1,
                archivedStatusCheckpointCount: 1,
            },
        },
        {
            id:            'lifecycle-archive-redacted-base-only',
            description:   'Redacts EVSE DE*GEF*E1*5 present in base without touching commits that did not modify it.',
            basis:         BASIS_ARCHIVE,
            expected:      'accepted',
            segment:       canonical(unredactedSegment),
            redactTargets: [ { entityType: 'EVSE', entityId: 'DE*GEF*E1*5' } ],
            erasedAt:      '2026-10-20T12:10:00.000Z',
            checkpoints:   [ canonical(cp0Json), canonical(cp1Json) ],
            result: {
                segmentNumber:                 1,
                baseRedacted:                  true,
                redactedCommitIds:             [],
                verifiedCheckpointIds:         [ cp0Json['@id'], cp1Json['@id'] ],
                archivedPriceCheckpointCount:  1,
                archivedStatusCheckpointCount: 1,
            },
        },
        {
            id:          'lifecycle-archive-refused-unproven-redacted-commit',
            description: 'Refuses redacted archive segment when redacted commit is not covered by any supplied checkpoint.',
            basis:       BASIS_ARCHIVE,
            expected:    'refused',
            reason:      'checkpoint commits Merkle tree',
            segment:     canonical(preRedactedSegment),
            checkpoints: [],
            control:     baseArchiveCase,
        },
        {
            id:          'lifecycle-archive-refused-tampered-pruned-base',
            description: 'Refuses redacted base prunedRoamingNetwork whose tampered entity fails to reconstruct base commit effectiveTree ETag.',
            basis:       BASIS_ARCHIVE,
            expected:    'refused',
            reason:      'Redacted base prunedRoamingNetwork does not reconstruct base commit effectiveTree ETag',
            segment:     canonical({
                ...preRedactedSegment,
                base: {
                    ...preRedactedSegment.base,
                    prunedRoamingNetwork: {
                        ...prunedBaseForS2,
                        name: { en: 'Tampered Base Name' },
                    },
                },
            }),
            checkpoints: baseArchiveCase.checkpoints,
            control:     baseArchiveCase,
        },
        {
            id:          'lifecycle-archive-refused-tampered-redacted-etags',
            description: 'Refuses redacted commit stub with tampered eTags failing checkpoint commits Merkle root verification.',
            basis:       BASIS_ARCHIVE,
            expected:    'refused',
            reason:      'commits Merkle root does not match archive segment commits',
            segment:     canonical({
                ...preRedactedSegment,
                commits: [
                    {
                        ...c1RedactedStub,
                        eTags: [
                            [ 'json', 'sha256', 'hex', 'f'.repeat(64) ],
                            ...net1ETags.slice(1),
                        ],
                    },
                    c2Json,
                ],
            }),
            checkpoints: baseArchiveCase.checkpoints,
            control:     baseArchiveCase,
        },
        {
            id:          'lifecycle-archive-refused-redacted-with-changeset',
            description: 'Refuses archived commit carrying both redacted metadata and an unredacted changeSet.',
            basis:       BASIS_ARCHIVE,
            expected:    'refused',
            reason:      `Redacted commit '${c1RedactedStub['@id']}' must omit changeSet and signatures!`,
            segment:     canonical({
                ...preRedactedSegment,
                commits: [
                    { ...c1RedactedStub, changeSet: cs1 },
                    c2Json,
                ],
            }),
            checkpoints: baseArchiveCase.checkpoints,
            control:     baseArchiveCase,
        },
        {
            id:          'lifecycle-archive-refused-tampered-price-statements',
            description: 'Refuses archiveSegment/v1 when archived checkpointPriceStatements do not match checkpoint priceStatements root.',
            basis:       BASIS_ARCHIVE,
            expected:    'refused',
            reason:      'Archived priceStatements root mismatch',
            segment:     canonical({
                ...preRedactedSegment,
                checkpointPriceStatements: [ {
                    checkpointId:    cp0Json['@id'],
                    priceStatements: [ (() => {
                        const bad = parseRaw('{"@context":"https://open.charging.cloud/contexts/wwcp/roamingNetwork/priceStatement/v1","roamingNetworkId":"rn-life","entityType":"EVSE","entityId":"DE*GEF*E1*1","priceStatus":{"prices":[{"chargingTariffId":"DE*GEF*T1","elements":[{"priceComponents":[{"type":"ENERGY","price":0.99,"stepSize":1}]}]}]},"validFrom":"2026-10-20T12:01:00.000Z","sequence":0,"role":"chargingStationOperator","signer":"DE*GEF","signedAt":"2026-10-20T12:01:00.000Z","algorithm":"Ed25519","keyId":"' + gefSig.id + '"}');
                        return { ...bad, value: gefSig.sign(canonical(bad)) };
                    })() ],
                } ],
            }),
            checkpoints: baseArchiveCase.checkpoints,
            control:     baseArchiveCase,
        },
        {
            id:          'lifecycle-archive-refused-both-full-and-pruned-base',
            description: 'Refuses archiveSegment/v1 base carrying both roamingNetwork and prunedRoamingNetwork simultaneously.',
            basis:       BASIS_ARCHIVE,
            expected:    'refused',
            reason:      'Archive segment base must carry either roamingNetwork or prunedRoamingNetwork!',
            segment:     canonical({
                ...preRedactedSegment,
                base: {
                    ...preRedactedSegment.base,
                    roamingNetwork: net0,
                },
            }),
            checkpoints: baseArchiveCase.checkpoints,
            control:     baseArchiveCase,
        },
        ...archiveRefusals({
            basis:          BASIS_ARCHIVE,
            segment:        unredactedSegment,
            redacted:       preRedactedSegment,
            checkpoints:    [ cp0Json, cp1Json ],
            makeCheckpoint: (content) => signCheckpoint(content, '2026-10-20T12:05:00.000Z'),
            statementOf:    (kind, entityId) => {
                const unsigned = { ...(kind === 'price' ? psUnsigned : ssUnsigned), entityId };
                return { ...unsigned, value: gefSig.sign(canonical(unsigned)) };
            },
        }),
    ];


    // ---- 3. evidenceRecords (172 vectors) ---------------------------------------------------------------------------

    const buildEvidenceRecord = ({
        sourceEpoch  = 1,
        targetEpoch  = 2,
        sequence     = 0,
        previousRecordDigest,
        hashAlgorithm = 'sha512',
        signatureAlgorithms = [ 'ML-DSA-65', 'ML-DSA-87' ],
        checkpoints = [ cp0Json, cp1Json ],
        createdAt = '2026-10-20T12:12:00.000Z',
        signers = [
            { role: 'roamingNetworkOperator', signer: 'DE*RNO',    key: alphaPq },
            { role: 'roamingNetworkOperator', signer: 'DE*RNO',    key: betaPq },
            { role: 'witness',                signer: 'WITNESS-1', key: witPq1 },
        ],
        changeEntries = (list) => list,
        change        = (one)  => one,
    }) => {
        const digestHexFn = hashAlgorithm === 'sha384' ? sha384 : sha512;
        const treeFn      = hashOf(hashAlgorithm);
        const orderedCps  = [ ...checkpoints ].sort((a, b) => a.sequence - b.sequence);
        const entries     = changeEntries(orderedCps.map(cp => ({
            checkpointId:         cp['@id'],
            sequence:             cp.sequence,
            commitId:             cp.commitId,
            eTags:                cp.eTags,
            fullCheckpointDigest: digestHexFn(utf8(canonical(cp))),
        })));
        const archiveRoot = mth(treeFn, entries.map(e => utf8(canonical(e)))).toString('hex');
        const unsigned = change({
            '@context':          EVIDENCE_RECORD_CONTEXT,
            roamingNetworkId:    'rn-life',
            sourceEpoch,
            targetEpoch,
            sequence,
            ...(previousRecordDigest !== undefined ? { previousRecordDigest } : {}),
            hashAlgorithm,
            signatureAlgorithms: [ ...signatureAlgorithms ].sort(ordinal),
            checkpoints:         entries,
            archiveTree: {
                '@merkleRoot': archiveRoot,
                '@size':       entries.length,
            },
            createdAt,
        });
        // A signer may sign at another time than createdAt (signedAt), or give the value its key gave another record
        // (forged): well formed, and not a signature of this one.
        const signatures = signers.map(s => {
            const signedAt   = s.signedAt ?? createdAt;
            const sigPayload = {
                '@context':     EVIDENCE_SIGNATURE_CONTEXT,
                role:           s.role,
                ...(s.signer !== undefined ? { signer: s.signer } : {}),
                signedAt,
                algorithm:      s.key.algorithm,
                keyId:          s.key.id,
                evidenceRecord: s.forged ? { ...unsigned, sequence: unsigned.sequence + 100 } : unsigned,
            };
            return {
                role:      s.role,
                ...(s.signer !== undefined ? { signer: s.signer } : {}),
                signedAt,
                algorithm: s.key.algorithm,
                keyId:     s.key.id,
                value:     s.key.sign(canonical(sigPayload)),
            };
        });
        return {
            unsigned,
            full:   { ...unsigned, signatures },
            digest: digestHexFn(utf8(canonical(unsigned))),
        };
    };

    const er0 = buildEvidenceRecord({});
    const erSha384 = buildEvidenceRecord({
        hashAlgorithm: 'sha384',
    });
    const er1Renewal = buildEvidenceRecord({
        targetEpoch:          3,
        sequence:             1,
        previousRecordDigest: er0.digest,
        createdAt:            '2026-10-20T12:14:00.000Z',
    });
    const erWitnessOnly = buildEvidenceRecord({
        signatureAlgorithms: [ 'ML-DSA-65', 'ML-DSA-87' ],
        signers: [
            { role: 'witness', signer: 'WITNESS-1', key: witPq1 },
            { role: 'witness', signer: 'WITNESS-2', key: witPq2 },
        ],
    });
    const erBadPrev = buildEvidenceRecord({
        targetEpoch:          3,
        sequence:             1,
        previousRecordDigest: 'a'.repeat(128),
        createdAt:            '2026-10-20T12:14:00.000Z',
    });
    const erOneHolderOnly = buildEvidenceRecord({
        signatureAlgorithms: [ 'ML-DSA-65' ],
        signers: [
            { role: 'roamingNetworkOperator', signer: 'DE*RNO',    key: alphaPq },
            { role: 'witness',                signer: 'WITNESS-1', key: witPq1 },
        ],
    });

    const rnoSigner     = (key, more = {}) => ({ role: 'roamingNetworkOperator', signer: 'DE*RNO',    key, ...more });
    const witness1      = (more = {})      => ({ role: 'witness',                signer: 'WITNESS-1', key: witPq1, ...more });
    // Signed after the key statement of DE*RNO (T0), though created before it: the trust is the one at signedAt.
    const erCreatedBeforeKeyStatement = buildEvidenceRecord({
        createdAt: '2026-10-20T11:59:00.000Z',
        signers:   [ rnoSigner(alphaPq, { signedAt: '2026-10-20T12:12:00.000Z' }), rnoSigner(betaPq, { signedAt: '2026-10-20T12:12:00.000Z' }),
                     witness1({ signedAt: '2026-10-20T12:12:00.000Z' }) ],
    });
    const erForgedWitness2 = buildEvidenceRecord({
        signers: [ rnoSigner(alphaPq), rnoSigner(betaPq), witness1(), { role: 'witness', signer: 'WITNESS-2', key: witPq2, forged: true } ],
    });
    const erForgedBeta       = buildEvidenceRecord({ signers: [ rnoSigner(alphaPq), rnoSigner(betaPq, { forged: true }), witness1() ] });
    const erWitnessEarly     = buildEvidenceRecord({ signers: [ rnoSigner(alphaPq), rnoSigner(betaPq), witness1({ signedAt: '2026-10-20T12:11:00.000Z' }) ] });
    const erAlphaAlone       = buildEvidenceRecord({ signatureAlgorithms: [ 'ML-DSA-65' ], signers: [ rnoSigner(alphaPq) ] });
    // A renewal of a sha384 record in sha512: its previousRecordDigest in the hash algorithm of the renewal (14.13).
    const erSha512OfSha384   = buildEvidenceRecord({
        targetEpoch:          3,
        sequence:             1,
        previousRecordDigest: sha512(utf8(canonical(erSha384.unsigned))),
        createdAt:            '2026-10-20T12:14:00.000Z',
    });

    // D23: Beta signs as RNO holder, its signature naming another signer than DE*RNO.
    const erBetaOtherSigner = buildEvidenceRecord({ signers: [ rnoSigner(alphaPq), rnoSigner(betaPq, { signer: 'DE*OTHER' }), witness1() ] });
    // D24: a renewal of sourceEpoch 1 of a record of sourceEpoch 2 (both targeting epoch 2 or later).
    const erSource2          = buildEvidenceRecord({ sourceEpoch: 2, targetEpoch: 2 });
    const erRenewalOfSource2 = buildEvidenceRecord({
        targetEpoch:          3,
        sequence:             1,
        previousRecordDigest: erSource2.digest,
        createdAt:            '2026-10-20T12:14:00.000Z',
    });

    // Which algorithms count (14.13): the record names them, the verifier accepts them, ML-DSA-65 and ML-DSA-87 unless
    // told otherwise. Records signed by the classical signing keys of Alpha (Ed25519) and Beta (ES256) and WITNESS-1 of
    // Ed25519, naming a post-quantum algorithm or not, and records signed in both.
    const classicalSigners       = [ rnoSigner(alphaSig), rnoSigner(betaSig), witness1({ key: wit1 }) ];
    const erClassicalOnly        = buildEvidenceRecord({ signatureAlgorithms: [ 'ES256', 'Ed25519' ],                          signers: classicalSigners });
    const erClassicalNamingPq    = buildEvidenceRecord({ signatureAlgorithms: [ 'ES256', 'Ed25519', 'ML-DSA-65' ],             signers: classicalSigners });
    const erClassicalNamingDsa44 = buildEvidenceRecord({ signatureAlgorithms: [ 'ES256', 'Ed25519', 'ML-DSA-44' ],             signers: classicalSigners });
    const erHybrid               = buildEvidenceRecord({ signatureAlgorithms: [ 'ES256', 'Ed25519', 'ML-DSA-65', 'ML-DSA-87' ],
                                                         signers: [ rnoSigner(alphaPq), rnoSigner(betaPq), rnoSigner(alphaSig), rnoSigner(betaSig), witness1() ] });
    const erClassicalWitness     = buildEvidenceRecord({ signatureAlgorithms: [ 'Ed25519', 'ML-DSA-65', 'ML-DSA-87' ],
                                                         signers: [ rnoSigner(alphaPq), rnoSigner(betaPq), witness1({ key: wit1 }) ] });

    const baseEvidenceCase = {
        trustAnchor:           trustAnchorText,
        operator:              canonical(evidenceOperatorJson),
        record:                canonical(er0.full),
        checkpoints:           [ canonical(cp0Json), canonical(cp1Json) ],
        witnesses:             [ { witness: 'WITNESS-1', key: canonical(witPq1.json) } ],
        requiredWitnesses:     1,
        requireOperatorQuorum: true,
        at:                    '2026-10-20T12:20:00.000Z',
    };

    // A verifier accepting ES256 and Ed25519 explicitly, as it MAY (14.13), WITNESS-1 trusted with its key of Ed25519.
    const classicalCase = {
        ...baseEvidenceCase,
        record:             canonical(erClassicalNamingPq.full),
        witnesses:          [ { witness: 'WITNESS-1', key: canonical(wit1.json) } ],
        acceptedAlgorithms: [ 'ES256', 'Ed25519' ],
    };
    const classicalWitnessCase = {
        ...baseEvidenceCase,
        record:    canonical(erClassicalWitness.full),
        witnesses: [ { witness: 'WITNESS-1', key: canonical(wit1.json) } ],
    };

    // Signed by WITNESS-1 and WITNESS-2 alone, neither the operator nor any witness required: one trusted witness of
    // them carries it.
    const witnessOnlyUnrequiredCase = {
        ...baseEvidenceCase,
        record:                canonical(erWitnessOnly.full),
        requireOperatorQuorum: false,
        witnesses:             [ { witness: 'WITNESS-1', key: canonical(witPq1.json) } ],
        requiredWitnesses:     0,
    };

    const evidenceRecords = [
        {
            id:          'lifecycle-evidence-sha512-quorum-witnessed',
            description: 'Verifies a sha512 checkpointEvidenceRecord/v1 signed by 2-of-2 RNO holders (ML-DSA-65 + ML-DSA-87) and WITNESS-1.',
            basis:       BASIS_EVIDENCE,
            expected:    'accepted',
            ...baseEvidenceCase,
            result: {
                recordDigest:          er0.digest,
                sequence:              0,
                signedByHoldersCount:  2,
                witnessedBy:           [ 'WITNESS-1' ],
                verifiedCheckpointIds: [ cp0Json['@id'], cp1Json['@id'] ],
            },
        },
        {
            id:          'lifecycle-evidence-sha384-es256',
            description: 'Verifies a sha384 checkpointEvidenceRecord/v1 covering two sequential epoch-1 checkpoints.',
            basis:       BASIS_EVIDENCE,
            expected:    'accepted',
            ...baseEvidenceCase,
            record:      canonical(erSha384.full),
            result: {
                recordDigest:          erSha384.digest,
                sequence:              0,
                signedByHoldersCount:  2,
                witnessedBy:           [ 'WITNESS-1' ],
                verifiedCheckpointIds: [ cp0Json['@id'], cp1Json['@id'] ],
            },
        },
        {
            id:             'lifecycle-evidence-renewal-chain-seq1',
            description:    'Verifies an RFC 4998-style sequence 1 renewal evidence record chaining previousRecordDigest from sequence 0.',
            basis:          BASIS_EVIDENCE,
            expected:       'accepted',
            ...baseEvidenceCase,
            record:         canonical(er1Renewal.full),
            previousRecord: canonical(er0.full),
            result: {
                recordDigest:          er1Renewal.digest,
                sequence:              1,
                signedByHoldersCount:  2,
                witnessedBy:           [ 'WITNESS-1' ],
                verifiedCheckpointIds: [ cp0Json['@id'], cp1Json['@id'] ],
            },
        },
        {
            id:                    'lifecycle-evidence-witness-only-quorum',
            description:           'Verifies independent witness archival re-timestamping (2 witnesses, requireOperatorQuorum: false).',
            basis:                 BASIS_EVIDENCE,
            expected:              'accepted',
            ...baseEvidenceCase,
            record:                canonical(erWitnessOnly.full),
            requireOperatorQuorum: false,
            witnesses: [
                { witness: 'WITNESS-1', key: canonical(witPq1.json) },
                { witness: 'WITNESS-2', key: canonical(witPq2.json) },
            ],
            requiredWitnesses: 2,
            result: {
                recordDigest:          erWitnessOnly.digest,
                sequence:              0,
                signedByHoldersCount:  0,
                witnessedBy:           [ 'WITNESS-1', 'WITNESS-2' ],
                verifiedCheckpointIds: [ cp0Json['@id'], cp1Json['@id'] ],
            },
        },
        {
            id:          'lifecycle-evidence-refused-weak-sha256',
            description: 'Refuses checkpointEvidenceRecord/v1 using sha256 instead of stronger sha384 or sha512.',
            basis:       BASIS_EVIDENCE,
            expected:    'refused',
            reason:      'Checkpoint evidence record hashAlgorithm must be sha384 or sha512!',
            ...baseEvidenceCase,
            record:      canonical({ ...er0.full, hashAlgorithm: 'sha256' }),
            control:     baseEvidenceCase,
        },
        {
            id:          'lifecycle-evidence-refused-tampered-checkpoint-signature',
            description: 'Refuses checkpoint whose signatures array differs from the fullCheckpointDigest committed in the evidence record.',
            basis:       BASIS_EVIDENCE,
            expected:    'refused',
            reason:      `Checkpoint '${cp0Json['@id']}' fullCheckpointDigest mismatch`,
            ...baseEvidenceCase,
            checkpoints: [
                canonical({ ...cp0Json, signatures: cp0Json.signatures.slice(0, 2) }),
                canonical(cp1Json),
            ],
            control:     baseEvidenceCase,
        },
        {
            id:          'lifecycle-evidence-refused-tampered-archive-tree',
            description: 'Refuses checkpointEvidenceRecord/v1 whose archiveTree @merkleRoot does not match its checkpoints list.',
            basis:       BASIS_EVIDENCE,
            expected:    'refused',
            reason:      'archiveTree @merkleRoot does not match',
            ...baseEvidenceCase,
            record:      canonical({
                ...er0.full,
                archiveTree: { '@merkleRoot': 'b'.repeat(128), '@size': 2 },
            }),
            control:     baseEvidenceCase,
        },
        {
            id:             'lifecycle-evidence-refused-broken-renewal-digest',
            description:    'Refuses sequence 1 renewal evidence record whose previousRecordDigest does not match previousRecord.',
            basis:          BASIS_EVIDENCE,
            expected:       'refused',
            reason:         'Renewal evidence record does not validly chain from previous evidence record!',
            ...baseEvidenceCase,
            record:         canonical(erBadPrev.full),
            previousRecord: canonical(er0.full),
            control: {
                ...baseEvidenceCase,
                record:         canonical(er1Renewal.full),
                previousRecord: canonical(er0.full),
            },
        },
        {
            id:          'lifecycle-evidence-refused-insufficient-rno-quorum',
            description: 'Refuses checkpointEvidenceRecord/v1 signed by only 1 of 2 required RNO holders.',
            basis:       BASIS_EVIDENCE,
            expected:    'refused',
            reason:      'Checkpoint evidence record carries 1 RNO holder signature(s), requiring 2!',
            ...baseEvidenceCase,
            record:      canonical(erOneHolderOnly.full),
            control:     baseEvidenceCase,
        },
        {
            id:                'lifecycle-evidence-refused-insufficient-witnesses',
            description:       'Refuses checkpointEvidenceRecord/v1 carrying fewer trusted witness signatures than requiredWitnesses.',
            basis:             BASIS_EVIDENCE,
            expected:          'refused',
            reason:            'Checkpoint evidence record is witnessed by 1 trusted witness(es), requiring 2!',
            ...baseEvidenceCase,
            requiredWitnesses: 2,
            control:           baseEvidenceCase,
        },
        {
            id:          'lifecycle-evidence-refused-no-trusted-signature',
            description: 'Refuses a checkpointEvidenceRecord/v1 no trusted party signed: requireOperatorQuorum false and requiredWitnesses 0, its two witness signatures by witnesses the verifier does not trust.',
            basis:       BASIS_EVIDENCE,
            expected:    'refused',
            reason:      'Checkpoint evidence record is witnessed by 0 trusted witness(es), requiring 0!',
            ...witnessOnlyUnrequiredCase,
            witnesses:   [],
            control:     witnessOnlyUnrequiredCase,
        },
        {
            id:          'lifecycle-evidence-invalid-witness-signature-passed-over',
            description: 'Verifies a checkpointEvidenceRecord/v1 carrying, besides the 2-of-2 RNO quorum and WITNESS-1, a signature of the trusted WITNESS-2 that does not verify: it is passed over without spoiling what holds.',
            basis:       BASIS_EVIDENCE,
            expected:    'accepted',
            ...baseEvidenceCase,
            record:      canonical(erForgedWitness2.full),
            witnesses:   [ { witness: 'WITNESS-1', key: canonical(witPq1.json) }, { witness: 'WITNESS-2', key: canonical(witPq2.json) } ],
            result: {
                recordDigest:          erForgedWitness2.digest,
                sequence:              0,
                signedByHoldersCount:  2,
                witnessedBy:           [ 'WITNESS-1' ],
                verifiedCheckpointIds: [ cp0Json['@id'], cp1Json['@id'] ],
            },
        },
        {
            id:          'lifecycle-evidence-refused-invalid-rno-signature-passed-over',
            description: 'Refuses a checkpointEvidenceRecord/v1 whose RNO signature of Beta does not verify: passed over, not thrown on, it leaves 1 of 2 required RNO holders.',
            basis:       BASIS_EVIDENCE,
            expected:    'refused',
            reason:      'Checkpoint evidence record carries 1 RNO holder signature(s), requiring 2!',
            ...baseEvidenceCase,
            record:      canonical(erForgedBeta.full),
            control:     baseEvidenceCase,
        },
        {
            id:          'lifecycle-evidence-refused-witness-signed-before-created',
            description: 'Refuses a checkpointEvidenceRecord/v1 whose only witness signature was signed before the record was created: it does not count.',
            basis:       BASIS_EVIDENCE,
            expected:    'refused',
            reason:      'Checkpoint evidence record is witnessed by 0 trusted witness(es), requiring 1!',
            ...baseEvidenceCase,
            record:      canonical(erWitnessEarly.full),
            control:     baseEvidenceCase,
        },
        {
            id:          'lifecycle-evidence-operator-trusted-at-signed-at',
            description: 'Verifies a checkpointEvidenceRecord/v1 created before the key statement of DE*RNO and signed after it: the operator is trusted as at the signedAt of each signature, not at createdAt.',
            basis:       BASIS_EVIDENCE,
            expected:    'accepted',
            ...baseEvidenceCase,
            record:      canonical(erCreatedBeforeKeyStatement.full),
            result: {
                recordDigest:          erCreatedBeforeKeyStatement.digest,
                sequence:              0,
                signedByHoldersCount:  2,
                witnessedBy:           [ 'WITNESS-1' ],
                verifiedCheckpointIds: [ cp0Json['@id'], cp1Json['@id'] ],
            },
        },
        {
            id:          'lifecycle-evidence-refused-revoked-signing-key',
            description: 'Refuses a checkpointEvidenceRecord/v1 whose RNO signature of Beta is by a signing key the verifier was told is revoked before it signed: 1 of 2 required RNO holders.',
            basis:       BASIS_EVIDENCE,
            expected:    'refused',
            reason:      'Checkpoint evidence record carries 1 RNO holder signature(s), requiring 2!',
            ...baseEvidenceCase,
            revocations: [ { keyId: betaPq.id, invalidFrom: T0_EVAL } ],
            control:     baseEvidenceCase,
        },
        {
            id:          'lifecycle-evidence-refused-revoked-identity-key',
            description: 'Refuses a checkpointEvidenceRecord/v1 whose RNO signature of Beta is by a signing key certified by an identity key the verifier was told is revoked before it signed: 1 of 2 required RNO holders.',
            basis:       BASIS_EVIDENCE,
            expected:    'refused',
            reason:      'Checkpoint evidence record carries 1 RNO holder signature(s), requiring 2!',
            ...baseEvidenceCase,
            revocations: [ { keyId: betaId.id, invalidFrom: T0_EVAL } ],
            control:     baseEvidenceCase,
        },
        {
            id:             'lifecycle-evidence-renewal-sha384-to-sha512',
            description:    'Verifies a sha512 renewal of a sha384 evidence record: its previousRecordDigest is the sha512 digest of the previous record, in the hash algorithm of the renewal.',
            basis:          BASIS_EVIDENCE,
            expected:       'accepted',
            ...baseEvidenceCase,
            record:         canonical(erSha512OfSha384.full),
            previousRecord: canonical(erSha384.full),
            result: {
                recordDigest:          erSha512OfSha384.digest,
                sequence:              1,
                signedByHoldersCount:  2,
                witnessedBy:           [ 'WITNESS-1' ],
                verifiedCheckpointIds: [ cp0Json['@id'], cp1Json['@id'] ],
            },
        },
        {
            id:                    'lifecycle-evidence-holder-unrequired-counts',
            description:           'Verifies a checkpointEvidenceRecord/v1 signed by the RNO holder Alpha alone, neither the operator\'s quorum nor a witness required: a valid holder signature counts also where none is required.',
            basis:                 BASIS_EVIDENCE,
            expected:              'accepted',
            ...baseEvidenceCase,
            record:                canonical(erAlphaAlone.full),
            requireOperatorQuorum: false,
            witnesses:             [],
            requiredWitnesses:     0,
            result: {
                recordDigest:          erAlphaAlone.digest,
                sequence:              0,
                signedByHoldersCount:  1,
                witnessedBy:           [],
                verifiedCheckpointIds: [ cp0Json['@id'], cp1Json['@id'] ],
            },
        },
        {
            id:             'lifecycle-evidence-refused-quorum-without-operator',
            description:    'Refuses a checkpointEvidenceRecord/v1 requiring the operator\'s quorum where the verifier is given no target operator: no RNO signature counts.',
            basis:          BASIS_EVIDENCE,
            expected:       'refused',
            reason:         'Checkpoint evidence record carries 0 RNO holder signature(s), requiring 2!',
            ...baseEvidenceCase,
            targetOperator: false,
            control:        baseEvidenceCase,
        },
        {
            id:          'lifecycle-evidence-rno-signature-naming-another-signer',
            description: 'Verifies a checkpointEvidenceRecord/v1 whose RNO signature of Beta names "DE*OTHER" as its signer: 14.13 makes signer optional and binds it to nothing, so the signature of a holder of DE*RNO counts as such.',
            basis:       BASIS_EVIDENCE,
            expected:    'accepted',
            ...baseEvidenceCase,
            record:      canonical(erBetaOtherSigner.full),
            result: {
                recordDigest:          erBetaOtherSigner.digest,
                sequence:              0,
                signedByHoldersCount:  2,
                witnessedBy:           [ 'WITNESS-1' ],
                verifiedCheckpointIds: [ cp0Json['@id'], cp1Json['@id'] ],
            },
        },
        {
            id:             'lifecycle-evidence-renewal-of-another-source-epoch',
            description:    'Verifies a sequence 1 renewal of sourceEpoch 1 chaining from a record of sourceEpoch 2: 14.13 asks of a renewal the previousRecordDigest, sequence, createdAt and targetEpoch, not the same sourceEpoch.',
            basis:          BASIS_EVIDENCE,
            expected:       'accepted',
            ...baseEvidenceCase,
            record:         canonical(erRenewalOfSource2.full),
            previousRecord: canonical(erSource2.full),
            result: {
                recordDigest:          erRenewalOfSource2.digest,
                sequence:              1,
                signedByHoldersCount:  2,
                witnessedBy:           [ 'WITNESS-1' ],
                verifiedCheckpointIds: [ cp0Json['@id'], cp1Json['@id'] ],
            },
        },
        {
            id:          'lifecycle-evidence-classical-algorithms-accepted-explicitly',
            description: 'Verifies a checkpointEvidenceRecord/v1 naming ES256, Ed25519 and ML-DSA-65, signed by Alpha (Ed25519), Beta (ES256) and WITNESS-1 (Ed25519) alone, where the verifier accepts ES256 and Ed25519 explicitly: the record then proves no more than they do.',
            basis:       BASIS_EVIDENCE,
            expected:    'accepted',
            ...classicalCase,
            result: {
                recordDigest:          erClassicalNamingPq.digest,
                sequence:              0,
                signedByHoldersCount:  2,
                witnessedBy:           [ 'WITNESS-1' ],
                verifiedCheckpointIds: [ cp0Json['@id'], cp1Json['@id'] ],
            },
        },
        {
            id:          'lifecycle-evidence-refused-classical-signature-algorithms-only',
            description: 'Refuses a checkpointEvidenceRecord/v1 whose signatureAlgorithms name ES256 and Ed25519 alone, even where the verifier accepts them: a record names a post-quantum algorithm.',
            basis:       BASIS_EVIDENCE,
            expected:    'refused',
            reason:      'Checkpoint evidence record signatureAlgorithms must name a post-quantum algorithm (ML-DSA-44, ML-DSA-44-Ed25519, ML-DSA-65, ML-DSA-87)!',
            ...classicalCase,
            record:      canonical(erClassicalOnly.full),
            control:     classicalCase,
        },
        {
            id:          'lifecycle-evidence-refused-classical-signatures-by-default',
            description: 'Refuses a checkpointEvidenceRecord/v1 naming ES256, Ed25519 and ML-DSA-65, signed in ES256 and Ed25519 alone, where the verifier accepts its default, ML-DSA-65 and ML-DSA-87: the classical signatures are passed over, leaving 0 of 2 required RNO holders.',
            basis:       BASIS_EVIDENCE,
            expected:    'refused',
            reason:      'Checkpoint evidence record carries 0 RNO holder signature(s), requiring 2!',
            ...without(classicalCase, 'acceptedAlgorithms'),
            control:     classicalCase,
        },
        {
            id:          'lifecycle-evidence-refused-names-no-accepted-algorithm',
            description: 'Refuses a checkpointEvidenceRecord/v1 naming ES256, Ed25519 and ML-DSA-44, none of which the verifier accepts by default: a post-quantum algorithm named is not yet one the verifier counts.',
            basis:       BASIS_EVIDENCE,
            expected:    'refused',
            reason:      'Checkpoint evidence record accepts none of the signature algorithms of the verifier (ML-DSA-65, ML-DSA-87)!',
            ...without(classicalCase, 'acceptedAlgorithms'),
            record:      canonical(erClassicalNamingDsa44.full),
            control:     { ...classicalCase, record: canonical(erClassicalNamingDsa44.full) },
        },
        {
            id:          'lifecycle-evidence-hybrid-classical-signatures-passed-over',
            description: 'Verifies a hybrid checkpointEvidenceRecord/v1 signed by Alpha and Beta both in ML-DSA and classically, under the default algorithms of the verifier: the classical signatures stand on the record and are passed over, each holder counted once.',
            basis:       BASIS_EVIDENCE,
            expected:    'accepted',
            ...baseEvidenceCase,
            record:      canonical(erHybrid.full),
            result: {
                recordDigest:          erHybrid.digest,
                sequence:              0,
                signedByHoldersCount:  2,
                witnessedBy:           [ 'WITNESS-1' ],
                verifiedCheckpointIds: [ cp0Json['@id'], cp1Json['@id'] ],
            },
        },
        {
            id:          'lifecycle-evidence-refused-witness-of-unaccepted-algorithm',
            description: 'Refuses a checkpointEvidenceRecord/v1 signed by Alpha and Beta in ML-DSA and by WITNESS-1 in Ed25519, which the record names and the verifier does not accept: for witnesses alike, the signature is passed over, leaving 0 of 1 required witnesses.',
            basis:       BASIS_EVIDENCE,
            expected:    'refused',
            reason:      'Checkpoint evidence record is witnessed by 0 trusted witness(es), requiring 1!',
            ...classicalWitnessCase,
            control:     { ...classicalWitnessCase, acceptedAlgorithms: [ 'Ed25519', 'ML-DSA-65', 'ML-DSA-87' ] },
        },
    ];


    // What an evidence record is refused for, a table of its own.
    evidenceRecords.push(...evidenceRefusals({
        basis: BASIS_EVIDENCE,
        base:  classicalCase,
        build: buildEvidenceRecord,
        parts: { alphaSig, betaSig, alphaPq, wit1, wit2, wit3, cp0: cp0Json, cp1: cp1Json },
    }));


    // ---- 4. epochRecoveries (155 vectors) ---------------------------------------------------------------------------
    // Scenario: Beta loses its HSM identity key; surviving holder Alpha + new holder Gamma + 2 independent witnesses
    // (PTB Metrology & ADAC Consumer) recover from witnessed checkpoint cp0 (at net1) into epoch 2 (sha512).

    const recSignedAt   = '2026-10-20T12:15:00.000Z';
    const recValidUntil = '2026-10-27T12:15:00.000Z';

    /**
     * The operator of the new epoch (14.14, invariant 1): its identity keys, the holders of newAnchor, its key statement
     * signed by those of ksSigners, its signing keys certified by the identity keys given; newAnchor, and the version of
     * the recovery genesis, the anchor version with this operator.
     */
    const newOperatorOf = ({ identityKeys, ksSigners = identityKeys, certified, minConsensus = 2, name = { en: 'Lifecycle Operator' } }) => {
        const ordered  = [ ...identityKeys ].sort((a, b) => ordinal(a.id, b.id));
        const operator = {
            '@id':                  'DE*RNO',
            name,
            created:                T_CREATED,
            lastChange:             recSignedAt,
            minConsensus,
            identityKeys:           ordered.map(embeddedKey),
            keyStatement:           signKeyStatement('rn-life', 'DE*RNO', ordered, minConsensus, recSignedAt, T0_EXP, ksSigners),
            signingKeyCertificates: certified.map(([ signingKey, identityKey ]) => signSigningKeyCert('DE*RNO', signingKey, recSignedAt, identityKey))
                                             .sort((a, b) => ordinal(a.signingKey['@id'], b.signingKey['@id'])),
        };
        const anchor  = { '@id': 'rn-life', urls: [ 'https://poi.example.org/RNs/rn-life' ], keys: ordered.map(k => k.id), minConsensus };
        const network = { ...copyOf(net1), operator };
        return { operator, anchor, network, eTags: eTagsOf(network) };
    };

    // Alpha survives, Gamma is new: their identity keys and signing keys of section 14, all of Ed25519.
    const newOfAlphaGamma   = newOperatorOf({ identityKeys: [ alphaId, gammaId ], certified: [ [ alphaSig, alphaId ], [ gammaSig, gammaId ] ] });
    const newOperatorJson   = newOfAlphaGamma.operator;
    const newAnchorEmbedded = newOfAlphaGamma.anchor;

    const ep2Profiles = {
        canonicalization:    'styx-canonical-json-v1',
        identificationHash:  'sha512',
        commit:              COMMIT_CONTEXT,
        checkpoint:          CHECKPOINT_CONTEXT,
        priceStatement:      PRICE_STATEMENT_CONTEXT,
        signatureAlgorithms: [ 'ES256', 'Ed25519' ],
    };

    const recNetPreserved   = newOfAlphaGamma.network;
    const recPreservedETags = newOfAlphaGamma.eTags;

    // Identified over the profiles given, or over `identifiedAs`, the profiles as WWCP_POI3 writes them.
    const makeEpoch2Genesis = (eTags, epochNum = 2, profiles = ep2Profiles, identifiedAs = profiles) => {
        const unsigned = {
            '@context':       COMMIT_CONTEXT,
            roamingNetworkId: 'rn-life',
            epoch:            epochNum,
            profiles,
            revision:         0,
            eTags,
        };
        return { '@id': sha512(utf8(canonical({ ...unsigned, profiles: identifiedAs }))), ...unsigned };
    };

    // The recovery genesis carries the quorum of newAnchor (14.14, invariant 3): signed by the given signing keys as
    // roamingNetworkOperator of DE*RNO, over the genesis as WWCP_POI3 writes it (with its profiles writtenAs); a forged
    // signature signs another commit.
    const buildRecoveryDoc = ({
        profiles = ep2Profiles,
        newEpoch = { epoch: 2, profiles },
        newOf = newOfAlphaGamma,
        recoveryGenesis = makeEpoch2Genesis(newOf.eTags, 2, profiles),
        writtenAs = recoveryGenesis.profiles,
        genesisSigners = [ { key: alphaSig }, { key: gammaSig } ],
        survivingSigners = [ alphaId ],
        witnessSigners   = [
            { witness: 'WITNESS-1', key: wit1 },
            { witness: 'WITNESS-2', key: wit2 },
        ],
        change = (content) => content,
    }) => {
        const asWritten = { ...recoveryGenesis, profiles: writtenAs };
        const genesisSignatures = genesisSigners.map(({ key, forged = false }) => {
            const signature = { role: 'roamingNetworkOperator', signer: 'DE*RNO', signedAt: recSignedAt, algorithm: key.algorithm, keyId: key.id };
            return { ...signature, value: key.sign(commitSignatureInput(signature, forged ? { ...asWritten, revision: 1 } : asWritten)) };
        });
        const unsigned = change({
            '@context':       EPOCH_RECOVERY_CONTEXT,
            roamingNetworkId: 'rn-life',
            abandonedEpoch:   1,
            newEpoch,
            anchorCheckpoint: {
                checkpointId: cp0Json['@id'],
                sequence:     cp0Json.sequence,
                commitId:     cp0Json.commitId,
                revision:     cp0Json.revision,
                eTags:        cp0Json.eTags,
            },
            newAnchor:       newOf.anchor,
            recoveryGenesis: { ...recoveryGenesis, ...(genesisSignatures.length > 0 ? { signatures: genesisSignatures } : {}) },
            newOperator:     newOf.operator,
            reason:          'Emergency recovery after catastrophic loss of Beta HSM identity key',
            signedAt:        recSignedAt,
            validUntil:      recValidUntil,
        });
        const survivingHolderSignatures = survivingSigners.map(sk => ({
            algorithm: sk.algorithm,
            keyId:     sk.id,
            value:     sk.sign(canonical({ ...unsigned, role: 'survivingHolder', algorithm: sk.algorithm, keyId: sk.id })),
        }));
        const witnessSignatures = witnessSigners.map(ws => ({
            witness:   ws.witness,
            algorithm: ws.key.algorithm,
            keyId:     ws.key.id,
            signedAt:  ws.signedAt ?? recSignedAt,
            value:     ws.key.sign(canonical({
                ...unsigned,
                role:      'witness',
                witness:   ws.witness,
                signedAt:  ws.signedAt ?? recSignedAt,
                algorithm: ws.key.algorithm,
                keyId:     ws.key.id,
            })),
        }));
        const full = {
            ...unsigned,
            ...(survivingHolderSignatures.length > 0 ? { survivingHolderSignatures } : {}),
            witnessSignatures,
        };
        return {
            unsigned,
            full,
            digest: sha256(utf8(canonical(unsigned))),
        };
    };

    const recValid       = buildRecoveryDoc({});
    const recZeroHolders = buildRecoveryDoc({ survivingSigners: [] });
    // WITNESS-2 signs a minute before the recovery is signed: outside [signedAt, validUntil], its signature does not count.
    const recWitnessEarly = buildRecoveryDoc({ witnessSigners: [
        { witness: 'WITNESS-1', key: wit1 },
        { witness: 'WITNESS-2', key: wit2, signedAt: '2026-10-20T12:14:00.000Z' },
    ] });

    // The algorithms of the new epoch (14.14, invariant 4; WWCP_POI de772bf): Alpha and WITNESS-1 and -2 sign with
    // Ed25519, WITNESS-3 with ES256. Its genesis has the profiles of the new epoch, as a recovery requires.
    quoted(SPEC, 'whose key `oldIdentityKeys` names or of a trusted witness signing within `signedAt` … `validUntil`, MUST use an', 'that a signature of an epoch recovery that counts uses an algorithm of the new epoch, 14.14');
    quoted(SPEC, 'empty; 11.1). A verifier MUST refuse the recovery otherwise, as it refuses an invalid signature of such a', 'that a recovery is refused for it, 14.14');
    const onlyES256      = { ...ep2Profiles, signatureAlgorithms: [ 'ES256' ] };
    const onlyEd25519    = { ...ep2Profiles, signatureAlgorithms: [ 'Ed25519' ] };
    const anyAlgorithm   = { ...ep2Profiles, signatureAlgorithms: [] };
    const witnessES256   = [ { witness: 'WITNESS-1', key: wit1 }, { witness: 'WITNESS-3', key: wit3 } ];
    // Alpha and Gamma holding identity and signing keys of ES256 in the new epoch, Alpha's old identity key of Ed25519.
    const alphaIdES  = keyOf('ES256', seedOf('lifecycle-alpha-id-es256'),  { holder: 'Alpha', notAfter: KEY_END });
    const gammaIdES  = keyOf('ES256', seedOf('lifecycle-gamma-id-es256'),  { holder: 'Gamma', notAfter: KEY_END });
    const alphaSigES = keyOf('ES256', seedOf('lifecycle-alpha-sig-es256'), { holder: 'Alpha', usages: [ 'party' ], notAfter: KEY_END });
    const gammaSigES = keyOf('ES256', seedOf('lifecycle-gamma-sig-es256'), { holder: 'Gamma', usages: [ 'party' ], notAfter: KEY_END });
    const newOfES256 = newOperatorOf({ identityKeys: [ alphaIdES, gammaIdES ], certified: [ [ alphaSigES, alphaIdES ], [ gammaSigES, gammaIdES ] ] });
    const recHolderNotPermitted = buildRecoveryDoc({ profiles: onlyES256,   newOf: newOfES256, genesisSigners: [ { key: alphaSigES }, { key: gammaSigES } ] });
    const recHolderPermitted    = buildRecoveryDoc({ profiles: ep2Profiles, newOf: newOfES256, genesisSigners: [ { key: alphaSigES }, { key: gammaSigES } ] });

    // The new operator signs its key statement and certificates in algorithms of the new epoch (14.14, invariant 1):
    // Alpha and Gamma of Ed25519 in a new epoch of ES256 alone; a third holder, Delta, whose identity key of ES256
    // certifies its signing key, in a new epoch of Ed25519 alone, the key statement signed by Alpha and Gamma.
    quoted(SPEC, 'Every signature of its `keyStatement` and of its `signingKeyCertificates` MUST be made in an algorithm `newEpoch`', 'that the new operator signs in algorithms of the new epoch, 14.14');
    const deltaIdES    = keyOf('ES256', seedOf('lifecycle-delta-id-es256'),  { holder: 'Delta', notAfter: KEY_END });
    const deltaSigES   = keyOf('ES256', seedOf('lifecycle-delta-sig-es256'), { holder: 'Delta', usages: [ 'party' ], notAfter: KEY_END });
    const newWithDelta = newOperatorOf({ identityKeys: [ alphaId, gammaId, deltaIdES ], ksSigners: [ alphaId, gammaId ],
                                         certified: [ [ alphaSig, alphaId ], [ gammaSig, gammaId ], [ deltaSigES, deltaIdES ] ] });
    const recKeyStatementNotPermitted = buildRecoveryDoc({ profiles: onlyES256 });
    const recCertificateNotPermitted  = buildRecoveryDoc({ profiles: onlyEd25519, newOf: newWithDelta });
    const recWithDelta                = buildRecoveryDoc({ newOf: newWithDelta });

    // The anchor checkpoint carries the quorum of the old operator (14.14, invariant 2): cp0 as it is, signed by Alpha
    // and Beta and WITNESS-1 and -2, by Alpha and the witnesses, by the witnesses alone. The same checkpoint: its
    // signatures are no part of what identifies it.
    quoted(SPEC, 'back. Witnesses alone cannot make an anchor.', 'that witnesses alone make no anchor, 14.14');
    const anchorSignedBy = (...keys) => canonical({ ...cp0Json, signatures: cp0Json.signatures.filter(signature => signature.role === 'witness' || keys.some(key => key.id === signature.keyId)) });

    // The recovery genesis carries the quorum of newAnchor, every roamingNetworkOperator signature of it valid, in an
    // algorithm of the new epoch (14.14, invariant 3): signed by Alpha alone, by nobody, Gamma's signature forged, Beta's
    // besides, whose signing key the new operator does not certify; Gamma signing with a key of ES256, its identity key
    // of Ed25519 certifying it, in a new epoch of Ed25519 alone.
    quoted(SPEC, 'not such a one; signatures of it in other roles are judged where the commit is taken (5.4).', 'that every roamingNetworkOperator signature of the recovery genesis counts, 14.14');
    const recGenesisAlpha      = buildRecoveryDoc({ genesisSigners: [ { key: alphaSig } ] });
    const recGenesisUnsigned   = buildRecoveryDoc({ genesisSigners: [] });
    const recGenesisForged     = buildRecoveryDoc({ genesisSigners: [ { key: alphaSig }, { key: gammaSig, forged: true } ] });
    const recGenesisBeta       = buildRecoveryDoc({ genesisSigners: [ { key: alphaSig }, { key: gammaSig }, { key: betaSig } ] });
    const newWithGammaES256    = newOperatorOf({ identityKeys: [ alphaId, gammaId ], certified: [ [ alphaSig, alphaId ], [ gammaSigES, gammaId ] ] });
    const recGenesisES256      = buildRecoveryDoc({ profiles: onlyEd25519, newOf: newWithGammaES256, genesisSigners: [ { key: alphaSig }, { key: gammaSigES } ] });
    const recGenesisES256Ok    = buildRecoveryDoc({                        newOf: newWithGammaES256, genesisSigners: [ { key: alphaSig }, { key: gammaSigES } ] });
    const recWitnessNotPermitted = buildRecoveryDoc({ profiles: onlyEd25519, witnessSigners: witnessES256 });
    const recWitnessES256        = buildRecoveryDoc({ witnessSigners: witnessES256 });
    const recAnyAlgorithm        = buildRecoveryDoc({ profiles: anyAlgorithm, witnessSigners: witnessES256 });
    // WITNESS-3 signs a minute before the recovery is signed: its signature does not count, nor is its algorithm asked for.
    const recUncountedES256      = buildRecoveryDoc({ profiles: onlyEd25519, witnessSigners: [
        { witness: 'WITNESS-1', key: wit1 },
        { witness: 'WITNESS-2', key: wit2 },
        { witness: 'WITNESS-3', key: wit3, signedAt: '2026-10-20T12:14:00.000Z' },
    ] });

    // A new epoch leaving its list of signature algorithms out: read as [], every algorithm implemented (Achim's decision,
    // as WWCP_POI3 reads it; WWCP_POI.TS since 92eb108). Its genesis is identified as WWCP_POI3 writes its profiles,
    // with the list, [] - identified over the profiles as given, without it, the identification is not the one of its content.
    const withoutAlgorithms        = without(ep2Profiles, 'signatureAlgorithms');
    const recWithoutAlgorithms     = buildRecoveryDoc({ profiles: withoutAlgorithms, witnessSigners: witnessES256,
                                                        recoveryGenesis: makeEpoch2Genesis(recPreservedETags, 2, withoutAlgorithms, anyAlgorithm), writtenAs: anyAlgorithm });
    const recIdentifiedAsGiven     = buildRecoveryDoc({ profiles: withoutAlgorithms, witnessSigners: witnessES256 });
    if (recIdentifiedAsGiven.unsigned.recoveryGenesis['@id'] === recWithoutAlgorithms.unsigned.recoveryGenesis['@id'])
        fail('lifecycle: the genesis of a new epoch without signature algorithms is identified alike, with them as [] or without');

    // Tampered recovery version altering EVSE infrastructure
    const recNetTampered = copyOf(recNetPreserved);
    recNetTampered.chargingStationOperators[0].chargingPools[0].chargingStations[0].EVSEs = [ makeEvse('DE*GEF*E1*1') ];
    const recTamperedGenesis = makeEpoch2Genesis(eTagsOf(recNetTampered));
    const recTamperedInfra   = buildRecoveryDoc({ recoveryGenesis: recTamperedGenesis });

    // A new operator named otherwise than in the anchor version (D31), in newOperator and the recovery version alike: a
    // recovery changes only the keys, the quorum and lastChange of the operator.
    const newRenamed         = newOperatorOf({ identityKeys: [ alphaId, gammaId ], certified: [ [ alphaSig, alphaId ], [ gammaSig, gammaId ] ], name: { en: 'Recovered Operator' } });
    const recOperatorRenamed = buildRecoveryDoc({ newOf: newRenamed });

    const oldHolder0Index = trustAnchorJson.keys.findIndex(k => (Array.isArray(k) ? k.includes(alphaId.id) : k === alphaId.id));

    const baseRecoveryCase = {
        oldAnchor:        trustAnchorText,
        recovery:         canonical(recValid.full),
        anchorCheckpoint: canonical(cp0Json),
        witnesses: [
            { witness: 'WITNESS-1', key: canonical(wit1.json), organization: 'PTB Metrology' },
            { witness: 'WITNESS-2', key: canonical(wit2.json), organization: 'ADAC Consumer' },
            { witness: 'WITNESS-3', key: canonical(wit3.json), organization: 'TUV Safety' },
        ],
        oldIdentityKeys:           orderedRnoIds.map(k => canonical(k.json)),
        requiredAnchorWitnesses:   2,
        requiredRecoveryWitnesses: 2,
        requiredSurvivingHolders:  1,
        at:                        '2026-10-20T12:20:00.000Z',
        anchorVersion:             canonical(net1),
        recoveryVersion:           canonical(recNetPreserved),
    };

    const epochRecoveries = [
        {
            id:          'lifecycle-recovery-1of2-surviving-2witnesses-preserved',
            description: 'Verifies emergency epochRecovery/v1 with 1 surviving holder, 2 independent witness organizations, and byte-for-byte preserved infrastructure.',
            basis:       BASIS_RECOVERY,
            expected:    'accepted',
            ...baseRecoveryCase,
            result: {
                recoveryDigest:             recValid.digest,
                oldPolicyId:                policyIdOf(trustAnchorJson),
                newPolicyId:                policyIdOf(newAnchorEmbedded),
                newEpoch:                   2,
                anchorWitnesses:            [ 'WITNESS-1', 'WITNESS-2' ],
                signedBySurvivingHolderIds: [ oldHolder0Index ],
                signedByWitnesses:          [ 'WITNESS-1', 'WITNESS-2' ],
            },
        },
        {
            id:                        'lifecycle-recovery-zero-surviving-explicit-override',
            description:               'Verifies 0-surviving-holder recovery when local policy explicitly sets allowZeroSurvivingHolders: true.',
            basis:                     BASIS_RECOVERY,
            expected:                  'accepted',
            ...baseRecoveryCase,
            recovery:                  canonical(recZeroHolders.full),
            requiredSurvivingHolders:  0,
            allowZeroSurvivingHolders: true,
            result: {
                recoveryDigest:             recZeroHolders.digest,
                oldPolicyId:                policyIdOf(trustAnchorJson),
                newPolicyId:                policyIdOf(newAnchorEmbedded),
                newEpoch:                   2,
                anchorWitnesses:            [ 'WITNESS-1', 'WITNESS-2' ],
                signedBySurvivingHolderIds: [],
                signedByWitnesses:          [ 'WITNESS-1', 'WITNESS-2' ],
            },
        },
        {
            id:          'lifecycle-recovery-refused-without-versions',
            description: 'Refuses epochRecovery/v1 verified without the anchor and recovery versions: both are required, as only they show the infrastructure preserved and name the operators whose quorums sign the anchor checkpoint and the recovery genesis.',
            basis:       BASIS_RECOVERY,
            expected:    'refused',
            reason:      'Epoch recovery requires both anchorVersion and recoveryVersion!',
            ...without(baseRecoveryCase, 'anchorVersion', 'recoveryVersion'),
            control:     baseRecoveryCase,
        },
        {
            id:          'lifecycle-recovery-refused-without-recovery-version',
            description: 'Refuses epochRecovery/v1 verified with the anchor version alone: both versions are required.',
            basis:       BASIS_RECOVERY,
            expected:    'refused',
            reason:      'Epoch recovery requires both anchorVersion and recoveryVersion!',
            ...without(baseRecoveryCase, 'recoveryVersion'),
            control:     baseRecoveryCase,
        },
        {
            id:                       'lifecycle-recovery-refused-zero-surviving-without-override',
            description:              'Refuses requiredSurvivingHolders: 0 when allowZeroSurvivingHolders is not explicitly enabled.',
            basis:                    BASIS_RECOVERY,
            expected:                 'refused',
            reason:                   'Zero surviving holders require explicit',
            ...baseRecoveryCase,
            recovery:                 canonical(recZeroHolders.full),
            requiredSurvivingHolders: 0,
            control: {
                ...baseRecoveryCase,
                recovery:                  canonical(recZeroHolders.full),
                requiredSurvivingHolders:  0,
                allowZeroSurvivingHolders: true,
            },
        },
        {
            id:          'lifecycle-recovery-refused-missing-surviving-holder',
            description: 'Refuses epochRecovery/v1 lacking surviving holder signatures when requiredSurvivingHolders is 1.',
            basis:       BASIS_RECOVERY,
            expected:    'refused',
            reason:      'Epoch recovery carries 0 surviving holder signature(s), requiring 1!',
            ...baseRecoveryCase,
            recovery:    canonical(recZeroHolders.full),
            control:     baseRecoveryCase,
        },
        {
            id:                      'lifecycle-recovery-refused-anchor-insufficient-witnesses',
            description:             'Refuses epochRecovery/v1 when anchorCheckpoint carries fewer witness organizations than requiredAnchorWitnesses.',
            basis:                   BASIS_RECOVERY,
            expected:                'refused',
            reason:                  'Anchor checkpoint carries 2 trusted witness organization(s), requiring 3!',
            ...baseRecoveryCase,
            requiredAnchorWitnesses: 3,
            control:                 baseRecoveryCase,
        },
        {
            id:       'lifecycle-recovery-refused-sybil-same-witness-org',
            description: 'Refuses Sybil witness collusion where two witness signatures belong to the same organization.',
            basis:    BASIS_RECOVERY,
            expected: 'refused',
            reason:   'Anchor checkpoint carries 1 trusted witness organization(s), requiring 2!',
            ...baseRecoveryCase,
            witnesses: [
                { witness: 'WITNESS-1', key: canonical(wit1.json), organization: 'SameOrg' },
                { witness: 'WITNESS-2', key: canonical(wit2.json), organization: 'SameOrg' },
            ],
            control:  baseRecoveryCase,
        },
        {
            id:              'lifecycle-recovery-refused-modified-infrastructure',
            description:     'Refuses epochRecovery/v1 whose recoveryVersion alters non-operator network infrastructure relative to anchorVersion.',
            basis:           BASIS_RECOVERY,
            expected:        'refused',
            reason:          'RecoveryVersion alters non-operator network infrastructure',
            ...baseRecoveryCase,
            recovery:        canonical(recTamperedInfra.full),
            recoveryVersion: canonical(recNetTampered),
            control:         baseRecoveryCase,
        },
        {
            id:              'lifecycle-recovery-refused-operator-renamed',
            description:     'Refuses epochRecovery/v1 whose new operator, in newOperator and the recovery version alike, is named otherwise than in the anchor version: a recovery changes only the identity keys, the key statement, the signing key certificates, the quorum and lastChange of the operator.',
            basis:           BASIS_RECOVERY,
            expected:        'refused',
            reason:          'RecoveryVersion alters non-operator network infrastructure relative to AnchorVersion!',
            ...baseRecoveryCase,
            recovery:        canonical(recOperatorRenamed.full),
            recoveryVersion: canonical(newRenamed.network),
            control:         baseRecoveryCase,
        },
        {
            id:          'lifecycle-recovery-refused-wrong-new-epoch-number',
            description: 'Refuses epochRecovery/v1 skipping from abandonedEpoch 1 to newEpoch 3.',
            basis:       BASIS_RECOVERY,
            expected:    'refused',
            reason:      'Epoch recovery newEpoch must equal abandonedEpoch + 1',
            ...baseRecoveryCase,
            recovery:    canonical({
                ...recValid.full,
                newEpoch: { epoch: 3, profiles: ep2Profiles },
            }),
            control:     baseRecoveryCase,
        },
        {
            id:          'lifecycle-recovery-refused-expired-window',
            description: 'Refuses epochRecovery/v1 evaluated after its validUntil timestamp.',
            basis:       BASIS_RECOVERY,
            expected:    'refused',
            reason:      'Epoch recovery ceremony is not valid at the evaluation timestamp',
            ...baseRecoveryCase,
            at:          '2026-11-01T00:00:00.000Z',
            control:     baseRecoveryCase,
        },
        {
            id:          'lifecycle-recovery-refused-witness-signed-outside-window',
            description: 'Refuses epochRecovery/v1 whose signature of WITNESS-2 was signed before the recovery itself: outside [signedAt, validUntil] it does not count, leaving 1 of 2 required witness organizations.',
            basis:       BASIS_RECOVERY,
            expected:    'refused',
            reason:      'Epoch recovery is signed by 1 trusted witness organization(s), requiring 2!',
            ...baseRecoveryCase,
            recovery:    canonical(recWitnessEarly.full),
            control:     baseRecoveryCase,
        },
        {
            id:          'lifecycle-recovery-witness-algorithm-of-new-epoch',
            description: 'Verifies epochRecovery/v1 signed by WITNESS-1 with Ed25519 and WITNESS-3 with ES256, both of which its new epoch accepts.',
            basis:       BASIS_RECOVERY,
            expected:    'accepted',
            ...baseRecoveryCase,
            recovery:    canonical(recWitnessES256.full),
            result: {
                recoveryDigest:             recWitnessES256.digest,
                oldPolicyId:                policyIdOf(trustAnchorJson),
                newPolicyId:                policyIdOf(newAnchorEmbedded),
                newEpoch:                   2,
                anchorWitnesses:            [ 'WITNESS-1', 'WITNESS-2' ],
                signedBySurvivingHolderIds: [ oldHolder0Index ],
                signedByWitnesses:          [ 'WITNESS-1', 'WITNESS-3' ],
            },
        },
        {
            id:              'lifecycle-recovery-refused-holder-algorithm-not-of-new-epoch',
            description:     'Refuses epochRecovery/v1 whose new epoch accepts ES256 alone, Alpha and Gamma holding keys of ES256 in it, its surviving holder Alpha signing with its old identity key of Ed25519: a signature that counts must use an algorithm of the new epoch, else the recovery is refused, not the signature passed over.',
            basis:           BASIS_RECOVERY,
            expected:        'refused',
            reason:          "Surviving holder signature algorithm 'Ed25519' is not permitted by newEpoch!",
            ...baseRecoveryCase,
            recovery:        canonical(recHolderNotPermitted.full),
            recoveryVersion: canonical(newOfES256.network),
            control:         { ...baseRecoveryCase, recovery: canonical(recHolderPermitted.full), recoveryVersion: canonical(newOfES256.network) },
        },
        {
            id:          'lifecycle-recovery-refused-witness-algorithm-not-of-new-epoch',
            description: 'Refuses epochRecovery/v1 whose new epoch accepts Ed25519 alone, WITNESS-3 signing with ES256 within signedAt and validUntil: a signature that counts must use an algorithm of the new epoch.',
            basis:       BASIS_RECOVERY,
            expected:    'refused',
            reason:      "Recovery witness signature algorithm 'ES256' is not permitted by newEpoch!",
            ...baseRecoveryCase,
            recovery:    canonical(recWitnessNotPermitted.full),
            control:     { ...baseRecoveryCase, recovery: canonical(recWitnessES256.full) },
        },
        {
            id:          'lifecycle-recovery-uncounted-signature-algorithm-not-of-new-epoch',
            description: 'Verifies epochRecovery/v1 whose new epoch accepts Ed25519 alone, WITNESS-3 signing with ES256 a minute before the recovery was signed: a signature that does not count is not asked for its algorithm.',
            basis:       BASIS_RECOVERY,
            expected:    'accepted',
            ...baseRecoveryCase,
            recovery:    canonical(recUncountedES256.full),
            result: {
                recoveryDigest:             recUncountedES256.digest,
                oldPolicyId:                policyIdOf(trustAnchorJson),
                newPolicyId:                policyIdOf(newAnchorEmbedded),
                newEpoch:                   2,
                anchorWitnesses:            [ 'WITNESS-1', 'WITNESS-2' ],
                signedBySurvivingHolderIds: [ oldHolder0Index ],
                signedByWitnesses:          [ 'WITNESS-1', 'WITNESS-2' ],
            },
        },
        {
            id:          'lifecycle-recovery-new-epoch-of-empty-signature-algorithms',
            description: 'Verifies epochRecovery/v1 whose new epoch names its signatureAlgorithms empty, signed with Ed25519 and ES256: every algorithm the verifier implements is accepted (11.1).',
            basis:       BASIS_RECOVERY,
            expected:    'accepted',
            ...baseRecoveryCase,
            recovery:    canonical(recAnyAlgorithm.full),
            result: {
                recoveryDigest:             recAnyAlgorithm.digest,
                oldPolicyId:                policyIdOf(trustAnchorJson),
                newPolicyId:                policyIdOf(newAnchorEmbedded),
                newEpoch:                   2,
                anchorWitnesses:            [ 'WITNESS-1', 'WITNESS-2' ],
                signedBySurvivingHolderIds: [ oldHolder0Index ],
                signedByWitnesses:          [ 'WITNESS-1', 'WITNESS-3' ],
            },
        },
        {
            id:          'lifecycle-recovery-new-epoch-without-signature-algorithms',
            description: 'Verifies epochRecovery/v1 whose new epoch leaves its signatureAlgorithms out, signed with Ed25519 and ES256: read as [], every algorithm the verifier implements is accepted; its genesis identified as WWCP_POI3 writes its profiles, with signatureAlgorithms [].',
            basis:       `${BASIS_RECOVERY}; 11.1, an absent signatureAlgorithms read as [] (Achim's decision, WWCP_POI.TS 92eb108)`,
            expected:    'accepted',
            ...baseRecoveryCase,
            recovery:    canonical(recWithoutAlgorithms.full),
            result: {
                recoveryDigest:             recWithoutAlgorithms.digest,
                oldPolicyId:                policyIdOf(trustAnchorJson),
                newPolicyId:                policyIdOf(newAnchorEmbedded),
                newEpoch:                   2,
                anchorWitnesses:            [ 'WITNESS-1', 'WITNESS-2' ],
                signedBySurvivingHolderIds: [ oldHolder0Index ],
                signedByWitnesses:          [ 'WITNESS-1', 'WITNESS-3' ],
            },
        },
        {
            id:          'lifecycle-recovery-refused-genesis-identified-without-signature-algorithms',
            description: 'Refuses epochRecovery/v1 whose new epoch leaves its signatureAlgorithms out, its genesis identified over its profiles as given, without them: the genesis is identified as its profiles are written, with signatureAlgorithms [].',
            basis:       `${BASIS_RECOVERY}; 11.1, an absent signatureAlgorithms read as [] (Achim's decision, WWCP_POI.TS 92eb108)`,
            expected:    'refused',
            reason:      `The commit identification '${recIdentifiedAsGiven.unsigned.recoveryGenesis['@id']}' is not the one of its content, '${recWithoutAlgorithms.unsigned.recoveryGenesis['@id']}'!`,
            ...baseRecoveryCase,
            recovery:    canonical(recIdentifiedAsGiven.full),
            control:     { ...baseRecoveryCase, recovery: canonical(recWithoutAlgorithms.full) },
        },
        {
            id:          'lifecycle-recovery-refused-new-operator-key-statement-algorithm-not-of-new-epoch',
            description: 'Refuses epochRecovery/v1 whose new epoch accepts ES256 alone, the key statement of its new operator signed by Alpha and Gamma with Ed25519: the new operator is the operator of the recovery genesis, and signs in algorithms of the new epoch.',
            basis:       BASIS_RECOVERY,
            expected:    'refused',
            reason:      "Epoch recovery newOperator keyStatement signature algorithm 'Ed25519' is not permitted by newEpoch!",
            ...baseRecoveryCase,
            recovery:    canonical(recKeyStatementNotPermitted.full),
            control:     baseRecoveryCase,
        },
        {
            id:              'lifecycle-recovery-refused-new-operator-certificate-algorithm-not-of-new-epoch',
            description:     'Refuses epochRecovery/v1 whose new epoch accepts Ed25519 alone, its new operator holding a third holder, Delta, whose identity key of ES256 certifies its signing key, though Delta signs neither the key statement nor the genesis.',
            basis:           BASIS_RECOVERY,
            expected:        'refused',
            reason:          `Epoch recovery newOperator certificate of the signing key '${deltaSigES.id}' algorithm 'ES256' is not permitted by newEpoch!`,
            ...baseRecoveryCase,
            recovery:        canonical(recCertificateNotPermitted.full),
            recoveryVersion: canonical(newWithDelta.network),
            control:         { ...baseRecoveryCase, recovery: canonical(recWithDelta.full), recoveryVersion: canonical(newWithDelta.network) },
        },
        {
            id:               'lifecycle-recovery-refused-anchor-witnessed-only',
            description:      'Refuses epochRecovery/v1 whose anchor checkpoint carries the signatures of WITNESS-1 and WITNESS-2 alone: the operator carried the anchor before the loss, witnesses alone cannot make one.',
            basis:            BASIS_RECOVERY,
            expected:         'refused',
            reason:           'Anchor checkpoint carries roamingNetworkOperator signatures of 0 holder(s) of the pre-loss trust anchor, requiring 2!',
            ...baseRecoveryCase,
            anchorCheckpoint: anchorSignedBy(),
            control:          baseRecoveryCase,
        },
        {
            id:               'lifecycle-recovery-refused-anchor-one-holder',
            description:      'Refuses epochRecovery/v1 whose anchor checkpoint carries the signatures of Alpha and of WITNESS-1 and WITNESS-2: 1 of 2 holders of the pre-loss trust anchor.',
            basis:            BASIS_RECOVERY,
            expected:         'refused',
            reason:           'Anchor checkpoint carries roamingNetworkOperator signatures of 1 holder(s) of the pre-loss trust anchor, requiring 2!',
            ...baseRecoveryCase,
            anchorCheckpoint: anchorSignedBy(alphaSig),
            control:          baseRecoveryCase,
        },
        {
            id:          'lifecycle-recovery-refused-genesis-one-holder',
            description: 'Refuses epochRecovery/v1 whose recovery genesis carries the signature of Alpha alone: its holders confirm the content the new epoch starts with, 1 of 2 holders of newAnchor.',
            basis:       BASIS_RECOVERY,
            expected:    'refused',
            reason:      'Recovery genesis carries roamingNetworkOperator signatures of 1 holder(s) of newAnchor, requiring 2!',
            ...baseRecoveryCase,
            recovery:    canonical(recGenesisAlpha.full),
            control:     baseRecoveryCase,
        },
        {
            id:          'lifecycle-recovery-refused-genesis-unsigned',
            description: 'Refuses epochRecovery/v1 whose recovery genesis carries no signature: the holders of newAnchor confirm the content the new epoch starts with, not only their keys.',
            basis:       BASIS_RECOVERY,
            expected:    'refused',
            reason:      'Recovery genesis carries roamingNetworkOperator signatures of 0 holder(s) of newAnchor, requiring 2!',
            ...baseRecoveryCase,
            recovery:    canonical(recGenesisUnsigned.full),
            control:     baseRecoveryCase,
        },
        {
            id:          'lifecycle-recovery-refused-genesis-signature-not-verifying',
            description: 'Refuses epochRecovery/v1 whose recovery genesis carries a signature of Gamma that does not verify: every roamingNetworkOperator signature of it must be valid.',
            basis:       BASIS_RECOVERY,
            expected:    'refused',
            reason:      `Invalid roamingNetworkOperator signature of the recovery genesis by '${gammaSig.id}': it does not verify!`,
            ...baseRecoveryCase,
            recovery:    canonical(recGenesisForged.full),
            control:     baseRecoveryCase,
        },
        {
            id:          'lifecycle-recovery-refused-genesis-signature-uncertified',
            description: 'Refuses epochRecovery/v1 whose recovery genesis carries, besides the signatures of Alpha and Gamma, one by the signing key of Beta, which the new operator does not certify: the quorum holds, and still every roamingNetworkOperator signature must be valid.',
            basis:       BASIS_RECOVERY,
            expected:    'refused',
            reason:      `Invalid roamingNetworkOperator signature of the recovery genesis by '${betaSig.id}': its key '${betaSig.id}' is not certified by the operator!`,
            ...baseRecoveryCase,
            recovery:    canonical(recGenesisBeta.full),
            control:     baseRecoveryCase,
        },
        {
            id:              'lifecycle-recovery-refused-genesis-signature-algorithm-not-of-new-epoch',
            description:     'Refuses epochRecovery/v1 whose new epoch accepts Ed25519 alone, its recovery genesis signed by Gamma with a signing key of ES256, which its identity key of Ed25519 certifies: the genesis is signed in algorithms of the new epoch.',
            basis:           BASIS_RECOVERY,
            expected:        'refused',
            reason:          `Invalid roamingNetworkOperator signature of the recovery genesis by '${gammaSigES.id}': its algorithm 'ES256' is not permitted by newEpoch!`,
            ...baseRecoveryCase,
            recovery:        canonical(recGenesisES256.full),
            recoveryVersion: canonical(newWithGammaES256.network),
            control:         { ...baseRecoveryCase, recovery: canonical(recGenesisES256Ok.full), recoveryVersion: canonical(newWithGammaES256.network) },
        },
    ];

    // What a recovery is refused for, a table of its own; what its readers of trust anchors, commits, operators and ETags
    // refuse, the control leaves to them.
    const recoveryTable = recoveryRefusals({
        basis:      BASIS_RECOVERY,
        base:       baseRecoveryCase,
        build:      buildRecoveryDoc,
        identified: (more) => {
            const unsigned = { ...without(makeEpoch2Genesis(recPreservedETags), '@id'), ...more };
            return { '@id': sha512(utf8(canonical(unsigned))), ...unsigned };
        },
        newOperatorOf,
        resultOf:   (recovery = recValid, more = {}) => ({
            recoveryDigest:             recovery.digest,
            oldPolicyId:                policyIdOf(trustAnchorJson),
            newPolicyId:                policyIdOf(newAnchorEmbedded),
            newEpoch:                   2,
            anchorWitnesses:            [ 'WITNESS-1', 'WITNESS-2' ],
            signedBySurvivingHolderIds: [ oldHolder0Index ],
            signedByWitnesses:          [ 'WITNESS-1', 'WITNESS-2' ],
            ...more,
        }),
        parts: {
            alphaId, betaId, gammaId, alphaSig, gammaSig, wit1, wit2, wit3,
            alphaSig2:   keyOf('Ed25519', seedOf('lifecycle-alpha-sig-2'),     { holder: 'Alpha', usages: [ 'party' ], notAfter: KEY_END }),
            gammaValues: keyOf('Ed25519', seedOf('lifecycle-gamma-prices'),    { holder: 'Gamma', usages: [ 'priceStatements' ], notAfter: KEY_END }),
            gammaLate:   keyOf('Ed25519', seedOf('lifecycle-gamma-sig-late'),  { holder: 'Gamma', usages: [ 'party' ], notBefore: '2026-10-20T13:15:00.000Z', notAfter: KEY_END }),
            epsilonId:   keyOf('Ed25519', seedOf('lifecycle-epsilon-id'),      { holder: 'Epsilon', notAfter: KEY_END }),
            epsilonSig:  keyOf('Ed25519', seedOf('lifecycle-epsilon-sig'),     { holder: 'Epsilon', usages: [ 'party' ], notAfter: KEY_END }),
            network:          recNetPreserved,
            networkBefore:    net0,
            operatorOfAnchor: operatorJson,
            checkpoint:       cp0Json,
            otherCheckpoint:  cp1Json,
            genesisBefore:    genJson,
            profiles:         ep2Profiles,
            signedAt:         recSignedAt,
            validUntil:       recValidUntil,
        },
    });
    epochRecoveries.push(...recoveryTable.vectors);

    // ---- 5. evidenceChains (16 vectors) -----------------------------------------------------------------------------
    // Long-term checkpoint evidence (P9 of WWCP_POI.TS 0.8.0, verifyCheckpointEvidenceChain; no part of
    // SPECIFICATION.md yet, WWCP_POI3 to follow): the evidence records of section 3 replayed as a chain, each verified
    // at the time an independent observation of it gives, the checkpoints of section 2 with the quorum of DE*RNO, and a
    // local policy bounding when a hash or signature algorithm may create evidence and until when it preserves it. The
    // policy of examples/long-term-evidence.ts of WWCP_POI.TS: sha384 creates until 12:14 and preserves until 12:16.

    const BASIS_CHAIN = `WWCP_POI.TS verifyCheckpointEvidenceChain (P9 of its parity decisions 0.8.0); ${SPEC}, 14.13; no part of SPECIFICATION.md yet`;

    const LIFETIME    = { from: '2026-01-01T00:00:00.000Z', until: '2027-01-01T00:00:00.000Z', renewBefore: '2028-01-01T00:00:00.000Z' };
    const chainPolicy = {
        version:          'example-1',
        hashes: {
            sha256: LIFETIME,
            sha384: { ...LIFETIME, until: '2026-10-20T12:14:00.000Z', renewBefore: '2026-10-20T12:16:00.000Z' },
            sha512: LIFETIME,
        },
        signatures: {
            'Ed25519':   { ...LIFETIME, minPublicKeyBytes: 32 },
            'ES256':     { ...LIFETIME, minPublicKeyBytes: 65 },
            'ML-DSA-65': { ...LIFETIME, minPublicKeyBytes: 1952 },
            'ML-DSA-87': { ...LIFETIME, minPublicKeyBytes: 2592 },
        },
        recordAlgorithms: [ 'ML-DSA-65', 'ML-DSA-87' ],
        witnesses:        [ { witness: 'WITNESS-1', key: canonical(witPq1.json) } ],
    };
    const CHAIN_AT       = '2026-10-20T12:20:00.000Z';
    const OBSERVED_FIRST = '2026-10-20T12:13:00.000Z';
    const OBSERVED_NEXT  = '2026-10-20T12:15:00.000Z';

    /** An independent observation of a record, signatures and all, at a time. */
    const observationOf = (full, observedAt) => ({ observedAt, fullRecordSHA512: sha512(utf8(canonical(full))) });
    const chainCaseOf   = (records, observedAts) => ({
        trustAnchor:  trustAnchorText,
        operator:     canonical(evidenceOperatorJson),
        at:           CHAIN_AT,
        checkpoints:  [ canonical(cp0Json), canonical(cp1Json) ],
        chain:        records.map(full => canonical(full)),
        observations: records.map((full, index) => observationOf(full, observedAts[index])),
        policy:       chainPolicy,
    });

    // What each signature that verified is decided: its algorithm, key, time and the bytes of its public key.
    const PUBLIC_KEY_BYTES = { 'Ed25519': 32, 'ES256': 65, 'ML-DSA-65': 1952, 'ML-DSA-87': 2592 };
    const signedBy         = (key, signedAt, result = 'eligible') => ({ algorithm: key.algorithm, keyId: key.id, signedAt, publicKeyBytes: PUBLIC_KEY_BYTES[key.algorithm], result });
    // A checkpoint of section 2 is signed by Alpha (Ed25519) and Beta (ES256) when created; its witnesses of Ed25519 are not trusted here.
    const checkpointDecisionOf = (cp, protectedThrough) => ({
        checkpointId:     cp['@id'],
        hashAlgorithm:    'sha256',
        protectedThrough,
        holders:          [ 'Alpha', 'Beta' ],
        witnesses:        [],
        signatures:       [ signedBy(alphaSig, cp.createdAt), signedBy(betaSig, cp.createdAt) ],
    });
    // A record of section 3 is signed by Alpha (ML-DSA-65), Beta (ML-DSA-87) and WITNESS-1 (ML-DSA-65) when created.
    const recordDecisionOf = (er, sequence, observedAt, protectedThrough) => ({
        sequence,
        recordDigest:     er.digest,
        observedAt,
        fullRecordSHA512: sha512(utf8(canonical(er.full))),
        hashAlgorithm:    er.unsigned.hashAlgorithm,
        protectedThrough,
        holders:          [ 'Alpha', 'Beta' ],
        witnesses:        [ 'WITNESS-1' ],
        signatures:       [ signedBy(alphaPq, er.unsigned.createdAt), signedBy(betaPq, er.unsigned.createdAt), signedBy(witPq1, er.unsigned.createdAt) ],
    });
    const chainResultOf = (records) => ({
        policyVersion: chainPolicy.version,
        evaluatedAt:   CHAIN_AT,
        checkpoints:   [ checkpointDecisionOf(cp0Json, OBSERVED_FIRST), checkpointDecisionOf(cp1Json, OBSERVED_FIRST) ],
        records:       records.map((er, index) => recordDecisionOf(er, index, [ OBSERVED_FIRST, OBSERVED_NEXT ][index], index + 1 < records.length ? OBSERVED_NEXT : CHAIN_AT)),
    });

    const renewalChainCase = chainCaseOf([ erSha384.full, erSha512OfSha384.full ], [ OBSERVED_FIRST, OBSERVED_NEXT ]);
    const sha512ChainCase  = chainCaseOf([ er0.full, er1Renewal.full ],            [ OBSERVED_FIRST, OBSERVED_NEXT ]);

    // The sha384 record with the signature of Alpha of the sha512 record: well formed, and not a signature of it.
    const erSha384Tampered = { ...erSha384.full, signatures: erSha384.full.signatures.map((signature, index) => index === 0 ? { ...signature, value: er0.full.signatures[0].value } : signature) };
    if (erSha384.full.signatures[0].keyId !== alphaPq.id || er0.full.signatures[0].keyId !== alphaPq.id)
        fail('lifecycle: the first signature of an evidence record is no longer the one of Alpha');

    const withSignatureRule = (algorithm, minPublicKeyBytes) => ({ ...chainPolicy, signatures: { ...chainPolicy.signatures, [algorithm]: { ...chainPolicy.signatures[algorithm], minPublicKeyBytes } } });
    const EVIDENCE_CHAIN = [ 'evidenceChain' ];

    const evidenceChains = [
        {
            id:          'lifecycle-evidence-chain-renewal-sha384-to-sha512',
            description: 'Verifies a chain of a sha384 evidence record observed at 12:13 and its sha512 renewal observed at 12:15, against the policy of examples/long-term-evidence.ts of WWCP_POI.TS: sha384 creates until 12:14 and preserves until 12:16, so the renewal observed at 12:15 keeps it.',
            basis:       BASIS_CHAIN,
            requires:    EVIDENCE_CHAIN,
            expected:    'accepted',
            ...renewalChainCase,
            result:      chainResultOf([ erSha384, erSha512OfSha384 ]),
        },
        {
            id:          'lifecycle-evidence-chain-single-sha512',
            description: 'Verifies a chain of a single sha512 evidence record observed at 12:13, preserving the checkpoints until the evaluation at 12:20.',
            basis:       BASIS_CHAIN,
            requires:    EVIDENCE_CHAIN,
            expected:    'accepted',
            ...chainCaseOf([ er0.full ], [ OBSERVED_FIRST ]),
            result:      chainResultOf([ er0 ]),
        },
        {
            id:          'lifecycle-evidence-chain-renewal-sha512-seq1',
            description: 'Verifies a chain of a sha512 evidence record and its sha512 renewal of sequence 1, observed at 12:13 and 12:15.',
            basis:       BASIS_CHAIN,
            requires:    EVIDENCE_CHAIN,
            expected:    'accepted',
            ...sha512ChainCase,
            result:      chainResultOf([ er0, er1Renewal ]),
        },
        {
            id:          'lifecycle-evidence-chain-revoked-after-signing',
            description: 'Verifies the sha384 to sha512 renewal chain with the ML-DSA-87 key of Beta revoked a millisecond after it signed the renewal: a revocation applies from its instant on, not to what was signed before.',
            basis:       BASIS_CHAIN,
            requires:    EVIDENCE_CHAIN,
            expected:    'accepted',
            ...renewalChainCase,
            policy:      { ...chainPolicy, revocations: [ { keyId: betaPq.id, invalidFrom: '2026-10-20T12:14:00.001Z' } ] },
            result:      chainResultOf([ erSha384, erSha512OfSha384 ]),
        },
        {
            id:           'lifecycle-evidence-chain-refused-late-observation',
            description:  'Refuses the sha384 to sha512 renewal chain whose renewal is observed at 12:16, the renewBefore of sha384: renewal must be observed strictly before it, however early it was signed.',
            basis:        BASIS_CHAIN,
            requires:     EVIDENCE_CHAIN,
            expected:     'refused',
            reason:       'record 0: Hash outside its permitted lifetime',
            ...renewalChainCase,
            observations: [ renewalChainCase.observations[0], { ...renewalChainCase.observations[1], observedAt: chainPolicy.hashes.sha384.renewBefore } ],
            control:      renewalChainCase,
        },
        {
            id:          'lifecycle-evidence-chain-refused-hash-not-in-policy',
            description: 'Refuses the sha384 to sha512 renewal chain against a policy that names no lifetime of sha512: the renewal is created in a hash algorithm the verifier does not permit.',
            basis:       BASIS_CHAIN,
            requires:    EVIDENCE_CHAIN,
            expected:    'refused',
            reason:      'record 1: Hash outside its permitted lifetime',
            ...renewalChainCase,
            policy:      { ...chainPolicy, hashes: without(chainPolicy.hashes, 'sha512') },
            control:     renewalChainCase,
        },
        {
            id:           'lifecycle-evidence-chain-refused-no-observations',
            description:  'Refuses the sha384 to sha512 renewal chain without observations: every record needs one independent observation.',
            basis:        BASIS_CHAIN,
            requires:     EVIDENCE_CHAIN,
            expected:     'refused',
            reason:       'Expected checkpoints and one trusted observation per record',
            ...renewalChainCase,
            observations: [],
            control:      renewalChainCase,
        },
        {
            id:          'lifecycle-evidence-chain-refused-reversed-chain',
            description: 'Refuses the sha384 to sha512 renewal chain given renewal first: the chain is in sequence order, starting at sequence 0.',
            basis:       BASIS_CHAIN,
            requires:    EVIDENCE_CHAIN,
            expected:    'refused',
            reason:      'record 0: Expected uninterrupted evidence starting at sequence zero',
            ...renewalChainCase,
            chain:       [ ...renewalChainCase.chain ].reverse(),
            control:     renewalChainCase,
        },
        {
            id:          'lifecycle-evidence-chain-refused-reversed-checkpoints',
            description: 'Refuses the sha384 to sha512 renewal chain whose checkpoints are given in reverse: they form a line, each following the one before.',
            basis:       BASIS_CHAIN,
            requires:    EVIDENCE_CHAIN,
            expected:    'refused',
            reason:      `The checkpoint '${cp0Json['@id']}' does not follow the checkpoint '${cp1Json['@id']}'!`,
            ...renewalChainCase,
            checkpoints: [ ...renewalChainCase.checkpoints ].reverse(),
            control:     renewalChainCase,
        },
        {
            id:           'lifecycle-evidence-chain-refused-observation-digest',
            description:  'Refuses the sha384 to sha512 renewal chain whose first observation names the SHA-512 of the record without its signatures: an observation is of the full record.',
            basis:        BASIS_CHAIN,
            requires:     EVIDENCE_CHAIN,
            expected:     'refused',
            reason:       'record 0: Missing or contradictory independent observation',
            ...renewalChainCase,
            observations: [ { ...renewalChainCase.observations[0], fullRecordSHA512: sha512(utf8(canonical(erSha384.unsigned))) }, renewalChainCase.observations[1] ],
            control:      renewalChainCase,
        },
        {
            id:          'lifecycle-evidence-chain-refused-ml-dsa-87-key-too-small',
            description: 'Refuses the sha384 to sha512 renewal chain against a policy requiring ML-DSA-87 keys of 2593 bytes: the record signature of Beta (2592 bytes) is denied, and without it the quorum of DE*RNO is missed, which it would reach otherwise.',
            basis:       BASIS_CHAIN,
            requires:    EVIDENCE_CHAIN,
            expected:    'refused',
            reason:      'record 0: Quorum failed after algorithm policy filtering',
            ...renewalChainCase,
            policy:      withSignatureRule('ML-DSA-87', 2593),
            control:     renewalChainCase,
        },
        {
            id:          'lifecycle-evidence-chain-refused-ed25519-key-too-small',
            description: 'Refuses the sha384 to sha512 renewal chain against a policy requiring Ed25519 keys of 33 bytes: the checkpoint signature of Alpha (32 bytes) is denied, and without it the quorum of DE*RNO is missed, which it would reach otherwise.',
            basis:       BASIS_CHAIN,
            requires:    EVIDENCE_CHAIN,
            expected:    'refused',
            reason:      'checkpoint 0: Quorum failed after algorithm policy filtering',
            ...renewalChainCase,
            policy:      withSignatureRule('Ed25519', 33),
            control:     renewalChainCase,
        },
        {
            id:          'lifecycle-evidence-chain-refused-empty-policy-version',
            description: 'Refuses the sha384 to sha512 renewal chain against a policy whose version is empty: a result names the policy it was decided by.',
            basis:       BASIS_CHAIN,
            requires:    EVIDENCE_CHAIN,
            expected:    'refused',
            reason:      'Invalid long-term verification policy',
            ...renewalChainCase,
            policy:      { ...chainPolicy, version: '' },
            control:     renewalChainCase,
        },
        {
            id:          'lifecycle-evidence-chain-refused-witness-required-none-trusted',
            description: 'Refuses the sha384 to sha512 renewal chain against a policy requiring one witness and trusting none: the first checkpoint misses it.',
            basis:       BASIS_CHAIN,
            requires:    EVIDENCE_CHAIN,
            expected:    'refused',
            reason:      'checkpoint 0: Historical checkpoint lacks the locally required RNO/witness quorum',
            ...renewalChainCase,
            policy:      { ...without(chainPolicy, 'witnesses'), requiredWitnesses: 1 },
            control:     renewalChainCase,
        },
        {
            id:           'lifecycle-evidence-chain-refused-wrong-predecessor',
            description:  'Refuses a chain of a sha512 evidence record and a renewal of sequence 1, signed as it is, whose previousRecordDigest is not the digest of the record before; its observation names it as it is.',
            basis:        BASIS_CHAIN,
            requires:     EVIDENCE_CHAIN,
            expected:     'refused',
            reason:       'record 1: Renewal evidence record does not validly chain from previous evidence record!',
            ...sha512ChainCase,
            chain:        [ sha512ChainCase.chain[0], canonical(erBadPrev.full) ],
            observations: [ sha512ChainCase.observations[0], observationOf(erBadPrev.full, OBSERVED_NEXT) ],
            control:      sha512ChainCase,
        },
        {
            id:           'lifecycle-evidence-chain-refused-tampered-record-signature',
            description:  'Refuses the sha384 to sha512 renewal chain whose sha384 record carries, for Alpha, the signature of Alpha of another record; its observation names it as it is: an observation proves the record existed, not that its signatures hold.',
            basis:        BASIS_CHAIN,
            requires:     EVIDENCE_CHAIN,
            expected:     'refused',
            reason:       'record 0: Checkpoint evidence record carries 1 RNO holder signature(s), requiring 2!',
            ...renewalChainCase,
            chain:        [ canonical(erSha384Tampered), renewalChainCase.chain[1] ],
            observations: [ observationOf(erSha384Tampered, OBSERVED_FIRST), renewalChainCase.observations[1] ],
            control:      renewalChainCase,
        },
    ];


    // ---- 6. trustedArchiveSegments (10 vectors) ---------------------------------------------------------------------
    // Trusted archive segments (P10 of WWCP_POI.TS 0.8.0, verifyTrustedArchiveSegment; no part of SPECIFICATION.md yet,
    // WWCP_POI3 to follow): the segments of section 2 verified against checkpoints whose signatures are verified with
    // the quorum of DE*RNO and the witnesses required, forming a continuous line that covers the base, every commit and
    // every batch of archived statements. A later segment may begin at the signed head of a checkpoint: it authenticates
    // its base, whose earlier Merkle tree is not rebuilt.

    const BASIS_TRUSTED = `WWCP_POI.TS verifyTrustedArchiveSegment (P10 of its parity decisions 0.8.0); ${SPEC}, 10.6 & 12.7; no part of SPECIFICATION.md yet`;

    // A checkpoint of revision 3, at a commit after the segment: signed as cp0 and cp1, deterministically (Ed25519, ES256 of RFC 6979).
    const net3      = { ...copyOf(net2), dataSource: 'step-3' };
    const net3ETags = eTagsOf(net3);
    const cs3Body   = {
        roamingNetworkId: 'rn-life',
        createdAt:        '2026-10-20T12:06:00.000Z',
        beforeETags:      net2ETags.slice(0, 2),
        afterETags:       net3ETags.slice(0, 2),
        changes:          [ { kind: 'UpdateProperty', entityType: 'RoamingNetwork', entityId: 'rn-life', propertyName: 'dataSource', newValue: 'step-3' } ],
    };
    const c3Body = {
        '@context':       COMMIT_CONTEXT,
        roamingNetworkId: 'rn-life',
        revision:         3,
        eTags:            net3ETags,
        parentIds:        [ c2Id ],
        changeSet:        { '@id': changeSetIdOf(cs3Body), ...cs3Body },
    };
    const c3Id    = commitIdOf(c3Body, 'sha256');
    const cp2Json = signCheckpoint({
        '@context':       CHECKPOINT_CONTEXT,
        roamingNetworkId: 'rn-life',
        epoch:            1,
        sequence:         2,
        previousId:       cp1Json['@id'],
        commitId:         c3Id,
        revision:         3,
        eTags:            net3ETags,
        commits: {
            '@merkleRoot': mth(sha256Fn, [ commitLeafBytes(c3Id, net3ETags, 3) ]).toString('hex'),
            '@size':       1,
        },
        createdAt: '2026-10-20T12:07:00.000Z',
    }, '2026-10-20T12:07:00.000Z');

    // Segment 2, beginning at commit 1, the head cp0 signed: cp0 authenticates its base, cp1 its commit 2.
    const boundarySegment = {
        '@context': ARCHIVE_SEGMENT_CONTEXT,
        info: {
            '@context':   ARCHIVE_SEGMENT_INFO_CONTEXT,
            number:       2,
            rootId:       c1Id,
            endId:        c2Id,
            fromRevision: 1,
            toRevision:   2,
            size:         1,
            archivedAt:   '2026-10-20T12:06:00.000Z',
            commitIds:    [ c2Id ],
        },
        base: {
            commit:         c1Json,
            roamingNetwork: net1,
        },
        commits: [ c2Json ],
    };

    const TRUSTED_ARCHIVE = [ 'trustedArchive' ];
    const trustedCase = {
        trustAnchor:       trustAnchorText,
        operator:          canonical(operatorJson),
        at:                CHAIN_AT,
        segment:           canonical(unredactedSegment),
        evidence:          [ canonical(cp0Json), canonical(cp1Json) ],
        witnesses:         [],
        requiredWitnesses: 0,
    };
    const coverageOf       = (batches) => ({ supplied: batches, parsed: batches, integrityVerified: batches, authorityVerified: batches, missingCheckpointIds: [] });
    const authorityOf      = (cp, witnessedBy = []) => ({ checkpointId: cp['@id'], signedBy: [ 'Alpha', 'Beta' ], witnessedBy });
    const segment1ResultOf = (redacted, witnessedBy) => ({
        segmentNumber:                 1,
        baseRedacted:                  redacted,
        redactedCommitIds:             redacted ? [ c1Id ] : [],
        verifiedCheckpointIds:         [ cp0Json['@id'], cp1Json['@id'] ],
        archivedPriceCheckpointCount:  1,
        archivedStatusCheckpointCount: 1,
        priceCoverage:                 coverageOf(1),
        statusCoverage:                coverageOf(1),
        uncoveredCommitIds:            [],
        authorities:                   [ authorityOf(cp0Json, witnessedBy), authorityOf(cp1Json, witnessedBy) ],
    });

    const trustedArchiveSegments = [
        {
            id:          'lifecycle-trusted-archive-unredacted',
            description: 'Verifies the unredacted segment 1 with its archived statements of cp0 against cp0 and cp1, each signed by the quorum of DE*RNO: they cover its base, both commits and both batches.',
            basis:       BASIS_TRUSTED,
            requires:    TRUSTED_ARCHIVE,
            expected:    'accepted',
            ...trustedCase,
            result:      segment1ResultOf(false, []),
        },
        {
            id:          'lifecycle-trusted-archive-pre-redacted',
            description: 'Verifies the GDPR-redacted segment 1, its base pruned and commit 1 redacted, against cp0 and cp1, each signed by the quorum of DE*RNO.',
            basis:       BASIS_TRUSTED,
            requires:    TRUSTED_ARCHIVE,
            expected:    'accepted',
            ...trustedCase,
            segment:     canonical(preRedactedSegment),
            result:      segment1ResultOf(true, []),
        },
        {
            id:                'lifecycle-trusted-archive-witnessed',
            description:       'Verifies the unredacted segment 1 against cp0 and cp1, trusting WITNESS-1 and WITNESS-2 and requiring both: every checkpoint is witnessed by them.',
            basis:             BASIS_TRUSTED,
            requires:          TRUSTED_ARCHIVE,
            expected:          'accepted',
            ...trustedCase,
            witnesses:         [ { witness: 'WITNESS-1', key: canonical(wit1.json) }, { witness: 'WITNESS-2', key: canonical(wit2.json) } ],
            requiredWitnesses: 2,
            result:            segment1ResultOf(false, [ 'WITNESS-1', 'WITNESS-2' ]),
        },
        {
            id:          'lifecycle-trusted-archive-boundary-base',
            description: 'Verifies segment 2, beginning at commit 1, against cp0 and cp1: the signed head of cp0 authenticates its base, whose earlier commits Merkle tree is not rebuilt (cp0 stands among the authorities, not among the verified checkpoints), and cp1 covers commit 2.',
            basis:       BASIS_TRUSTED,
            requires:    TRUSTED_ARCHIVE,
            expected:    'accepted',
            ...trustedCase,
            segment:     canonical(boundarySegment),
            result: {
                segmentNumber:                 2,
                baseRedacted:                  false,
                redactedCommitIds:             [],
                verifiedCheckpointIds:         [ cp1Json['@id'] ],
                archivedPriceCheckpointCount:  0,
                archivedStatusCheckpointCount: 0,
                priceCoverage:                 coverageOf(0),
                statusCoverage:                coverageOf(0),
                uncoveredCommitIds:            [],
                authorities:                   [ authorityOf(cp0Json), authorityOf(cp1Json) ],
            },
        },
        {
            id:          'lifecycle-trusted-archive-refused-no-checkpoints',
            description: 'Refuses the unredacted segment 1 given no checkpoint: a trusted archive is proven only by authenticated checkpoints.',
            basis:       BASIS_TRUSTED,
            requires:    TRUSTED_ARCHIVE,
            expected:    'refused',
            reason:      'A trusted archive requires authenticated checkpoints',
            ...trustedCase,
            evidence:    [],
            control:     trustedCase,
        },
        {
            id:          'lifecycle-trusted-archive-refused-uncovered-commit',
            description: 'Refuses the unredacted segment 1 given cp0 alone: commit 2 is covered by no authenticated checkpoint.',
            basis:       BASIS_TRUSTED,
            requires:    TRUSTED_ARCHIVE,
            expected:    'refused',
            reason:      'The authenticated checkpoint line does not cover every archive commit',
            ...trustedCase,
            evidence:    [ canonical(cp0Json) ],
            control:     trustedCase,
        },
        {
            id:          'lifecycle-trusted-archive-refused-batch-without-checkpoint',
            description: 'Refuses the unredacted segment 1 carrying, besides the status statements of cp0, a batch of them naming cp2, which is not given: every archived batch needs an authenticated checkpoint.',
            basis:       BASIS_TRUSTED,
            requires:    TRUSTED_ARCHIVE,
            expected:    'refused',
            reason:      'An archived statement batch lacks an authenticated checkpoint',
            ...trustedCase,
            segment:     canonical({
                ...unredactedSegment,
                checkpointStatusStatements: [ ...unredactedSegment.checkpointStatusStatements, { checkpointId: cp2Json['@id'], statusStatements: [ ssJson ] } ],
            }),
            control:     trustedCase,
        },
        {
            id:          'lifecycle-trusted-archive-refused-head-outside-segment',
            description: 'Refuses the unredacted segment 1 given cp0, cp1 and cp2, which follows cp1, is signed by the quorum of DE*RNO, and names commit 3, which the segment does not hold: every authenticated checkpoint is one of the segment.',
            basis:       BASIS_TRUSTED,
            requires:    TRUSTED_ARCHIVE,
            expected:    'refused',
            reason:      'Authenticated checkpoint head does not match the archive segment',
            ...trustedCase,
            evidence:    [ canonical(cp0Json), canonical(cp1Json), canonical(cp2Json) ],
            control:     trustedCase,
        },
        {
            id:                'lifecycle-trusted-archive-refused-witness-required-none-trusted',
            description:       'Refuses the unredacted segment 1 against cp0 and cp1 requiring one witness and trusting none.',
            basis:             BASIS_TRUSTED,
            requires:          TRUSTED_ARCHIVE,
            expected:          'refused',
            reason:            'Historical checkpoint lacks the locally required RNO/witness quorum',
            ...trustedCase,
            requiredWitnesses: 1,
            control:           trustedCase,
        },
        {
            id:          'lifecycle-trusted-archive-refused-duplicate-checkpoints',
            description: 'Refuses the unredacted segment 1 given cp0 and cp1 twice: the checkpoints form a line, each following the one before.',
            basis:       BASIS_TRUSTED,
            requires:    TRUSTED_ARCHIVE,
            expected:    'refused',
            reason:      `The checkpoint '${cp0Json['@id']}' does not follow the checkpoint '${cp0Json['@id']}'!`,
            ...trustedCase,
            evidence:    [ ...trustedCase.evidence, ...trustedCase.evidence ],
            control:     trustedCase,
        },
    ];

    // Each evidence record, epoch recovery, evidence chain and trusted archive segment verified a second time, of the
    // texts of its vector alone.
    checkAgainstControl('the evidence record', evidenceRecords, evidenceRecordControl);
    checkAgainstControl('the epoch recovery',  epochRecoveries, epochRecoveryControl);
    epochRecoveries.push(...recoveryTable.read);
    checkAgainstControl('the evidence chain',  evidenceChains,  evidenceChainControl);
    checkAgainstControl('the trusted archive segment', trustedArchiveSegments, trustedArchiveSegmentControl);

    void childArrays;

    return vectorFile(
        `${SPEC}, sections 8.4, 8.6, 10.6, 11.6, 12.7 and 14.12-14.14`,
        'General proofs of absence over ordinal-sorted effectiveTree child arrays, GDPR Art. 17 archive redaction and archived checkpoint statements, post-quantum checkpointEvidenceRecord/v1 renewal chains, and witness-anchored emergency epochRecovery/v1 ceremonies.',
        {
            absenceProofs:   ids(absenceProofs,   'poi-lifecycle.json/absenceProofs'),
            archiveSegments: ids(archiveSegments, 'poi-lifecycle.json/archiveSegments'),
            evidenceRecords: ids(evidenceRecords, 'poi-lifecycle.json/evidenceRecords'),
            epochRecoveries: ids(epochRecoveries, 'poi-lifecycle.json/epochRecoveries'),
            evidenceChains:  ids(evidenceChains,  'poi-lifecycle.json/evidenceChains'),
            trustedArchiveSegments: ids(trustedArchiveSegments, 'poi-lifecycle.json/trustedArchiveSegments'),
        }
    );

}
