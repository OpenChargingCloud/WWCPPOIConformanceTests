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

import { CONTEXT, CSHARP, SPEC, TYPESCRIPT, deviation, fail } from '../lib/config.mjs';
import { sha256, utf8 } from '../lib/crypto.mjs';
import { RAW, canonical, hashOf, mth } from '../lib/encoding.mjs';
import { ids, quoted, vectorFile } from '../lib/io.mjs';
import { keyOf, seedOf } from '../lib/poi.mjs';
import { statusRefusals } from './status-refusals.mjs';


// =====================================================================================================================
//  12. Operational status statements, reservation commitments, checkpoint proofs and AFIR availability (12.6, 14.11)
// =====================================================================================================================
//
// Every digest, Merkle audit path, checkpoint signature, point-in-time selection and windowed availability basis-point
// ratio below is derived here from first principles with node:crypto and exact BigInt millisecond arithmetic,
// independent of both WWCP_POI3 and WWCP_POI.TS.

const STATUS_STATEMENT_CONTEXT       = CONTEXT + 'statusStatement/v1';
const STATUS_STATEMENT_PROOF_CONTEXT = CONTEXT + 'statusStatementProof/v1';
const STATUS_RESERVATION_CONTEXT     = CONTEXT + 'statusReservation/v1';
const CHECKPOINT_CONTEXT             = CONTEXT + 'checkpoint/v1';
const CHECKPOINT_SIGNATURE_CONTEXT   = CONTEXT + 'checkpointSignature/v1';

const USABLE_STATUSES = new Set([
    'available',
    'partialAvailable',
    'charging',
    'reserved',
    'waitingForPlugin',
    'pluggedIn',
    'occupied',
]);

const isUsable = (status, adminStatus) =>
    (adminStatus === undefined || adminStatus === 'operational') && USABLE_STATUSES.has(status);

const isoOf = (ms) => new Date(ms).toISOString();

/** RFC 9162 section 2.1.3 Merkle audit path over raw leaf byte strings. */
function auditPathOf(hash, leaves, index) {
    if (leaves.length <= 1)
        return [];
    let k = 1;
    while (k * 2 < leaves.length)
        k *= 2;
    return index < k
        ? [ ...auditPathOf(hash, leaves.slice(0, k), index), mth(hash, leaves.slice(k)).toString('hex') ]
        : [ ...auditPathOf(hash, leaves.slice(k), index - k), mth(hash, leaves.slice(0, k)).toString('hex') ];
}

const ordinal = (a, b) => a < b ? -1 : a > b ? 1 : 0;


export function statusVectors() {

    quoted(SPEC, '### 12.6 Operational status statements', 'section 12.6 of SPECIFICATION.md');
    quoted(SPEC, '### 14.11 Operational status and availability verification', 'section 14.11 of SPECIFICATION.md');
    quoted(SPEC, STATUS_STATEMENT_CONTEXT, 'statusStatement/v1 context in SPECIFICATION.md');
    quoted(SPEC, STATUS_STATEMENT_PROOF_CONTEXT, 'statusStatementProof/v1 context in SPECIFICATION.md');
    quoted(SPEC, STATUS_RESERVATION_CONTEXT, 'statusReservation/v1 context in SPECIFICATION.md');
    quoted('libs/WWCP_POI/WWCP_POI3/Proofs/RoamingNetworkStatusStatement.cs', 'public const String JSONLDContext   = "https://open.charging.cloud/contexts/wwcp/roamingNetwork/statusStatement/v1";', 'RoamingNetworkStatusStatement in WWCP_POI3');
    quoted('libs/WWCP_POI/WWCP_POI3/Verifier/VerifiedStatusAvailability.cs', 'public sealed record VerifiedStatusAvailability', 'VerifiedStatusAvailability in WWCP_POI3');
    quoted('libs/WWCP_POI.TS/src/proofs/statusStatement.ts', "export const STATUS_STATEMENT_CONTEXT = CONTEXT_PREFIX + 'roamingNetwork/statusStatement/v1';", 'StatusStatement in WWCP_POI.TS');
    quoted('libs/WWCP_POI.TS/src/verifier/statusAvailability.ts', 'export function verifyStatusAvailability(', 'verifyStatusAvailability in WWCP_POI.TS');

    const BASIS_STMT  = `${SPEC}, 4.1 & 12.6; WWCP_POI3 RoamingNetworkStatusStatement; WWCP_POI.TS StatusStatement`;
    const BASIS_PIT   = `${SPEC}, 12.6 & 14.11; WWCP_POI3 VerifiedChargingStation.TryVerifyStatusStatements; WWCP_POI.TS verifyStatusStatements`;
    const BASIS_AVAIL = `${SPEC}, 10.1, 12.6 & 14.11; WWCP_POI3 VerifiedStatusAvailability.TryVerify; WWCP_POI.TS verifyStatusAvailability`;

    // Deterministic keys for RNO quorum (Alpha + Beta), CPO DE*GEF, and two independent witnesses.
    const alphaId       = keyOf('Ed25519', seedOf('status-alpha-id'),       { holder: 'Alpha' });
    const betaId        = keyOf('Ed25519', seedOf('status-beta-id'),        { holder: 'Beta' });
    const alphaSigning  = keyOf('Ed25519', seedOf('status-alpha-signing'),  { notAfter: '2027-10-17T00:00:00.000Z', holder: 'Alpha', usages: [ 'party' ] });
    const betaSigning   = keyOf('Ed25519', seedOf('status-beta-signing'),   { notAfter: '2027-10-17T00:00:00.000Z', holder: 'Beta',  usages: [ 'party' ] });

    const cpoEdStatus   = keyOf('Ed25519', seedOf('status-gef-ed25519'),    { usages: [ 'statusStatements' ] });
    const cpoEsWild     = keyOf('ES256',   seedOf('status-gef-es256'));
    const cpoPriceOnly  = keyOf('Ed25519', seedOf('status-gef-price-only'), { usages: [ 'priceStatements' ] });
    const cpoExpiring   = keyOf('Ed25519', seedOf('status-gef-expiring'),   { notAfter: '2026-10-17T18:30:00.000Z', usages: [ 'statusStatements' ] });
    const outsiderCpo   = keyOf('Ed25519', seedOf('status-outsider-cpo'),   { usages: [ 'statusStatements' ] });

    const witness1Key   = keyOf('Ed25519', seedOf('status-witness-1'));
    const witness2Key   = keyOf('ES256',   seedOf('status-witness-2'));

    const inKeyOrder = (keys) => [ ...keys ].sort((l, r) => ordinal(l.id, r.id)).map(k => k.json);

    const signFieldObject = (signer, context, fields) => {
        const input = canonical({ '@context': context, algorithm: signer.algorithm, keyId: signer.id, ...fields });
        return { algorithm: signer.algorithm, keyId: signer.id, value: signer.sign(input) };
    };

    const makeKeyStatement = () => {
        const fields = {
            roamingNetworkId:         'rn1',
            roamingNetworkOperatorId: 'DE*RNO',
            identityKeys:             inKeyOrder([ alphaId, betaId ]),
            minConsensus:             2,
            signedAt:                 '2026-10-17T00:00:00.000Z',
            validUntil:               '2026-11-16T00:00:00.000Z',
        };
        return {
            ...fields,
            signatures: [ alphaId, betaId ].map(signer => signFieldObject(signer, CONTEXT + 'keyStatement/v3', fields)),
        };
    };

    const makeCertificate = (signing, certifier) => {
        const fields = {
            roamingNetworkOperatorId: 'DE*RNO',
            signedAt:                 '2026-10-17T00:00:00.000Z',
            signingKey:               signing.json,
        };
        return { ...fields, ...signFieldObject(certifier, CONTEXT + 'signingKeyCertificate/v2', fields) };
    };

    const commitId = sha256(utf8('WWCPPOIConformanceTests: commit of poi-status.json'));

    function buildStationProof(cpoKeys = [ cpoEdStatus, cpoEsWild ]) {
        const evse1    = { '@id': 'DE*GEF*E1*1', maxPower: 22000, maxVoltage: { [RAW]: '230.5' }, created: '2026-01-01T00:00:00.000Z', lastChange: '2026-01-01T00:00:00.000Z' };
        const evse2    = { '@id': 'DE*GEF*E1*2', maxPower: 22000, created: '2026-01-01T00:00:00.000Z', lastChange: '2026-01-01T00:00:00.000Z' };
        const leafOf   = (entity) => ({ '@size': 1, '@leaves': [ { '@index': 0, '@auditPath': [], '@entity': entity } ] });
        const station  = { '@id': 'DE*GEF*S1', created: '2026-01-01T00:00:00.000Z', lastChange: '2026-01-01T00:00:00.000Z', EVSEs: [ evse1, evse2 ] };
        const pool     = { '@id': 'DE*GEF*P1', created: '2026-01-01T00:00:00.000Z', lastChange: '2026-01-01T00:00:00.000Z', chargingStations: leafOf(station) };
        const operator = {
            '@id':          'DE*GEF',
            name:           { en: "Charging Station Operator 'DE*GEF'" },
            signingKeys:    inKeyOrder(cpoKeys),
            created:        '2026-01-01T00:00:00.000Z',
            lastChange:     '2026-01-01T00:00:00.000Z',
            chargingPools:  leafOf(pool),
        };
        const rno = {
            '@id':                   'DE*RNO',
            name:                    { en: 'Roaming Network Operator' },
            minConsensus:            2,
            keyStatement:            makeKeyStatement(),
            signingKeyCertificates:  [ makeCertificate(alphaSigning, alphaId), makeCertificate(betaSigning, betaId) ],
            identityKeys:            inKeyOrder([ alphaId, betaId ]),
            created:                 '2026-01-01T00:00:00.000Z',
            lastChange:              '2026-01-01T00:00:00.000Z',
        };
        const network = {
            '@context':                 CONTEXT + 'v1',
            '@id':                      'rn1',
            name:                       { en: 'Example' },
            created:                    '2026-01-01T00:00:00.000Z',
            lastChange:                 '2026-01-01T00:00:00.000Z',
            operator:                   rno,
            chargingStationOperators:   leafOf(operator),
        };

        const sha = hashOf('sha256');
        const digestEntity = (skel) => sha256(Buffer.concat([ Buffer.of(0), utf8(canonical(skel)) ]));
        const evseRoot     = mth(sha, [ evse1, evse2 ].map(e => utf8(canonical(e)))).toString('hex');
        const stationD     = digestEntity({ ...station,  EVSEs:                    { '@merkleRoot': evseRoot, '@size': 2 } });
        const poolD        = digestEntity({ ...pool,     chargingStations:         { '@merkleRoot': stationD, '@size': 1 } });
        const operatorD    = digestEntity({ ...operator, chargingPools:            { '@merkleRoot': poolD,    '@size': 1 } });
        const root         = digestEntity({ ...network,  chargingStationOperators: { '@merkleRoot': operatorD, '@size': 1 } });

        const attest = (signer) => {
            const fields = {
                roamingNetworkId: 'rn1',
                commitId,
                revision:         1,
                eTag:             [ 'effectiveTree', 'sha256', 'hex', root ],
                role:             'roamingNetworkOperator',
                signer:           'DE*RNO',
                signedAt:         '2026-10-17T17:55:00.000Z',
                validUntil:       '2026-10-17T20:00:00.000Z',
            };
            return { ...fields, ...signFieldObject(signer, CONTEXT + 'attestation/v1', fields) };
        };

        return {
            root,
            proofText: canonical({
                '@context':       CONTEXT + 'proof/v1',
                hashAlgorithm:    'sha256',
                commitId,
                revision:         1,
                roamingNetwork:   network,
                attestations:     [ attest(alphaSigning), attest(betaSigning) ],
            }),
        };
    }

    const trustAnchorText = canonical({
        '@id':          'rn1',
        '@context':     CONTEXT + 'trustAnchor/v2',
        urls:           [ 'https://hub.example/poi/RNs/rn1' ],
        keys:           [ alphaId.id, betaId.id ],
        minConsensus:   2,
        name:           { en: 'Example' },
    });

    const defaultProof   = buildStationProof([ cpoEdStatus, cpoEsWild ]);
    const expiringProof  = buildStationProof([ cpoExpiring ]);

    function makeStatusStatement({
        roamingNetworkId = 'rn1',
        entityType       = 'EVSE',
        entityId         = 'DE*GEF*E1*1',
        status           = 'available',
        adminStatus,
        reservation,
        validFrom        = '2026-10-17T18:00:00.000Z',
        validUntil,
        sequence         = 0,
        previous,
        after,
        role             = 'chargingStationOperator',
        signer           = 'DE*GEF',
        signedAt         = validFrom,
        key              = cpoEdStatus,
    } = {}) {
        const content = {
            '@context': STATUS_STATEMENT_CONTEXT,
            roamingNetworkId,
            entityType,
            entityId,
            status,
            ...(adminStatus === undefined ? {} : { adminStatus }),
            ...(reservation === undefined ? {} : { reservation }),
            validFrom,
            ...(validUntil  === undefined ? {} : { validUntil }),
            sequence,
            ...(previous    === undefined ? {} : { previous }),
            ...(after       === undefined ? {} : { after }),
            role,
            signer,
            signedAt,
        };
        const sigInput = {
            ...content,
            algorithm: key.algorithm,
            keyId:     key.id,
        };
        const sigText = canonical(sigInput);
        const full    = {
            ...sigInput,
            value: key.sign(sigText),
        };
        const text    = canonical(full);
        const digest  = sha256(utf8(sigText));
        return { json: full, text, digest, key };
    }

    function buildCheckpointAndProofs(statements, {
        createdAt  = '2026-10-17T19:00:00.000Z',
        rnoSigners = [ alphaSigning, betaSigning ],
        witnesses  = [],
        content: changes = {},
        signatures: given,
    } = {}) {
        const ordered = [ ...statements ].sort((l, r) =>
            ordinal(l.json.entityType, r.json.entityType) ||
            ordinal(l.json.entityId,   r.json.entityId)   ||
            l.json.sequence - r.json.sequence             ||
            ordinal(l.digest,          r.digest));

        const sha        = hashOf('sha256');
        const leafBytes  = ordered.map(s => Buffer.from(s.digest, 'hex'));
        const statusRoot = mth(sha, leafBytes).toString('hex');
        const commitsRoot = mth(sha, [ utf8('commit-0') ]).toString('hex');

        const content = {
            '@context':       CHECKPOINT_CONTEXT,
            roamingNetworkId: 'rn1',
            epoch:            1,
            sequence:         0,
            commitId,
            revision:         1,
            eTags:            [ [ 'effectiveTree', 'sha256', 'hex', defaultProof.root ] ],
            commits:          { '@merkleRoot': commitsRoot, '@size': 1 },
            statusStatements: { '@merkleRoot': statusRoot,  '@size': ordered.length },
            createdAt,
            ...changes,
        };
        for (const property of Object.keys(content))
            if (content[property] === undefined)
                delete content[property];

        const cpId     = sha256(utf8(canonical(content)));
        const cpWithId = { '@id': cpId, ...content };

        const signCheckpoint = (role, signerName, key, signedAt = createdAt, signs = key) => {
            const sigInput = {
                '@context': CHECKPOINT_SIGNATURE_CONTEXT,
                algorithm:  key.algorithm,
                keyId:      key.id,
                role,
                signedAt,
                ...(signerName === undefined ? {} : { signer: signerName }),
                checkpoint: cpWithId,
            };
            return {
                role,
                ...(signerName === undefined ? {} : { signer: signerName }),
                signedAt,
                algorithm: key.algorithm,
                keyId:     key.id,
                value:     signs.sign(canonical(sigInput)),
            };
        };

        const signatures = given !== undefined ? given.map(({ role, signer, key, signedAt, signs }) => signCheckpoint(role, signer, key, signedAt, signs)) : [
            ...rnoSigners.map(k => signCheckpoint('roamingNetworkOperator', 'DE*RNO', k)),
            ...witnesses.map(w  => signCheckpoint('witness', w.id, w.key)),
        ];

        const checkpoint = { ...cpWithId, signatures };
        const proofs     = ordered.map((s, idx) => ({
            '@context':      STATUS_STATEMENT_PROOF_CONTEXT,
            checkpointId:    cpId,
            statusStatement: s.json,
            '@index':        idx,
            '@size':         ordered.length,
            '@auditPath':    auditPathOf(sha, leafBytes, idx),
        }));

        return { cpId, checkpoint, proofs };
    }

    /** Independent BigInt interval evaluation matching SPECIFICATION.md section 14.11. */
    function computeExpectedAvailability({ entityType, entityId, windowStart, windowEnd, statements, checkpointIds = [], witnessedBy = [], minBps = 0, requireCompleteCoverage = false }) {
        const wStartMs = Date.parse(windowStart);
        const wEndMs   = Date.parse(windowEnd);
        const totalMs  = wEndMs - wStartMs;
        const ordered  = [ ...statements ].sort((a, b) => a.json.sequence - b.json.sequence);

        let upMs      = 0;
        let downMs    = 0;
        let unknownMs = 0;
        let cursorMs  = wStartMs;
        const timeline = [];

        for (let i = 0; i < ordered.length; i++) {
            const s        = ordered[i];
            const sStartMs = Date.parse(s.json.validFrom);
            let effEndMs   = Number.MAX_SAFE_INTEGER;
            if (i + 1 < ordered.length)
                effEndMs = Math.min(effEndMs, Date.parse(ordered[i + 1].json.validFrom));
            if (s.json.validUntil !== undefined)
                effEndMs = Math.min(effEndMs, Date.parse(s.json.validUntil));
            if (s.key.json.notAfter !== undefined)
                effEndMs = Math.min(effEndMs, Date.parse(s.key.json.notAfter));
            if (effEndMs < sStartMs)
                effEndMs = sStartMs;

            const segStartMs = Math.max(wStartMs, sStartMs);
            const segEndMs   = Math.min(wEndMs,   effEndMs);
            if (segEndMs <= segStartMs)
                continue;

            if (segStartMs > cursorMs) {
                const gapMs = segStartMs - cursorMs;
                unknownMs += gapMs;
                timeline.push({
                    from:           isoOf(cursorMs),
                    until:          isoOf(segStartMs),
                    durationMs:     gapMs,
                    classification: 'unknown',
                });
            }

            const durMs  = segEndMs - segStartMs;
            const usable = isUsable(s.json.status, s.json.adminStatus);
            if (usable)
                upMs += durMs;
            else
                downMs += durMs;

            timeline.push({
                from:            isoOf(segStartMs),
                until:           isoOf(segEndMs),
                durationMs:      durMs,
                classification:  usable ? 'up' : 'down',
                status:          s.json.status,
                ...(s.json.adminStatus === undefined ? {} : { adminStatus: s.json.adminStatus }),
                statementDigest: s.digest,
            });

            cursorMs = segEndMs;
        }

        if (cursorMs < wEndMs) {
            const gapMs = wEndMs - cursorMs;
            unknownMs += gapMs;
            timeline.push({
                from:           isoOf(cursorMs),
                until:          isoOf(wEndMs),
                durationMs:     gapMs,
                classification: 'unknown',
            });
        }

        if (upMs + downMs + unknownMs !== totalMs)
            fail('status availability generator invariant violated: upMs + downMs + unknownMs !== totalMs');

        const availabilityBasisPoints = Number((BigInt(upMs) * 10_000n) / BigInt(totalMs));
        const meetsTarget             = (!requireCompleteCoverage || unknownMs === 0) &&
                                        (BigInt(upMs) * 10_000n >= BigInt(minBps) * BigInt(totalMs));

        return {
            entityType,
            entityId,
            windowStart,
            windowEnd,
            totalMs,
            upMs,
            downMs,
            unknownMs,
            availabilityBasisPoints,
            meetsTarget,
            checkpointAnchored: checkpointIds.length > 0,
            checkpointIds:      [ ...checkpointIds ].sort(ordinal),
            witnessedBy:        [ ...witnessedBy ].sort(ordinal),
            timeline,
        };
    }

    // =================================================================================================================
    //  12a. Standalone StatusStatement parsing, key usage, signature & reservation commitment vectors
    // =================================================================================================================

    const statements = [];

    const stmtResult = (s) => ({
        digest:     s.digest,
        entityType: s.json.entityType,
        entityId:   s.json.entityId,
        sequence:   s.json.sequence,
        status:     s.json.status,
        ...(s.json.adminStatus === undefined ? {} : { adminStatus: s.json.adminStatus }),
        usable:     isUsable(s.json.status, s.json.adminStatus),
        ...(s.json.reservation === undefined ? {} : {
            reservationId: s.json.reservation.reservationId,
            ...(s.json.reservation.expiresAt           === undefined ? {} : { expiresAt:           s.json.reservation.expiresAt }),
            ...(s.json.reservation.eMobilityProviderId === undefined ? {} : { eMobilityProviderId: s.json.reservation.eMobilityProviderId }),
            ...(s.json.reservation.holderCommitment    === undefined ? {} : { holderCommitment:    s.json.reservation.holderCommitment }),
        }),
    });

    const addStmtAccepted = (id, description, s, keys = [ cpoEdStatus, cpoEsWild ]) => {
        statements.push({
            id,
            expected:           'accepted',
            basis:              BASIS_STMT,
            description,
            roamingNetworkId:   'rn1',
            operatorId:         'DE*GEF',
            statement:          s.text,
            signingKeys:        keys.map(k => canonical(k.json)),
            result:             stmtResult(s),
        });
    };

    const addStmtRefused = (id, description, reason, badCase, controlStmt, controlKeys = [ cpoEdStatus, cpoEsWild ], more = {}) => {
        const control = {
            roamingNetworkId: 'rn1',
            operatorId:       'DE*GEF',
            statement:        controlStmt.text,
            signingKeys:      controlKeys.map(k => canonical(k.json)),
        };
        const candidate = {
            roamingNetworkId: badCase.roamingNetworkId ?? 'rn1',
            operatorId:       badCase.operatorId       ?? 'DE*GEF',
            statement:        badCase.statement,
            signingKeys:      (badCase.signingKeys ?? controlKeys).map(k => canonical(k.json)),
        };
        if (JSON.stringify(candidate) === JSON.stringify(control))
            fail(`${id}: refusal is identical to control`);
        statements.push({
            id,
            expected: 'refused',
            basis:    BASIS_STMT,
            description,
            ...(typeof reason === 'string' ? { reason } : { reasons: reason }),
            ...candidate,
            control,
            ...more,
        });
    };

    const holderCommitment = sha256(utf8('nonce-2026-10-17:DE-EMP-C1234567'));

    const stEvseAvailable = makeStatusStatement({
        entityType:  'EVSE',
        entityId:    'DE*GEF*E1*1',
        status:      'available',
        adminStatus: 'operational',
        validFrom:   '2026-10-17T18:00:00.000Z',
        sequence:    0,
        key:         cpoEdStatus,
    });

    const stEvseReserved = makeStatusStatement({
        entityType:  'EVSE',
        entityId:    'DE*GEF*E1*1',
        status:      'reserved',
        adminStatus: 'operational',
        reservation: {
            reservationId:       'RES-2026-0042',
            expiresAt:           '2026-10-17T18:30:00.000Z',
            eMobilityProviderId: 'DE-EMP',
            holderCommitment,
        },
        validFrom:   '2026-10-17T18:05:00.000Z',
        validUntil:  '2026-10-17T18:30:00.000Z',
        sequence:    1,
        previous:    stEvseAvailable.digest,
        key:         cpoEsWild,
    });

    const stStationPartial = makeStatusStatement({
        entityType:  'ChargingStation',
        entityId:    'DE*GEF*S1',
        status:      'partialAvailable',
        adminStatus: 'operational',
        validFrom:   '2026-10-17T18:00:00.000Z',
        sequence:    0,
        key:         cpoEdStatus,
    });

    const stPoolOutOfService = makeStatusStatement({
        entityType:  'ChargingPool',
        entityId:    'DE*GEF*P1',
        status:      'outOfService',
        adminStatus: 'outOfService',
        validFrom:   '2026-10-17T18:00:00.000Z',
        sequence:    0,
        key:         cpoEdStatus,
    });

    const stEvseDoorOpen = makeStatusStatement({
        entityType:  'EVSE',
        entityId:    'DE*GEF*E1*1',
        status:      'doorNotClosed',
        adminStatus: 'operational',
        validFrom:   '2026-10-17T18:10:00.000Z',
        sequence:    0,
        key:         cpoEdStatus,
    });

    addStmtAccepted('status-stmt-evse-available-ed25519',   'EVSE available/operational status statement signed by an Ed25519 CPO key scoped to statusStatements.', stEvseAvailable);
    addStmtAccepted('status-stmt-evse-reserved-es256',      'EVSE reserved status statement with privacy-preserving holderCommitment and expiresAt, signed with deterministic RFC 6979 ES256.', stEvseReserved);
    addStmtAccepted('status-stmt-station-partial-available', 'ChargingStation partialAvailable/operational status statement.', stStationPartial);
    addStmtAccepted('status-stmt-pool-out-of-service',      'ChargingPool outOfService/outOfService status statement (usable = false).', stPoolOutOfService);
    addStmtAccepted('status-stmt-evse-door-not-closed',     'EVSE doorNotClosed status statement (EVSE-specific fault status, usable = false).', stEvseDoorOpen);

    // The e-mobility provider of a reservation in its canonical form alone, DE-EMP (D32): WWCP_POI3 compares it with the
    // form it read, so that it takes DE*EMP and DEEMP as well.
    quoted(SPEC, 'written in canonical form (`DE-EMP`)', 'that the e-mobility provider of a reservation is written in canonical form');
    for (const [ id, written, what ] of [ [ 'star', 'DE*EMP', 'with a star' ], [ 'without-separator', 'DEEMP', 'without a separator' ] ])
        addStmtRefused(
            `status-stmt-refuse-provider-id-${id}`,
            `Refuses a reservation naming its e-mobility provider ${what}, ${written}: it is written in canonical form, DE-EMP.`,
            'The eMobilityProviderId of a status reservation must be a canonical e-mobility provider identification!',
            {
                statement: makeStatusStatement({
                    entityType:  'EVSE',
                    entityId:    'DE*GEF*E1*1',
                    status:      'reserved',
                    adminStatus: 'operational',
                    reservation: { reservationId: 'RES-2026-0042', expiresAt: '2026-10-17T18:30:00.000Z', eMobilityProviderId: written, holderCommitment },
                    validFrom:   '2026-10-17T18:05:00.000Z',
                    validUntil:  '2026-10-17T18:30:00.000Z',
                    sequence:    1,
                    previous:    stEvseAvailable.digest,
                    key:         cpoEsWild,
                }).text,
            },
            stEvseReserved);

    addStmtRefused(
        'status-stmt-refuse-reservation-when-not-reserved',
        'Refuses a reservation object when status is available rather than reserved.',
        "only when its status is 'reserved'",
        { statement: makeStatusStatement({ status: 'available', reservation: { reservationId: 'RES-BAD' } }).text },
        stEvseReserved
    );

    addStmtRefused(
        'status-stmt-refuse-embedded-reservation-context',
        'Refuses an embedded reservation object that carries @context.',
        "An embedded status reservation must not carry '@context'!",
        {
            statement: makeStatusStatement({
                status:      'reserved',
                reservation: { '@context': STATUS_RESERVATION_CONTEXT, reservationId: 'RES-CTX' },
                validFrom:   '2026-10-17T18:05:00.000Z',
                validUntil:  '2026-10-17T18:30:00.000Z',
                sequence:    1,
                previous:    stEvseAvailable.digest,
            }).text,
        },
        stEvseReserved
    );

    addStmtRefused(
        'status-stmt-refuse-invalid-holder-commitment',
        'Refuses a reservation holderCommitment that is not 64 lowercase hexadecimal digits.',
        '64 lowercase hexadecimal digits',
        {
            statement: makeStatusStatement({
                status:      'reserved',
                reservation: { reservationId: 'RES-HEX', holderCommitment: 'ABCDEF' },
                validFrom:   '2026-10-17T18:05:00.000Z',
                validUntil:  '2026-10-17T18:30:00.000Z',
                sequence:    1,
                previous:    stEvseAvailable.digest,
            }).text,
        },
        stEvseReserved
    );

    addStmtRefused(
        'status-stmt-refuse-reservation-expires-after-valid-until',
        'Refuses a reservation whose expiresAt exceeds the statement validUntil.',
        'The reservation expiresAt must not be after validUntil!',
        {
            statement: makeStatusStatement({
                status:      'reserved',
                reservation: { reservationId: 'RES-LATE', expiresAt: '2026-10-17T18:35:00.000Z' },
                validFrom:   '2026-10-17T18:05:00.000Z',
                validUntil:  '2026-10-17T18:30:00.000Z',
                sequence:    1,
                previous:    stEvseAvailable.digest,
            }).text,
        },
        stEvseReserved
    );

    addStmtRefused(
        'status-stmt-refuse-evse-only-status-on-station',
        'Refuses EVSE-only status doorNotClosed on a ChargingStation status statement.',
        'Missing or invalid operational status of the ChargingStation status statement!',
        {
            statement: makeStatusStatement({
                entityType: 'ChargingStation',
                entityId:   'DE*GEF*S1',
                status:     'doorNotClosed',
            }).text,
        },
        stStationPartial
    );

    addStmtRefused(
        'status-stmt-refuse-valid-from-before-signed-at',
        'Refuses a status statement whose validFrom precedes signedAt.',
        'A status statement is not valid before it was signed!',
        {
            statement: makeStatusStatement({
                validFrom: '2026-10-17T17:59:00.000Z',
                signedAt:  '2026-10-17T18:00:00.000Z',
            }).text,
        },
        stEvseAvailable
    );

    addStmtRefused(
        'status-stmt-refuse-valid-until-not-after-valid-from',
        'Refuses a status statement whose validUntil equals validFrom (empty interval).',
        'valid until after it is valid from',
        {
            statement: makeStatusStatement({
                validFrom:  '2026-10-17T18:00:00.000Z',
                validUntil: '2026-10-17T18:00:00.000Z',
            }).text,
        },
        stEvseAvailable
    );

    addStmtRefused(
        'status-stmt-refuse-price-only-key-usage',
        'Refuses a status statement signed with a CPO key restricted to priceStatements.',
        `The signing key '${cpoPriceOnly.id}' of the charging station operator 'DE*GEF' may not sign 'statusStatements', only 'priceStatements'!`,
        {
            statement:   makeStatusStatement({ key: cpoPriceOnly }).text,
            signingKeys: [ cpoPriceOnly ],
        },
        stEvseAvailable
    );

    addStmtRefused(
        'status-stmt-refuse-tampered-signature',
        'Refuses a status statement whose status was altered after signing.',
        'The signature of the status statement is invalid:',
        {
            statement: canonical({ ...stEvseAvailable.json, status: 'charging' }),
        },
        stEvseAvailable
    );

    addStmtRefused(
        'status-stmt-refuse-signer-mismatch',
        'Refuses a status statement of DE*GEF*E1*1 claiming signer DE*XYZ.',
        "is signed by its operator 'DE*GEF'",
        {
            statement: makeStatusStatement({ signer: 'DE*XYZ', key: outsiderCpo }).text,
        },
        stEvseAvailable
    );

    // ---- The chain of an entity (12.6, 12.1): previous absent iff sequence == 0, else 64 lowercase hex digits;
    //      sequence 0..2^53 − 1.
    quoted(SPEC, '`sequence` (`0`..`2^53 − 1`), `previous` (absent iff `sequence == 0`, else 64', 'the sequence and previous of a status statement');

    const chainedTo = (fields) => makeStatusStatement({ validFrom: '2026-10-17T18:05:00.000Z', sequence: 1, previous: stEvseAvailable.digest, ...fields });
    const stEvseCharging = chainedTo({ status: 'charging', adminStatus: 'operational' });
    addStmtAccepted('status-stmt-evse-charging-after-available', 'EVSE charging status statement of the sequence 1, naming the digest of the available statement of the sequence 0 as previous.', stEvseCharging);

    addStmtRefused(
        'status-stmt-refuse-previous-at-sequence-0',
        'Refuses the first status statement of an entity, of the sequence 0, naming a previous digest. Without one, it is taken.',
        'A status statement names the digest of the one before it, unless it is the first one of its entity!',
        { statement: makeStatusStatement({ adminStatus: 'operational', previous: stEvseDoorOpen.digest }).text },
        stEvseAvailable
    );

    addStmtRefused(
        'status-stmt-refuse-missing-previous',
        'Refuses a status statement of the sequence 1 naming no previous digest. Naming the one of the sequence 0, it is taken.',
        'A status statement names the digest of the one before it, unless it is the first one of its entity!',
        { statement: chainedTo({ status: 'charging', adminStatus: 'operational', previous: undefined }).text },
        stEvseCharging
    );

    addStmtRefused(
        'status-stmt-refuse-previous-uppercase',
        'Refuses a status statement naming its previous digest in uppercase hexadecimal digits. In lowercase, it is taken.',
        'The digest of the statement before must be 64 lowercase hexadecimal digits!',
        { statement: chainedTo({ status: 'charging', adminStatus: 'operational', previous: stEvseAvailable.digest.toUpperCase() }).text },
        stEvseCharging
    );

    for (const [ id, sequence, what ] of [ [ 'negative', -1, 'of the sequence -1' ], [ 'above-2-53', { [RAW]: '9007199254740992' }, 'of the sequence 2^53, one above the greatest, 2^53 − 1' ] ])
        addStmtRefused(
            `status-stmt-refuse-sequence-${id}`,
            `Refuses a status statement ${what}. Of the sequence 1, it is taken.`,
            'Missing or invalid sequence!',
            { statement: chainedTo({ status: 'charging', adminStatus: 'operational', sequence }).text },
            stEvseCharging
        );

    // ---- What a status statement and its reservation are (12.6): exact properties, entity types, administrative
    //      statuses by entity type, the role, `after` a checkpoint identification.
    quoted(SPEC, '`"outOfService"`, `"planned"`, `"unknown"`, `"unspecified"` (and `"blocked"` for', 'that blocked is an administrative status of an EVSE alone');

    const stEvseBlocked = makeStatusStatement({ status: 'blocked', adminStatus: 'blocked', validFrom: '2026-10-17T18:20:00.000Z' });
    addStmtAccepted('status-stmt-evse-blocked-admin-status', 'EVSE blocked/blocked status statement: blocked is an administrative status of an EVSE (usable = false).', stEvseBlocked);

    addStmtRefused(
        'status-stmt-refuse-blocked-admin-status-on-station',
        'Refuses a ChargingStation status statement of the administrative status blocked, which only an EVSE has. Of operational, it is taken.',
        'Invalid administrative status of the ChargingStation status statement!',
        { statement: makeStatusStatement({ entityType: 'ChargingStation', entityId: 'DE*GEF*S1', status: 'partialAvailable', adminStatus: 'blocked' }).text },
        stStationPartial
    );

    addStmtRefused(
        'status-stmt-refuse-unknown-admin-status',
        'Refuses an EVSE status statement of the administrative status closed, which is none. Of operational, it is taken.',
        'Invalid administrative status of the EVSE status statement!',
        { statement: makeStatusStatement({ adminStatus: 'closed' }).text },
        stEvseAvailable
    );

    addStmtRefused(
        'status-stmt-refuse-entity-type-operator',
        'Refuses a status statement of the entity type ChargingStationOperator: a status statement is one of a charging pool, a charging station or an EVSE.',
        'The entity type of a status statement must be ChargingPool, ChargingStation or EVSE!',
        { statement: makeStatusStatement({ entityType: 'ChargingStationOperator', entityId: 'DE*GEF', adminStatus: 'operational' }).text },
        stEvseAvailable
    );

    addStmtRefused(
        'status-stmt-refuse-unknown-property',
        'Refuses a status statement carrying a property it does not have, location. Without it, it is taken.',
        "Unknown property 'location' of a status statement!",
        { statement: (() => { const { value, ...rest } = stEvseAvailable.json; return canonical({ ...rest, location: 'Jena', value }); })() },
        stEvseAvailable
    );

    addStmtRefused(
        'status-stmt-refuse-after-not-a-checkpoint',
        "Refuses a status statement made after the checkpoint 'latest', which is no checkpoint identification. Made after one, it is taken.",
        'The checkpoint a status statement was made after must be a checkpoint identification!',
        { statement: makeStatusStatement({ adminStatus: 'operational', after: 'latest' }).text },
        stEvseAvailable
    );

    const stEvseReservedMinimal = chainedTo({ status: 'reserved', adminStatus: 'operational', reservation: { reservationId: 'RES-2026-0043' }, validUntil: '2026-10-17T18:30:00.000Z', after: sha256(utf8('a checkpoint of rn1')) });
    addStmtAccepted('status-stmt-evse-reserved-minimal-after-checkpoint', 'EVSE reserved status statement whose reservation names its reservationId alone, made after a checkpoint it names.', stEvseReservedMinimal);

    const reservedWith = (reservation) => chainedTo({ status: 'reserved', adminStatus: 'operational', reservation, validUntil: '2026-10-17T18:30:00.000Z', after: sha256(utf8('a checkpoint of rn1')) }).text;

    for (const [ id, reservationId, what ] of [ [ 'empty', '', 'empty' ], [ 'whitespace', ' RES-2026-0043', 'beginning with a space' ] ])
        addStmtRefused(
            `status-stmt-refuse-reservation-id-${id}`,
            `Refuses a reservation whose reservationId is ${what}. Of RES-2026-0043, it is taken.`,
            'Invalid reservation of the status statement: A status reservation requires a non-empty reservationId without leading or trailing whitespace!',
            { statement: reservedWith({ reservationId }) },
            stEvseReservedMinimal
        );

    addStmtRefused(
        'status-stmt-refuse-reservation-unknown-property',
        'Refuses a reservation carrying a property it does not have, contractId. Without it, it is taken.',
        "Invalid reservation of the status statement: Unknown property 'contractId' of a status reservation!",
        { statement: reservedWith({ reservationId: 'RES-2026-0043', contractId: 'DE-EMP-C1234567' }) },
        stEvseReservedMinimal
    );

    addStmtRefused(
        'status-stmt-refuse-reservation-expires-before-valid-from',
        'Refuses a reservation expiring a minute before the statement is valid from. Naming no expiresAt, it is taken.',
        'The reservation expiresAt must not be before validFrom!',
        { statement: reservedWith({ reservationId: 'RES-2026-0043', expiresAt: '2026-10-17T18:04:00.000Z' }) },
        stEvseReservedMinimal
    );

    addStmtRefused(
        'status-stmt-refuse-reservation-expires-at-without-milliseconds',
        'Refuses a reservation whose expiresAt is written without milliseconds. Naming no expiresAt, it is taken.',
        'Invalid reservation of the status statement: The expiresAt of a status reservation must be written as yyyy-MM-ddTHH:mm:ss.fffZ!',
        { statement: reservedWith({ reservationId: 'RES-2026-0043', expiresAt: '2026-10-17T18:30:00Z' }) },
        stEvseReservedMinimal
    );

    addStmtRefused(
        'status-stmt-refuse-role',
        'Refuses a status statement signed in the role eMobilityProvider: a status statement is signed in the role chargingStationOperator.',
        "A status statement is signed in the role 'chargingStationOperator'!",
        { statement: makeStatusStatement({ adminStatus: 'operational', role: 'eMobilityProvider' }).text },
        stEvseAvailable
    );


    // =================================================================================================================
    //  12b. Point-in-time station status verification (verifyStatusStatements / TryVerifyStatusStatements)
    // =================================================================================================================

    const pointInTime = [];

    const makePitEntry = (s) => ({
        key:        `${s.json.entityType}:${s.json.entityId}`,
        entityType: s.json.entityType,
        entityId:   s.json.entityId,
        sequence:   s.json.sequence,
        status:     s.json.status,
        ...(s.json.adminStatus === undefined ? {} : { adminStatus: s.json.adminStatus }),
        usable:     isUsable(s.json.status, s.json.adminStatus),
        validFrom:  s.json.validFrom,
        ...(s.json.validUntil === undefined ? {} : { validUntil: s.json.validUntil }),
        digest:     s.digest,
        ...(s.json.reservation === undefined ? {} : { reservationId: s.json.reservation.reservationId }),
    });

    const addPitAccepted = (id, description, { stationProof = defaultProof.proofText, stationVerifiedAt = '2026-10-17T18:20:00.000Z', at, chain, active }) => {
        pointInTime.push({
            id,
            expected:          'accepted',
            basis:             BASIS_PIT,
            description,
            trustAnchor:       trustAnchorText,
            stationProof,
            evseId:            'DE*GEF*E1*1',
            stationVerifiedAt,
            at,
            statements:        canonical({ statusStatements: chain.map(s => s.json) }),
            result:            [ ...active ].map(makePitEntry).sort((a, b) => ordinal(a.key, b.key)),
        });
    };

    const addPitRefused = (id, description, reason, badCase, controlCase) => {
        const control = {
            trustAnchor:       trustAnchorText,
            stationProof:      controlCase.stationProof      ?? defaultProof.proofText,
            evseId:            'DE*GEF*E1*1',
            stationVerifiedAt: controlCase.stationVerifiedAt ?? '2026-10-17T18:20:00.000Z',
            at:                controlCase.at                ?? '2026-10-17T18:20:00.000Z',
            statements:        canonical({ statusStatements: controlCase.chain.map(s => s.json) }),
        };
        const candidate = {
            trustAnchor:       trustAnchorText,
            stationProof:      badCase.stationProof      ?? control.stationProof,
            evseId:            'DE*GEF*E1*1',
            stationVerifiedAt: badCase.stationVerifiedAt ?? control.stationVerifiedAt,
            at:                badCase.at                ?? control.at,
            statements:        canonical({ statusStatements: badCase.chain.map(s => s.json) }),
        };
        if (JSON.stringify(candidate) === JSON.stringify(control))
            fail(`${id}: refusal is identical to control`);
        pointInTime.push({
            id,
            expected: 'refused',
            basis:    BASIS_PIT,
            description,
            ...(typeof reason === 'string' ? { reason } : { reasons: reason }),
            ...candidate,
            control,
        });
    };

    const pitS0 = stEvseAvailable;
    const pitS1 = stEvseReserved;
    const pitS2 = makeStatusStatement({
        entityType:  'EVSE',
        entityId:    'DE*GEF*E1*1',
        status:      'charging',
        adminStatus: 'operational',
        validFrom:   '2026-10-17T18:25:00.000Z',
        validUntil:  '2026-10-17T18:45:00.000Z',
        sequence:    2,
        previous:    pitS1.digest,
        key:         cpoEdStatus,
    });

    addPitAccepted('status-pit-evse-and-station-active', 'Selects active EVSE reservation statement and ChargingStation statement simultaneously at 18:15.', {
        at:     '2026-10-17T18:15:00.000Z',
        chain:  [ pitS0, pitS1, pitS2, stStationPartial ],
        active: [ stStationPartial, pitS1 ],
    });

    addPitAccepted('status-pit-superseded-by-successor', 'Successor statement at 18:25 supersedes earlier statement even before its validUntil at 18:30.', {
        at:     '2026-10-17T18:27:00.000Z',
        chain:  [ pitS0, pitS1, pitS2 ],
        active: [ pitS2 ],
    });

    addPitAccepted('status-pit-expired-valid-until-returns-empty', 'Returns no active status after validUntil (18:45) without failing chain verification.', {
        at:     '2026-10-17T18:50:00.000Z',
        chain:  [ pitS0, pitS1, pitS2 ],
        active: [],
    });

    const stExpiringKey = makeStatusStatement({
        entityType:  'EVSE',
        entityId:    'DE*GEF*E1*1',
        status:      'available',
        adminStatus: 'operational',
        validFrom:   '2026-10-17T18:00:00.000Z',
        sequence:    0,
        key:         cpoExpiring,
    });

    addPitAccepted('status-pit-active-before-key-not-after', 'Active before CPO signing key notAfter (18:30).', {
        stationProof: expiringProof.proofText,
        at:           '2026-10-17T18:20:00.000Z',
        chain:        [ stExpiringKey ],
        active:       [ stExpiringKey ],
    });

    addPitAccepted('status-pit-inactive-after-key-not-after', 'No longer active after CPO signing key notAfter (18:30), even without validUntil on the statement.', {
        stationProof: expiringProof.proofText,
        at:           '2026-10-17T18:35:00.000Z',
        chain:        [ stExpiringKey ],
        active:       [],
    });

    addPitRefused(
        'status-pit-refuse-foreign-evse',
        'Refuses a status statement targeting EVSE DE*GEF*E9*9 not included in the verified station proof.',
        'is none of the station, its pool or its EVSEs',
        {
            chain: [ makeStatusStatement({ entityType: 'EVSE', entityId: 'DE*GEF*E9*9', status: 'available' }) ],
        },
        { chain: [ pitS0 ] }
    );

    addPitRefused(
        'status-pit-refuse-noncanonical-evse-id',
        'Refuses a status statement naming EVSE DE*GEF*E1*1 without its internal star (DE*GEF*E11).',
        'it has to name it as the roaming network does',
        {
            chain: [ makeStatusStatement({ entityType: 'EVSE', entityId: 'DE*GEF*E11', signer: 'DE*GEF', status: 'available' }) ],
        },
        { chain: [ pitS0 ] }
    );

    addPitRefused(
        'status-pit-refuse-split-view',
        'Refuses two distinct status statements sharing sequence 0 for the same EVSE (split view).',
        "Two status statements of one sequence of 'EVSE:DEGEFE11': a split view!",
        {
            chain: [ pitS0, stEvseDoorOpen ],
        },
        { chain: [ pitS0 ] }
    );

    addPitRefused(
        'status-pit-refuse-sequence-gap',
        'Refuses a status statement chain with a gap from sequence 0 to sequence 2.',
        "The status statement 2 of the EVSE 'DE*GEF*E1*1' does not follow",
        {
            chain: [ pitS0, pitS2 ],
        },
        { chain: [ pitS0, pitS1, pitS2 ] }
    );

    // No gap a server would not have taken (12.6, 14.11, P7): after sorting by sequence, an advance of more than 1,000,000
    // over the statement before is refused before the pair's chain is followed; an advance of exactly 1,000,000 is no
    // such gap, and the chain refuses it.
    const pitFar = (sequence) => makeStatusStatement({
        entityType:  'EVSE',
        entityId:    'DE*GEF*E1*1',
        status:      'charging',
        adminStatus: 'operational',
        validFrom:   '2026-10-17T18:25:00.000Z',
        sequence,
        previous:    pitS0.digest,
        key:         cpoEdStatus,
    });
    const pitAdvance1000000 = pitFar(1_000_000);
    const pitAdvance1000001 = pitFar(1_000_001);

    addPitRefused(
        'status-pit-refuse-sequence-advance-1000000',
        'Refuses a status statement of sequence 1,000,000 naming the digest of statement 0: an advance of exactly 1,000,000 is no gap too large, the chain refuses it.',
        "The status statement 1000000 of the EVSE 'DE*GEF*E1*1' does not follow the one before!",
        {
            chain: [ pitS0, pitAdvance1000000 ],
        },
        { chain: [ pitS0, pitS1 ] }
    );

    addPitRefused(
        'status-pit-refuse-sequence-gap-over-1000000',
        'Refuses a status statement of sequence 1,000,001 naming the digest of statement 0: it lies more than 1,000,000 beyond the one before, which a server would not have taken.',
        "The status statement 1000001 of the EVSE 'DE*GEF*E1*1' lies more than 1000000 beyond the one before, 0!",
        {
            chain: [ pitS0, pitAdvance1000001 ],
        },
        { chain: [ pitS0, pitS1 ] }
    );

    addPitRefused(
        'status-pit-refuse-sequence-gap-over-1000000-reversed',
        'As status-pit-refuse-sequence-gap-over-1000000, the statement of sequence 1,000,001 given first: the gap is found after sorting by sequence.',
        "The status statement 1000001 of the EVSE 'DE*GEF*E1*1' lies more than 1000000 beyond the one before, 0!",
        {
            chain: [ pitAdvance1000001, pitS0 ],
        },
        { chain: [ pitS1, pitS0 ] }
    );

    const pitBackwards = makeStatusStatement({
        entityType:  'EVSE',
        entityId:    'DE*GEF*E1*1',
        status:      'charging',
        adminStatus: 'operational',
        signedAt:    '2026-10-17T17:58:00.000Z',
        validFrom:   '2026-10-17T17:59:00.000Z',
        sequence:    1,
        previous:    pitS0.digest,
        key:         cpoEdStatus,
    });

    addPitRefused(
        'status-pit-refuse-backwards-valid-from',
        'Refuses a successor status statement whose validFrom precedes its predecessor validFrom.',
        'has validFrom before statement',
        {
            chain: [ pitS0, pitBackwards ],
        },
        { chain: [ pitS0, pitS1 ] }
    );


    // =================================================================================================================
    //  12c. Windowed AFIR/SLA availability & checkpoint/witness verification (14.11)
    // =================================================================================================================

    const availability = [];

    const addAvailAccepted = (id, description, spec) => {
        const {
            stationProof            = defaultProof.proofText,
            stationVerifiedAt       = '2026-10-17T19:05:00.000Z',
            entityType              = 'EVSE',
            entityId                = 'DE*GEF*E1*1',
            windowStart,
            windowEnd,
            chain,
            checkpoints,
            proofs,
            policy,
            checkpointIds           = [],
            witnessedBy             = [],
        } = spec;

        availability.push({
            id,
            expected:          'accepted',
            basis:             BASIS_AVAIL,
            description,
            trustAnchor:       trustAnchorText,
            stationProof,
            evseId:            'DE*GEF*E1*1',
            stationVerifiedAt,
            entityType,
            entityId,
            windowStart,
            windowEnd,
            statements:        canonical({ statusStatements: chain.map(s => s.json) }),
            ...(checkpoints === undefined ? {} : { checkpoints: canonical({ checkpoints }) }),
            ...(proofs      === undefined ? {} : { proofs:      canonical({ proofs }) }),
            ...(policy      === undefined ? {} : { policy }),
            result:            computeExpectedAvailability({
                entityType,
                entityId,
                windowStart,
                windowEnd,
                statements:              chain,
                checkpointIds,
                witnessedBy,
                minBps:                  policy?.minimumAvailabilityBasisPoints ?? 0,
                requireCompleteCoverage: policy?.requireCompleteCoverage        ?? false,
            }),
        });
    };

    const encodedAudit = (badSpec, controlSpec) => {
        const encode = (s) => ({
            trustAnchor:       trustAnchorText,
            stationProof:      s.stationProof      ?? defaultProof.proofText,
            evseId:            'DE*GEF*E1*1',
            stationVerifiedAt: s.stationVerifiedAt ?? '2026-10-17T19:05:00.000Z',
            entityType:        s.entityType        ?? 'EVSE',
            entityId:          s.entityId          ?? 'DE*GEF*E1*1',
            windowStart:       s.windowStart,
            windowEnd:         s.windowEnd,
            statements:        canonical({ statusStatements: s.chain.map(x => x.json) }),
            ...(s.checkpoints === undefined ? {} : { checkpoints: canonical({ checkpoints: s.checkpoints }) }),
            ...(s.proofs      === undefined ? {} : { proofs:      canonical({ proofs:      s.proofs }) }),
            ...(s.policy      === undefined ? {} : { policy:      s.policy }),
        });
        return { control: encode(controlSpec), candidate: encode({ ...controlSpec, ...badSpec }) };
    };

    const addAvailRefused = (id, description, reason, badSpec, controlSpec) => {
        const { control, candidate } = encodedAudit(badSpec, controlSpec);
        if (JSON.stringify(candidate) === JSON.stringify(control))
            fail(`${id}: refusal is identical to control`);
        availability.push({
            id,
            expected: 'refused',
            basis:    BASIS_AVAIL,
            description,
            ...(typeof reason === 'string' ? { reason } : { reasons: reason }),
            ...candidate,
            control,
        });
    };

    // 1. All 6 usable EVSE statuses across a 60-minute window -> 100.00% (10000 bps)
    const usableChain = (() => {
        const statuses = [ 'available', 'reserved', 'waitingForPlugin', 'pluggedIn', 'charging', 'occupied' ];
        const list     = [];
        for (let i = 0; i < statuses.length; i++) {
            const vf = isoOf(Date.parse('2026-10-17T18:00:00.000Z') + i * 10 * 60_000);
            list.push(makeStatusStatement({
                status:      statuses[i],
                adminStatus: 'operational',
                ...(statuses[i] === 'reserved' ? { reservation: { reservationId: 'RES-ALL-1' } } : {}),
                validFrom:   vf,
                sequence:    i,
                ...(i > 0 ? { previous: list[i - 1].digest } : {}),
                key:         i % 2 === 0 ? cpoEdStatus : cpoEsWild,
            }));
        }
        return list;
    })();

    addAvailAccepted(
        'status-avail-100pct-all-usable-evse-statuses',
        'All six usable EVSE operational statuses (available, reserved, waitingForPlugin, pluggedIn, charging, occupied) count as upMs (10000 bps).',
        {
            windowStart: '2026-10-17T18:00:00.000Z',
            windowEnd:   '2026-10-17T19:00:00.000Z',
            chain:       usableChain,
            policy:      { minimumAvailabilityBasisPoints: 9900, requireCompleteCoverage: true },
        }
    );

    // 2. Exact AFIR 99.00% (9900 bps) boundary pass: 990m available + 10m outOfOrder in 1000m window
    const afirPass0 = makeStatusStatement({
        status:      'available',
        adminStatus: 'operational',
        validFrom:   '2026-10-17T00:00:00.000Z',
        sequence:    0,
    });
    const afirPass1 = makeStatusStatement({
        status:      'outOfOrder',
        adminStatus: 'operational',
        validFrom:   '2026-10-17T16:30:00.000Z',
        sequence:    1,
        previous:    afirPass0.digest,
    });

    addAvailAccepted(
        'status-avail-afir-99pct-exact-pass',
        'Exact AFIR 99.00% (9900 bps) pass: 990 minutes available + 10 minutes outOfOrder in a 1000-minute window.',
        {
            windowStart: '2026-10-17T00:00:00.000Z',
            windowEnd:   '2026-10-17T16:40:00.000Z',
            chain:       [ afirPass0, afirPass1 ],
            policy:      { minimumAvailabilityBasisPoints: 9900, requireCompleteCoverage: true },
        }
    );

    // 3. Sub-basis-point exact integer floor: 9,899,999 ms up + 100,001 ms down in 10,000,000 ms -> 9899 bps, meetsTarget = false
    const subBps0 = makeStatusStatement({
        status:      'available',
        adminStatus: 'operational',
        validFrom:   '2026-10-17T12:00:00.000Z',
        sequence:    0,
    });
    const subBps1 = makeStatusStatement({
        status:      'error',
        adminStatus: 'operational',
        validFrom:   '2026-10-17T14:44:59.999Z',
        sequence:    1,
        previous:    subBps0.digest,
    });

    addAvailAccepted(
        'status-avail-afir-sub-bps-no-float-rounding',
        'Exact integer floor prevents rounding 98.99999% (9,899,999 / 10,000,000 ms) up to 9900 bps: yields 9899 bps and meetsTarget = false.',
        {
            windowStart: '2026-10-17T12:00:00.000Z',
            windowEnd:   '2026-10-17T14:46:40.000Z',
            chain:       [ subBps0, subBps1 ],
            policy:      { minimumAvailabilityBasisPoints: 9900, requireCompleteCoverage: true },
        }
    );

    // 4. adminStatus != "operational" (e.g. "planned") counts as downMs even when status == "available"
    const adminDown0 = makeStatusStatement({
        status:      'available',
        adminStatus: 'planned',
        validFrom:   '2026-10-17T18:00:00.000Z',
        sequence:    0,
    });
    const adminDown1 = makeStatusStatement({
        status:      'available',
        adminStatus: 'operational',
        validFrom:   '2026-10-17T18:15:00.000Z',
        sequence:    1,
        previous:    adminDown0.digest,
    });

    addAvailAccepted(
        'status-avail-admin-status-planned-counts-down',
        'available with adminStatus planned counts as downMs (15m down + 45m up = 7500 bps).',
        {
            windowStart: '2026-10-17T18:00:00.000Z',
            windowEnd:   '2026-10-17T19:00:00.000Z',
            chain:       [ adminDown0, adminDown1 ],
            policy:      { minimumAvailabilityBasisPoints: 7500, requireCompleteCoverage: true },
        }
    );

    // 5 & 6. Uncovered 10-minute gap between s0.validUntil (18:20) and s1.validFrom (18:30):
    const gap0 = makeStatusStatement({
        status:      'available',
        adminStatus: 'operational',
        validFrom:   '2026-10-17T18:00:00.000Z',
        validUntil:  '2026-10-17T18:20:00.000Z',
        sequence:    0,
    });
    const gap1 = makeStatusStatement({
        status:      'charging',
        adminStatus: 'operational',
        validFrom:   '2026-10-17T18:30:00.000Z',
        sequence:    1,
        previous:    gap0.digest,
    });

    addAvailAccepted(
        'status-avail-uncovered-gap-allowed',
        'Uncovered 10m gap after validUntil is classified as unknownMs (50m up, 10m unknown = 8333 bps) and meets 8000 bps when requireCompleteCoverage is false.',
        {
            windowStart: '2026-10-17T18:00:00.000Z',
            windowEnd:   '2026-10-17T19:00:00.000Z',
            chain:       [ gap0, gap1 ],
            policy:      { minimumAvailabilityBasisPoints: 8000, requireCompleteCoverage: false },
        }
    );

    addAvailAccepted(
        'status-avail-require-complete-coverage-fails-gap',
        'Same 50m up / 10m unknown window (8333 bps >= 8000 bps) sets meetsTarget = false when requireCompleteCoverage is true.',
        {
            windowStart: '2026-10-17T18:00:00.000Z',
            windowEnd:   '2026-10-17T19:00:00.000Z',
            chain:       [ gap0, gap1 ],
            policy:      { minimumAvailabilityBasisPoints: 8000, requireCompleteCoverage: true },
        }
    );

    // 7. Signing key notAfter (18:30) clamps open-ended statement coverage in [18:00, 19:00) -> 30m up, 30m unknown (5000 bps)
    addAvailAccepted(
        'status-avail-key-not-after-clamps-coverage',
        'Signing key notAfter (18:30) clamps open-ended statement coverage, turning [18:30, 19:00) into unknownMs (5000 bps).',
        {
            stationProof: expiringProof.proofText,
            windowStart:  '2026-10-17T18:00:00.000Z',
            windowEnd:    '2026-10-17T19:00:00.000Z',
            chain:        [ stExpiringKey ],
            policy:       { minimumAvailabilityBasisPoints: 5000, requireCompleteCoverage: false },
        }
    );

    // 8. Witnessed checkpoint + Merkle inclusion proofs with 2 independent witnesses (Ed25519 + ES256)
    const cpBundle = buildCheckpointAndProofs([ adminDown0, adminDown1 ], {
        createdAt: '2026-10-17T19:00:00.000Z',
        witnesses: [
            { id: 'witness-1', key: witness1Key },
            { id: 'witness-2', key: witness2Key },
        ],
    });

    const twoWitnessPolicy = {
        minimumAvailabilityBasisPoints: 7500,
        requireCompleteCoverage:        true,
        requireCheckpoints:             true,
        requiredWitnesses:              2,
        witnesses: [
            { id: 'witness-1', publicKey: canonical(witness1Key.json) },
            { id: 'witness-2', publicKey: canonical(witness2Key.json) },
        ],
    };

    addAvailAccepted(
        'status-avail-checkpoint-and-two-witnesses',
        'Verifies status statement Merkle inclusion proofs against an RNO-quorum checkpoint co-signed by two independent witnesses (Ed25519 and ES256).',
        {
            windowStart:   '2026-10-17T18:00:00.000Z',
            windowEnd:     '2026-10-17T19:00:00.000Z',
            chain:         [ adminDown0, adminDown1 ],
            checkpoints:   [ cpBundle.checkpoint ],
            proofs:        cpBundle.proofs,
            policy:        twoWitnessPolicy,
            checkpointIds: [ cpBundle.cpId ],
            witnessedBy:   [ 'witness-1', 'witness-2' ],
        }
    );

    // Refusals for availability verification (each with positive control):
    const baseControlSpec = {
        windowStart: '2026-10-17T18:00:00.000Z',
        windowEnd:   '2026-10-17T19:00:00.000Z',
        chain:       [ adminDown0, adminDown1 ],
        checkpoints: [ cpBundle.checkpoint ],
        proofs:      cpBundle.proofs,
        policy:      twoWitnessPolicy,
    };

    addAvailRefused(
        'status-avail-refuse-window-end-not-after-start',
        'Refuses an availability audit window where windowEnd equals windowStart.',
        'windowEnd must be strictly after windowStart',
        { windowEnd: '2026-10-17T18:00:00.000Z' },
        baseControlSpec
    );

    addAvailRefused(
        'status-avail-refuse-missing-checkpoint-proof',
        'Refuses availability audit when requireCheckpoints is true and one statement lacks a checkpoint inclusion proof.',
        'no verified checkpoint inclusion proof',
        { proofs: [ cpBundle.proofs[0] ] },
        baseControlSpec
    );

    const tamperedProof = {
        ...cpBundle.proofs[0],
        '@auditPath': [ 'f'.repeat(64) ],
    };

    addAvailRefused(
        'status-avail-refuse-tampered-merkle-audit-path',
        'Refuses availability audit when a statusStatementProof Merkle audit path does not reconstruct checkpoint.statusStatements.@merkleRoot.',
        'The proof does not lead to the status statements of the checkpoint',
        { proofs: [ tamperedProof, cpBundle.proofs[1] ] },
        baseControlSpec
    );

    const oneWitnessBundle = buildCheckpointAndProofs([ adminDown0, adminDown1 ], {
        createdAt: '2026-10-17T19:00:00.000Z',
        witnesses: [ { id: 'witness-1', key: witness1Key } ],
    });

    addAvailRefused(
        'status-avail-refuse-insufficient-witness-quorum',
        'Refuses availability audit when policy requires 2 trusted witnesses on checkpoints but only 1 signed.',
        `Checkpoint '${oneWitnessBundle.checkpoint['@id']}' is signed by 1 trusted witness(es), not 2!`,
        {
            checkpoints: [ oneWitnessBundle.checkpoint ],
            proofs:      oneWitnessBundle.proofs,
        },
        baseControlSpec
    );

    // The checkpoint was created at 18:10, but includes adminDown1, which was signed at 18:15: one of the two times
    // is not what it says.
    const earlyBundle = buildCheckpointAndProofs([ adminDown0, adminDown1 ], {
        createdAt: '2026-10-17T18:10:00.000Z',
        witnesses: [
            { id: 'witness-1', key: witness1Key },
            { id: 'witness-2', key: witness2Key },
        ],
    });
    if (!(Date.parse(adminDown1.json.signedAt) > Date.parse(earlyBundle.checkpoint.createdAt)) ||
        !(Date.parse(adminDown0.json.signedAt) <= Date.parse(earlyBundle.checkpoint.createdAt)))
        fail('status-avail-refuse-statement-signed-after-checkpoint: only the second statement must be signed after the checkpoint');

    // Both refuse it as "Status statement '<digest>' was signed after checkpoint '<id>' was created!".
    addAvailRefused(
        'status-avail-refuse-statement-signed-after-checkpoint',
        'Refuses availability audit when a checkpoint created at 18:10 includes a status statement signed at 18:15.',
        `was signed after checkpoint '${earlyBundle.checkpoint['@id']}' was created!`,
        {
            checkpoints: [ earlyBundle.checkpoint ],
            proofs:      earlyBundle.proofs,
        },
        baseControlSpec
    );

    addAvailRefused(
        'status-avail-refuse-revoked-cpo-signing-key',
        'Refuses availability audit when the CPO status signing key was revoked at or before statement signedAt.',
        'was revoked at 2026-10-17T18:00:00.0000000+00:00!',
        {
            policy: {
                ...twoWitnessPolicy,
                revocations: [ { keyId: cpoEdStatus.id, invalidFrom: '2026-10-17T18:00:00.000Z' } ],
            },
        },
        baseControlSpec
    );

    // What else they are refused for, and what is taken beside it (status-refusals.mjs).
    const stationProofs = new Map();
    statusRefusals({
        keys:         { ed: cpoEdStatus, es: cpoEsWild, priceOnly: cpoPriceOnly, expiring: cpoExpiring, outsider: outsiderCpo, alpha: alphaSigning, beta: betaSigning, alphaId, betaId, witness1: witness1Key, witness2: witness2Key,
                        later: keyOf('Ed25519', seedOf('status-gef-later'), { notBefore: '2026-10-17T18:01:00.000Z', usages: [ 'statusStatements' ] }) },
        statements:   { available: stEvseAvailable, reserved: stEvseReserved, minimal: stEvseReservedMinimal, charging: stEvseCharging, first: adminDown0, second: adminDown1 },
        bundle:       cpBundle,
        policy:       twoWitnessPolicy,
        audit:        baseControlSpec,
        proofWith:    (signingKeys) => {
            const name = signingKeys.map(key => key.id).join();
            if (!stationProofs.has(name))
                stationProofs.set(name, buildStationProof(signingKeys).proofText);
            return stationProofs.get(name);
        },
        buildCheckpointAndProofs,
        statement:    { accepted: addStmtAccepted,  refused: addStmtRefused },
        pointInTime:  { accepted: addPitAccepted,   refused: addPitRefused },
        availability: { accepted: addAvailAccepted, refused: addAvailRefused, encoded: encodedAudit },
    });

    return vectorFile(
        `${SPEC}, sections 4.1, 10.1, 12.6 and 14.11`,
        'Optional CPO-signed operational status statements (statusStatement/v1), privacy-preserving reservation commitments (statusReservation/v1), checkpoint Merkle inclusion proofs (statusStatementProof/v1), point-in-time station status selection and deterministic AFIR/SLA availability verification.',
        {
            statements:   ids(statements,   'poi-status.json/statements'),
            pointInTime:  ids(pointInTime,  'poi-status.json/pointInTime'),
            availability: ids(availability, 'poi-status.json/availability'),
        }
    );

}
