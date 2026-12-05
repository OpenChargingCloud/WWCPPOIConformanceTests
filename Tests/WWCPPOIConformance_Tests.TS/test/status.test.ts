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

import { describe, expect, it } from 'vitest';

import {
    POIPublicKey,
    StatusStatement,
    TrustAnchor,
    ordinal,
    parseJSON,
    toTimestamp,
    verifyChargingStation,
    verifyStatusAvailability,
    verifyStatusStatements,
    type JSONObject,
    type StatusAvailabilityPolicy,
} from '../../../libs/WWCP_POI.TS/src/index.ts';

import {
    assertLoaded,
    deviates,
    skipReason,
    status,
    type StatusAvailabilityCase,
    type StatusPointInTimeCase,
    type StatusStatementCase,
} from './vectors.ts';


function runStatementCase(c: StatusStatementCase): JSONObject {
    const keys   = c.signingKeys.map(text => POIPublicKey.parse(parseJSON(text)));
    const parsed = StatusStatement.parse(parseJSON(c.statement));
    parsed.verify(c.roamingNetworkId, c.operatorId, keys);

    return {
        digest:     parsed.digestHex(),
        entityType: parsed.entityType,
        entityId:   parsed.entityId,
        sequence:   parsed.sequence,
        status:     parsed.status,
        ...(parsed.adminStatus === undefined ? {} : { adminStatus: parsed.adminStatus }),
        usable:     parsed.isUsable,
        ...(parsed.reservation === undefined ? {} : {
            reservationId: parsed.reservation.reservationId,
            ...(parsed.reservation.expiresAt           === undefined ? {} : { expiresAt:           toTimestamp(parsed.reservation.expiresAt) }),
            ...(parsed.reservation.eMobilityProviderId === undefined ? {} : { eMobilityProviderId: parsed.reservation.eMobilityProviderId }),
            ...(parsed.reservation.holderCommitment    === undefined ? {} : { holderCommitment:    parsed.reservation.holderCommitment }),
        }),
    };
}

function runPointInTimeCase(c: StatusPointInTimeCase): JSONObject[] {
    const anchor   = TrustAnchor.fromJSON(parseJSON(c.trustAnchor));
    const station  = verifyChargingStation(anchor, parseJSON(c.stationProof), {
        evseId: c.evseId,
        at:     c.stationVerifiedAt,
    });
    const verified = verifyStatusStatements(station, parseJSON(c.statements), { at: c.at });

    return [ ...verified.entries() ]
               .sort(([ a ], [ b ]) => ordinal(a, b))
               .map(([ key, item ]) => ({
                   key,
                   entityType: item.statement.entityType,
                   entityId:   item.statement.entityId,
                   sequence:   item.statement.sequence,
                   status:     item.statement.status,
                   ...(item.statement.adminStatus === undefined ? {} : { adminStatus: item.statement.adminStatus }),
                   usable:     item.statement.isUsable,
                   validFrom:  toTimestamp(item.statement.validFrom),
                   ...(item.statement.validUntil  === undefined ? {} : { validUntil:  toTimestamp(item.statement.validUntil) }),
                   digest:     item.digest,
                   ...(item.statement.reservation === undefined ? {} : { reservationId: item.statement.reservation.reservationId }),
               }));
}

function runAvailabilityCase(c: StatusAvailabilityCase): JSONObject {
    const anchor  = TrustAnchor.fromJSON(parseJSON(c.trustAnchor));
    const station = verifyChargingStation(anchor, parseJSON(c.stationProof), {
        evseId: c.evseId,
        at:     c.stationVerifiedAt,
    });

    const policy: StatusAvailabilityPolicy | undefined = c.policy === undefined ? undefined : {
        ...(c.policy.minimumAvailabilityBasisPoints === undefined ? {} : { minimumAvailabilityBasisPoints: c.policy.minimumAvailabilityBasisPoints }),
        ...(c.policy.requireCompleteCoverage        === undefined ? {} : { requireCompleteCoverage:        c.policy.requireCompleteCoverage }),
        ...(c.policy.requireCheckpoints             === undefined ? {} : { requireCheckpoints:             c.policy.requireCheckpoints }),
        ...(c.policy.requiredWitnesses              === undefined ? {} : { requiredWitnesses:              c.policy.requiredWitnesses }),
        ...(c.policy.witnesses === undefined ? {} : {
            witnesses: c.policy.witnesses.map(w => ({ witness: w.id, key: POIPublicKey.parse(parseJSON(w.publicKey)) })),
        }),
        ...(c.policy.revocations === undefined ? {} : { revocations: c.policy.revocations }),
    };

    const avail = verifyStatusAvailability({
        station,
        entityType:  c.entityType,
        entityId:    c.entityId,
        windowStart: c.windowStart,
        windowEnd:   c.windowEnd,
        statements:  parseJSON(c.statements),
        ...(c.checkpoints === undefined ? {} : { checkpoints: parseJSON(c.checkpoints) }),
        ...(c.proofs      === undefined ? {} : { proofs:      parseJSON(c.proofs) }),
        ...(policy        === undefined ? {} : { policy }),
    });

    return {
        entityType:              avail.entityType,
        entityId:                avail.entityId,
        windowStart:             avail.windowStart,
        windowEnd:               avail.windowEnd,
        totalMs:                 avail.totalMs,
        upMs:                    avail.upMs,
        downMs:                  avail.downMs,
        unknownMs:               avail.unknownMs,
        availabilityBasisPoints: avail.availabilityBasisPoints,
        meetsTarget:             avail.meetsTarget,
        checkpointAnchored:      avail.checkpointIds.length > 0,
        checkpointIds:           [ ...avail.checkpointIds ],
        witnessedBy:             [ ...avail.witnessedBy ],
        timeline:                avail.timeline.map(seg => ({
            from:           seg.from,
            until:          seg.until,
            durationMs:     seg.durationMs,
            classification: seg.classification,
            ...(seg.status          === undefined ? {} : { status:          seg.status }),
            ...(seg.adminStatus     === undefined ? {} : { adminStatus:     seg.adminStatus }),
            ...(seg.statementDigest === undefined ? {} : { statementDigest: seg.statementDigest }),
        })),
    };
}


describe('poi-status.json: operational status statements, reservations and AFIR availability (12.6, 14.11)', () => {

    assertLoaded('poi-status.json', 'statements',   status.statements,   14);
    assertLoaded('poi-status.json', 'pointInTime',  status.pointInTime,  10);
    assertLoaded('poi-status.json', 'availability', status.availability, 12);

    for (const vector of status.statements) {
        it.skipIf(skipReason(vector) !== undefined)(`${vector.id} (${vector.expected}): ${vector.description}`, () => {
            const run = (): JSONObject => runStatementCase(vector);
            if (deviates(vector)) {
                if (vector.expected === 'accepted') expect(run).toThrow(); else run();
                return;
            }
            if (vector.expected === 'refused') {
                expect(vector.control).toBeDefined();
                if (vector.control !== undefined) runStatementCase(vector.control);
                expect(run).toThrow(vector.reason ?? '');
                return;
            }
            expect(run()).toEqual(vector.result);
        });
    }

    for (const vector of status.pointInTime) {
        it.skipIf(skipReason(vector) !== undefined)(`${vector.id} (${vector.expected}): ${vector.description}`, () => {
            const run = (): JSONObject[] => runPointInTimeCase(vector);
            if (deviates(vector)) {
                if (vector.expected === 'accepted') expect(run).toThrow(); else run();
                return;
            }
            if (vector.expected === 'refused') {
                expect(vector.control).toBeDefined();
                if (vector.control !== undefined) runPointInTimeCase(vector.control);
                expect(run).toThrow(vector.reason ?? '');
                return;
            }
            expect(run()).toEqual(vector.result);
        });
    }

    for (const vector of status.availability) {
        it.skipIf(skipReason(vector) !== undefined)(`${vector.id} (${vector.expected}): ${vector.description}`, () => {
            const run = (): JSONObject => runAvailabilityCase(vector);
            if (deviates(vector)) {
                if (vector.expected === 'accepted') expect(run).toThrow(); else run();
                return;
            }
            if (vector.expected === 'refused') {
                expect(vector.control).toBeDefined();
                if (vector.control !== undefined) runAvailabilityCase(vector.control);
                expect(run).toThrow(vector.reason ?? '');
                return;
            }
            expect(run()).toEqual(vector.result);
        });
    }

});
