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
    KeyStatement,
    POIPublicKey,
    RoamingNetworkOperator,
    TrustAnchor,
    TrustContext,
    canonicalJSON,
    fromHex,
    isHashAlgorithm,
    parseJSON,
    redactArchiveSegment,
    verifyAbsenceProof,
    verifyAbsenceProofAgainstETag,
    verifyArchiveSegment,
    verifyCheckpointEvidenceRecord,
    verifyEpochRecovery,
    type ETag,
    type ETagFormat,
    type JSONObject,
} from '../../../libs/WWCP_POI.TS/src/index.ts';

import {
    assertLoaded,
    deviates,
    expectRefusal,
    lifecycle,
    skipReason,
    type LifecycleAbsenceCase,
    type LifecycleArchiveCase,
    type LifecycleEvidenceCase,
    type LifecycleRecoveryCase,
} from './vectors.ts';


/** Stops a vector that gives no value where the verifier must give one. */
function fail(message: string): never {
    throw new Error(message);
}


function parseTextETag(text: string): ETag {
    const parts = text.split(':');
    if (parts.length !== 4 || parts[2] !== 'hex' || !isHashAlgorithm(parts[1]))
        throw new Error(`Invalid ETag text '${text}'`);
    return {
        format:    parts[0] as ETagFormat,
        algorithm: parts[1],
        digest:    fromHex(parts[3] ?? '', true),
    };
}

function runAbsenceCase(c: LifecycleAbsenceCase): JSONObject {
    const proof = parseJSON(c.proof);
    const query = {
        ...(c.path === undefined ? {} : { path: c.path }),
        childArray: c.childArray,
        targetIds:  c.targetIds,
    };

    const verified = c.expectedETag !== undefined
        ? verifyAbsenceProofAgainstETag(c.roamingNetworkId, parseTextETag(c.expectedETag), proof, query)
        : verifyAbsenceProof(
              TrustAnchor.fromJSON(parseJSON(c.trustAnchor ?? '')),
              proof,
              query,
              c.at === undefined ? {} : { at: c.at }
          );

    const result: JSONObject = {
        trustSource: verified.trustSource,
        ...(verified.absentAncestor === undefined
            ? {}
            : {
                absentAncestor: {
                    stepIndex:  verified.absentAncestor.stepIndex,
                    childArray: verified.absentAncestor.childArray,
                    absentId:   verified.absentAncestor.absentId,
                    proofForm:  verified.absentAncestor.proofForm,
                },
            }),
        resolutions: verified.resolutions.map(r => ({
            targetId:  r.targetId,
            proofForm: r.proofForm,
            arraySize: r.arraySize,
            ...(r.lowerBound === undefined ? {} : { lowerBoundId: r.lowerBound.id }),
            ...(r.upperBound === undefined ? {} : { upperBoundId: r.upperBound.id }),
        })),
    };
    return result;
}

function runArchiveCase(c: LifecycleArchiveCase): JSONObject {
    let segment = parseJSON(c.segment);
    if (c.redactTargets !== undefined) {
        const redacted = redactArchiveSegment(segment, c.redactTargets, c.erasedAt ?? '', c.reasonText);
        const baseText = canonicalJSON(redacted['base'] ?? null);
        for (const t of c.redactTargets) {
            if (baseText.includes(t.entityId))
                throw new Error(`Redacted base still contains erased entity '${t.entityId}'!`);
        }
        segment = redacted;
    }

    const checkpoints = (c.checkpoints ?? []).map(cp => parseJSON(cp));
    const verified    = verifyArchiveSegment(segment, checkpoints);

    return {
        segmentNumber:                 verified.segmentNumber,
        baseRedacted:                  verified.baseRedacted,
        redactedCommitIds:             [ ...verified.redactedCommitIds ],
        verifiedCheckpointIds:         [ ...verified.verifiedCheckpointIds ],
        archivedPriceCheckpointCount:  verified.archivedPriceCheckpointCount,
        archivedStatusCheckpointCount: verified.archivedStatusCheckpointCount,
    };
}

function runEvidenceCase(c: LifecycleEvidenceCase): JSONObject {
    const anchor   = TrustAnchor.fromJSON(parseJSON(c.trustAnchor));
    const opJson   = parseJSON(c.operator);
    const parsedOp = RoamingNetworkOperator.parse(opJson, anchor.id);
    if (parsedOp.keyStatement === undefined)
        throw new Error('Missing operator keyStatement in vector!');

    const trustCtx = TrustContext.create(anchor, KeyStatement.parse(parsedOp.keyStatement.json), {
        trustedIdentityKeyIds: anchor.keys,
        otherIdentityKeys:     parsedOp.identityKeys,
        ...(c.at === undefined ? {} : { at: Date.parse(c.at) }),
    });

    const record      = parseJSON(c.record);
    const checkpoints = c.checkpoints.map(cp => parseJSON(cp));
    const witnesses   = (c.witnesses ?? []).map(w => ({
        witness: w.witness,
        key:     POIPublicKey.parse(parseJSON(w.key)),
    }));

    const verified = verifyCheckpointEvidenceRecord(trustCtx, record, checkpoints, {
        // The operator makes the trust context in any case; the verifier is given it as its target unless the vector says not.
        ...(c.targetOperator === false ? {} : { operator: opJson }),
        ...(c.previousRecord === undefined ? {} : { previousRecord: parseJSON(c.previousRecord) }),
        policy: {
            requireOperatorQuorum: c.requireOperatorQuorum ?? true,
            witnesses,
            requiredWitnesses:     c.requiredWitnesses ?? 0,
            ...(c.revocations === undefined ? {} : { revocations: c.revocations.map(r => ({ keyId: r.keyId, invalidFrom: r.invalidFrom })) }),
            ...(c.acceptedAlgorithms === undefined ? {} : { acceptedAlgorithms: [ ...c.acceptedAlgorithms ] }),
            ...(c.at === undefined ? {} : { at: c.at }),
        },
    });

    return {
        recordDigest:          verified.recordDigest,
        sequence:              verified.record.sequence,
        signedByHoldersCount:  verified.signedByHolders.length,
        witnessedBy:           [ ...verified.witnessedBy ],
        verifiedCheckpointIds: [ ...verified.verifiedCheckpointIds ],
    };
}

function runRecoveryCase(c: LifecycleRecoveryCase): JSONObject {
    const oldAnchor = TrustAnchor.fromJSON(parseJSON(c.oldAnchor));
    const recovery  = parseJSON(c.recovery);
    const anchorCp  = parseJSON(c.anchorCheckpoint);
    const witnesses = c.witnesses.map(w => ({
        witness: w.witness,
        key:     POIPublicKey.parse(parseJSON(w.key)),
        ...(w.organization === undefined ? {} : { organization: w.organization }),
    }));
    const oldIdentityKeys = c.oldIdentityKeys.map(k => POIPublicKey.parse(parseJSON(k)));

    const verified = verifyEpochRecovery(oldAnchor, recovery, anchorCp, {
        witnesses,
        oldIdentityKeys,
        requiredAnchorWitnesses:   c.requiredAnchorWitnesses,
        requiredRecoveryWitnesses: c.requiredRecoveryWitnesses,
        requiredSurvivingHolders:  c.requiredSurvivingHolders,
        ...(c.allowZeroSurvivingHolders === undefined ? {} : { allowZeroSurvivingHolders: c.allowZeroSurvivingHolders }),
        at: c.at ?? fail(`An epoch recovery vector gives no at: an epoch recovery is verified at a time the verifier gives (14.14)`),
    }, {
        ...(c.anchorVersion   === undefined ? {} : { anchorVersion:   parseJSON(c.anchorVersion) }),
        ...(c.recoveryVersion === undefined ? {} : { recoveryVersion: parseJSON(c.recoveryVersion) }),
    });

    return {
        recoveryDigest:             verified.recoveryDigest,
        oldPolicyId:                verified.oldPolicyId,
        newPolicyId:                verified.newPolicyId,
        newEpoch:                   verified.newEpoch.number,
        anchorWitnesses:            [ ...verified.anchorWitnesses ],
        signedBySurvivingHolderIds: [ ...verified.signedBySurvivingHolderIds ],
        signedByWitnesses:          [ ...verified.signedByWitnesses ],
    };
}


describe('poi-lifecycle.json: absence proofs, GDPR archive redaction, PQ evidence records & epoch recovery (8.4, 10.6, 14.12-14.14)', () => {

    it('loads all lifecycle vector suites', () => {
        assertLoaded('poi-lifecycle.json', 'absenceProofs',   lifecycle.absenceProofs,   10);
        assertLoaded('poi-lifecycle.json', 'archiveSegments', lifecycle.archiveSegments, 8);
        assertLoaded('poi-lifecycle.json', 'evidenceRecords', lifecycle.evidenceRecords, 8);
        assertLoaded('poi-lifecycle.json', 'epochRecoveries', lifecycle.epochRecoveries, 8);
    });

    function runSuite<C>(list: readonly (C & {
        readonly id: string;
        readonly description: string;
        readonly expected: 'accepted' | 'refused';
        readonly reason?: string;
        readonly control?: C;
        readonly result?: JSONObject;
        readonly knownDeviations?: readonly string[];
        readonly notApplicable?: readonly string[];
        readonly requires?: readonly string[];
    })[], runner: (c: C) => JSONObject): void {
        for (const vector of list) {
            const skip = skipReason(vector);
            if (skip !== undefined) {
                it.skip(`${vector.id}: ${skip}`, () => {});
                continue;
            }

            it(`${vector.id} (${vector.expected}): ${vector.description}`, () => {
                const exec = (): JSONObject => runner(vector);

                if (deviates(vector)) {
                    if (vector.expected === 'accepted')
                        expect(exec).toThrow();
                    else
                        exec();
                    return;
                }

                if (vector.expected === 'refused') {
                    expect(vector.control).toBeDefined();
                    if (vector.control !== undefined)
                        runner(vector.control);
                    expectRefusal(exec, vector);
                    return;
                }

                expect(exec()).toEqual(vector.result);
            });
        }
    }

    describe('absenceProofs', () => {
        runSuite(lifecycle.absenceProofs, runAbsenceCase);
    });

    describe('archiveSegments', () => {
        runSuite(lifecycle.archiveSegments, runArchiveCase);
    });

    describe('evidenceRecords', () => {
        runSuite(lifecycle.evidenceRecords, runEvidenceCase);
    });

    describe('epochRecoveries', () => {
        runSuite(lifecycle.epochRecoveries, runRecoveryCase);
    });

});
