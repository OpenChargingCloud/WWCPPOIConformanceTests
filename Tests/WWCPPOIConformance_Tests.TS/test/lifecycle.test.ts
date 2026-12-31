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
    verifyCheckpointEvidenceChain,
    verifyCheckpointEvidenceRecord,
    verifyEpochRecovery,
    verifyTrustedArchiveSegment,
    type ArchiveVerificationCoverage,
    type EvidenceChainPolicy,
    type EvidenceSignatureDecision,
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


// ---- Long-term checkpoint evidence chains and trusted archive segments (P9 and P10 of WWCP_POI.TS 0.8.0) -------------
//
// No part of SPECIFICATION.md yet, and WWCP_POI3 has no counterpart: their vectors require the capabilities
// `evidenceChain` and `trustedArchive`. Times are ISO 8601 in the vectors, milliseconds in the API.

interface LifetimeText {
    readonly from:        string;
    readonly until:       string;
    readonly renewBefore: string;
}

interface WitnessText {
    readonly witness: string;
    readonly key:     string;
}

interface RevocationText {
    readonly keyId:       string;
    readonly invalidFrom: string;
}

interface LifecycleChainCase {
    readonly trustAnchor:  string;
    readonly operator:     string;
    readonly at:           string;
    readonly checkpoints:  readonly string[];
    readonly chain:        readonly string[];
    readonly observations: readonly { readonly observedAt: string, readonly fullRecordSHA512: string }[];
    readonly policy: {
        readonly version:            string;
        readonly hashes:             Readonly<Record<string, LifetimeText>>;
        readonly signatures:         Readonly<Record<string, LifetimeText & { readonly minPublicKeyBytes: number }>>;
        readonly recordAlgorithms:   readonly string[];
        readonly witnesses?:         readonly WitnessText[];
        readonly requiredWitnesses?: number;
        readonly revocations?:       readonly RevocationText[];
    };
}

interface LifecycleTrustedArchiveCase {
    readonly trustAnchor:       string;
    readonly operator:          string;
    readonly at:                string;
    readonly segment:           string;
    readonly evidence:          readonly string[];
    readonly witnesses:         readonly WitnessText[];
    readonly requiredWitnesses: number;
    readonly revocations?:      readonly RevocationText[];
}

interface LifecycleVectorOf<C> {
    readonly id:               string;
    readonly description:      string;
    readonly expected:         'accepted' | 'refused';
    readonly reason?:          string;
    readonly control?:         C;
    readonly result?:          JSONObject;
    readonly knownDeviations?: readonly string[];
    readonly notApplicable?:   readonly string[];
    readonly requires?:        readonly string[];
}

const { evidenceChains, trustedArchiveSegments } = lifecycle as unknown as {
    readonly evidenceChains:         readonly (LifecycleChainCase & LifecycleVectorOf<LifecycleChainCase>)[];
    readonly trustedArchiveSegments: readonly (LifecycleTrustedArchiveCase & LifecycleVectorOf<LifecycleTrustedArchiveCase>)[];
};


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

function runArchiveCase(c: LifecycleArchiveCase & { readonly expected?: string }): JSONObject {
    const { expected } = c;
    let segment = parseJSON(c.segment);
    if (c.redactTargets !== undefined) {
        const redacted = redactArchiveSegment(segment, c.redactTargets, c.erasedAt ?? '', c.reasonText);
        const baseText = canonicalJSON(redacted['base'] ?? null);
        for (const t of c.redactTargets) {
            // Of a vector to be refused, a segment given back is no refusal, whatever it still says.
            if (expected !== 'refused' && baseText.includes(t.entityId))
                throw new Error(`Redacted base still contains erased entity '${t.entityId}'!`);
        }
        if (c.redactedStatements !== undefined) {
            const statements = Object.fromEntries([ 'checkpointPriceStatements', 'checkpointStatusStatements' ].map(name => [ name, redacted[name] ?? null ]));
            if (canonicalJSON(statements) !== c.redactedStatements)
                throw new Error('The archived statements of the redacted segment are not the expected ones!');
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

const iso    = (time: number): string => new Date(time).toISOString();
const sorted = (names: readonly string[]): string[] => [ ...names ].sort((a, b) => a < b ? -1 : a > b ? 1 : 0);

/** The trust context of a vector: its trust anchor, the key statement of its operator, at its time. */
function trustContextOf(c: { readonly trustAnchor: string, readonly operator: string, readonly at: string }): { trustCtx: TrustContext, opJson: JSONObject } {
    const anchor   = TrustAnchor.fromJSON(parseJSON(c.trustAnchor));
    const opJson   = parseJSON(c.operator) as JSONObject;
    const parsedOp = RoamingNetworkOperator.parse(opJson, anchor.id);
    if (parsedOp.keyStatement === undefined)
        throw new Error('Missing operator keyStatement in vector!');
    const trustCtx = TrustContext.create(anchor, KeyStatement.parse(parsedOp.keyStatement.json), {
        trustedIdentityKeyIds: anchor.keys,
        otherIdentityKeys:     parsedOp.identityKeys,
        at:                    Date.parse(c.at),
    });
    return { trustCtx, opJson };
}

const witnessesOf   = (witnesses: readonly WitnessText[] | undefined) =>
    (witnesses ?? []).map(w => ({ witness: w.witness, key: POIPublicKey.parse(parseJSON(w.key)) }));
const revocationsOf = (revocations: readonly RevocationText[] | undefined) =>
    revocations === undefined ? {} : { revocations: revocations.map(r => ({ keyId: r.keyId, invalidFrom: Date.parse(r.invalidFrom) })) };
const lifetimeOf    = (rule: LifetimeText) => ({ from: Date.parse(rule.from), until: Date.parse(rule.until), renewBefore: Date.parse(rule.renewBefore) });

function runChainCase(c: LifecycleChainCase): JSONObject {
    const { trustCtx, opJson } = trustContextOf(c);
    const policy = {
        version:          c.policy.version,
        hashes:           Object.fromEntries(Object.entries(c.policy.hashes).map(([ name, rule ]) => [ name, lifetimeOf(rule) ])),
        signatures:       Object.fromEntries(Object.entries(c.policy.signatures).map(([ name, rule ]) => [ name, { ...lifetimeOf(rule), minPublicKeyBytes: rule.minPublicKeyBytes } ])),
        recordAlgorithms: [ ...c.policy.recordAlgorithms ],
        ...(c.policy.witnesses         === undefined ? {} : { witnesses: witnessesOf(c.policy.witnesses) }),
        ...(c.policy.requiredWitnesses === undefined ? {} : { requiredWitnesses: c.policy.requiredWitnesses }),
        ...revocationsOf(c.policy.revocations),
    } as EvidenceChainPolicy;

    const verified = verifyCheckpointEvidenceChain(
        trustCtx,
        c.checkpoints.map(text => ({ checkpoint: parseJSON(text), operator: opJson })),
        c.chain.map(text => ({ record: parseJSON(text), operator: opJson })),
        c.observations.map(o => ({ observedAt: Date.parse(o.observedAt), fullRecordSHA512: o.fullRecordSHA512 })),
        policy,
    );

    const decision = (d: { hashAlgorithm: string, protectedThrough: number, holders: readonly string[], witnesses: readonly string[], signatures: readonly EvidenceSignatureDecision[] }): JSONObject => ({
        hashAlgorithm:    d.hashAlgorithm,
        protectedThrough: iso(d.protectedThrough),
        holders:          sorted(d.holders),
        witnesses:        sorted(d.witnesses),
        signatures:       d.signatures.map(s => ({ algorithm: s.algorithm, keyId: s.keyId, signedAt: iso(s.signedAt), publicKeyBytes: s.publicKeyBytes, result: s.result })),
    });

    return {
        policyVersion: verified.policyVersion,
        evaluatedAt:   iso(verified.evaluatedAt),
        checkpoints:   verified.checkpoints.map(cp => ({ checkpointId: cp.checkpointId, ...decision(cp) })),
        records:       verified.records.map(r => ({
            sequence:         r.sequence,
            recordDigest:     r.recordDigest,
            observedAt:       iso(r.observedAt),
            fullRecordSHA512: r.fullRecordSHA512,
            ...decision(r),
        })),
    };
}

function runTrustedArchiveCase(c: LifecycleTrustedArchiveCase): JSONObject {
    const { trustCtx, opJson } = trustContextOf(c);
    const verified = verifyTrustedArchiveSegment(
        trustCtx,
        parseJSON(c.segment),
        c.evidence.map(text => ({ checkpoint: parseJSON(text), operator: opJson })),
        { witnesses: witnessesOf(c.witnesses), requiredWitnesses: c.requiredWitnesses, ...revocationsOf(c.revocations) },
    );

    const coverage = (v: ArchiveVerificationCoverage): JSONObject => ({
        supplied:             v.supplied,
        parsed:               v.parsed,
        integrityVerified:    v.integrityVerified,
        authorityVerified:    v.authorityVerified,
        missingCheckpointIds: [ ...v.missingCheckpointIds ],
    });

    return {
        segmentNumber:                 verified.segmentNumber,
        baseRedacted:                  verified.baseRedacted,
        redactedCommitIds:             [ ...verified.redactedCommitIds ],
        verifiedCheckpointIds:         [ ...verified.verifiedCheckpointIds ],
        archivedPriceCheckpointCount:  verified.archivedPriceCheckpointCount,
        archivedStatusCheckpointCount: verified.archivedStatusCheckpointCount,
        priceCoverage:                 coverage(verified.priceCoverage),
        statusCoverage:                coverage(verified.statusCoverage),
        uncoveredCommitIds:            [ ...verified.uncoveredCommitIds ],
        authorities:                   verified.authorities.map(a => ({ checkpointId: a.checkpointId, signedBy: sorted(a.signedBy), witnessedBy: sorted(a.witnessedBy) })),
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


describe('poi-lifecycle.json: absence proofs, GDPR archive redaction, PQ evidence records & epoch recovery (8.4, 10.6, 14.12-14.14), evidence chains and trusted archives', () => {

    it('loads all lifecycle vector suites', () => {
        assertLoaded('poi-lifecycle.json', 'absenceProofs',   lifecycle.absenceProofs,   10);
        assertLoaded('poi-lifecycle.json', 'archiveSegments', lifecycle.archiveSegments, 8);
        assertLoaded('poi-lifecycle.json', 'evidenceRecords', lifecycle.evidenceRecords, 8);
        assertLoaded('poi-lifecycle.json', 'epochRecoveries', lifecycle.epochRecoveries, 8);
        assertLoaded('poi-lifecycle.json', 'evidenceChains',         evidenceChains,         12);
        assertLoaded('poi-lifecycle.json', 'trustedArchiveSegments', trustedArchiveSegments, 8);
    });

    function runSuite<C>(list: readonly (C & {
        readonly id: string;
        readonly description: string;
        readonly expected: 'accepted' | 'refused';
        readonly reason?: string;
        readonly reasons?: Readonly<Record<string, string>>;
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
                    if (vector.expected === 'accepted') {
                        // Refused, or taken with another result.
                        let found: JSONObject | undefined;
                        try { found = exec(); } catch { found = undefined; }
                        expect(found).not.toEqual(vector.result);
                    }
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

    describe('evidenceChains', () => {
        runSuite(evidenceChains, runChainCase);
    });

    describe('trustedArchiveSegments', () => {
        runSuite(trustedArchiveSegments, runTrustedArchiveCase);
    });

});
