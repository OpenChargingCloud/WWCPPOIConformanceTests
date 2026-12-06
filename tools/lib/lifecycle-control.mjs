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
import { CONTEXT, CONTEXTS, fail, without } from './config.mjs';
import { sha256, utf8, verifiesWith } from './crypto.mjs';
import { canonical, eTagsOf, hashOf, mth, parseRaw } from './encoding.mjs';
import { certificateSignatureInput, chainControlOf, checkpointAsSigned, checkpointIdOf, commitSignatureInput, digestHex, policyIdOf, roleSignatureInput } from './poi.mjs';


// =====================================================================================================================
//  The control of section 14 of the generator: what a vector of evidence records (14.13) and epoch recoveries (14.14)
//  claims, calculated again of its own texts alone, as the verifier is given them, with node:crypto
// =====================================================================================================================
//
// The vectors are signed by the generator; that they are signed as it means is not yet that a verifier takes them as
// they claim. So each one is verified here a second time, from the texts of the vector, in the order and the words of
// WWCP_POI3 (CheckpointEvidenceRecord.TryVerify, EpochRecovery.TryVerify), which 14.13 and 14.14 follow: an accepted
// vector must give its `result`, a refused one must be refused with its `reason` (of WWCP_POI3 where they differ), and
// its `control` accepted. Every signature is verified, none taken for granted.

const EVIDENCE_RECORD_CONTEXT    = CONTEXT + 'checkpointEvidenceRecord/v1';
const EVIDENCE_SIGNATURE_CONTEXT = CONTEXT + 'checkpointEvidenceRecordSignature/v1';
const EPOCH_RECOVERY_CONTEXT     = CONTEXT + 'epochRecovery/v1';

const time      = (text) => Date.parse(text);
const digestOf  = (algorithm, text) => createHash(algorithm).update(utf8(text)).digest('hex');
const ordinal   = (a, b) => a < b ? -1 : a > b ? 1 : 0;
const holdersOf = (anchor) => anchor.keys.map(holder => Array.isArray(holder) ? holder : [ holder ]);

/** The post-quantum algorithms an evidence record names one of, and those a verifier accepts by default (14.13). */
const POST_QUANTUM_ALGORITHMS    = [ 'ML-DSA-44', 'ML-DSA-44-Ed25519', 'ML-DSA-65', 'ML-DSA-87' ];
const DEFAULT_ACCEPTED_ALGORITHMS = [ 'ML-DSA-65', 'ML-DSA-87' ];

/** Whether a key of POI (4.1) is valid at a time and may sign for a usage: without usages, for every one. */
const validAt   = (key, t) => (key.notBefore === undefined || time(key.notBefore) <= t) && (key.notAfter === undefined || t <= time(key.notAfter));
const maySign   = (key, usage) => key.usages === undefined || key.usages.includes(usage);
const verifies  = (algorithm, key, input, value) => verifiesWith(algorithm, key.key, input, value) === true;

const keyStatementControl = chainControlOf((identityKey, signature, input) => verifies(signature.algorithm, identityKey, input, signature.value));

/**
 * The trust in the operator at a time (8.6), of the trust anchor: its key statement signed by the quorum of the anchor
 * and valid then, and the certificate of a signing key, signed by an identity key of it before then. Undefined where
 * the operator is not trusted then; else its quorum and the holder of a signing key, or undefined for one not certified.
 */
function operatorTrustAt(anchor, operator, t, isRevoked) {

    const statement = operator.keyStatement;

    try {
        keyStatementControl([ statement ], new Map(holdersOf(anchor).map((keys, index) => [ index, keys ])),
                            { minConsensus: anchor.minConsensus ?? 1, at: new Date(t).toISOString() });
    }
    catch {
        return undefined;
    }

    const holderOf = (keyId) => {
        for (const certificate of operator.signingKeyCertificates ?? []) {
            const signingKey  = certificate.signingKey;
            const identityKey = statement.identityKeys.find(key => key['@id'] === certificate.keyId);
            if (signingKey['@id'] !== keyId || identityKey === undefined || time(certificate.signedAt) > t ||
                !validAt(signingKey, t) || !maySign(signingKey, 'party') || !validAt(identityKey, t) || isRevoked(certificate.keyId, t) ||
                !verifies(certificate.algorithm, identityKey, certificateSignatureInput(certificate), certificate.value))
                continue;
            return { holder: identityKey.holder, signingKey };
        }
        return undefined;
    };

    return { requiredConsensus: statement.minConsensus, holderOf };

}


/**
 * The holders of a trust anchor whose roamingNetworkOperator signatures among the given ones count (14.14, invariants 2
 * and 3; OperatorHoldersSigning of WWCP_POI3): by a signing key the operator certifies for an identity key the anchor
 * names, valid at its signedAt, for signing as a party, verifying, each holder once. Strict where the algorithms allowed
 * are given: then every one of them must count, and the first that does not refuses the recovery.
 */
function operatorHoldersSigning(operator, anchor, signatures, inputOf, allowed, refuse) {

    const holderIndexOf = new Map();
    holdersOf(anchor).forEach((keys, index) => keys.forEach(id => holderIndexOf.set(id, index)));

    const holders = new Set();

    for (const signature of signatures ?? []) {

        if (signature.role !== 'roamingNetworkOperator')
            continue;

        const certificate = operator?.signingKeyCertificates?.find(c => c.signingKey['@id'] === signature.keyId);
        const identityKey = certificate === undefined ? undefined : operator.identityKeys.find(key => key['@id'] === certificate.keyId);
        const signingKey  = certificate?.signingKey;
        let   why;

        if (certificate === undefined)
            why = `its key '${signature.keyId}' is not certified by the operator`;
        else if (identityKey === undefined)
            why = `The identity key '${certificate.keyId}' that certified the signing key '${signingKey['@id']}' is not given!`;
        else if (!holderIndexOf.has(certificate.keyId))
            why = `The signing key '${signingKey['@id']}' is certified by the identity key '${certificate.keyId}', which is not trusted!`;
        else if ((identityKey.holder ?? '') !== (signingKey.holder ?? '') || !validAt(identityKey, time(certificate.signedAt)) ||
                 !verifies(certificate.algorithm, identityKey, certificateSignatureInput(certificate), certificate.value))
            why = allowed === undefined ? 'its certificate does not hold' : fail(`control: a certificate of the signing key ${signingKey['@id']} that does not hold, whose words this control does not know`);
        else if (!maySign(signingKey, 'party') || !validAt(signingKey, time(signature.signedAt)))
            why = `its key '${signature.keyId}' is not valid at its signedAt or not for signing as a party`;
        else if (allowed !== undefined && !allowed(signature.algorithm))
            why = `its algorithm '${signature.algorithm}' is not permitted by newEpoch`;
        else if (!verifies(signature.algorithm, signingKey, inputOf(signature), signature.value))
            why = 'it does not verify';
        else
            holders.add(holderIndexOf.get(certificate.keyId));

        if (why !== undefined && allowed !== undefined)
            refuse(`Invalid roamingNetworkOperator signature of the recovery genesis by '${signature.keyId}': ${why}!`);

    }

    return holders;

}


/** A checkpoint evidence record of 14.13 verified: its result, or an Error in the words of WWCP_POI3. */
export function evidenceRecordControl(vector) {

    const record    = JSON.parse(vector.record);
    const anchor    = JSON.parse(vector.trustAnchor);
    const operator  = vector.targetOperator === false ? undefined : JSON.parse(vector.operator);
    const at        = time(vector.at);
    const witnesses = (vector.witnesses ?? []).map(w => ({ witness: w.witness, key: JSON.parse(w.key) }));
    const revoked   = (keyId, t) => (vector.revocations ?? []).some(r => r.keyId === keyId && time(r.invalidFrom) <= t);
    const refuse    = (message) => { throw new Error(message); };

    // What its parser refuses
    if (record['@context'] !== EVIDENCE_RECORD_CONTEXT)
        refuse(`The JSON-LD context of a checkpoint evidence record must be '${EVIDENCE_RECORD_CONTEXT}'!`);
    if (![ 'sha384', 'sha512' ].includes(record.hashAlgorithm))
        refuse('Checkpoint evidence record hashAlgorithm must be sha384 or sha512!');
    if ((record.sequence === 0) !== (record.previousRecordDigest === undefined))
        refuse('Initial evidence record (sequence 0) omits previousRecordDigest; renewals (sequence >= 1) require it!');
    if (!record.signatureAlgorithms.some(algorithm => POST_QUANTUM_ALGORITHMS.includes(algorithm)))
        refuse(`Checkpoint evidence record signatureAlgorithms must name a post-quantum algorithm (${POST_QUANTUM_ALGORITHMS.join(', ')})!`);
    if (record.archiveTree['@size'] !== record.checkpoints.length)
        refuse('Invalid archiveTree in checkpoint evidence record!');
    if (mth(hashOf(record.hashAlgorithm), record.checkpoints.map(entry => utf8(canonical(entry)))).toString('hex') !== record.archiveTree['@merkleRoot'])
        refuse('Checkpoint evidence record archiveTree @merkleRoot does not match its checkpoints!');
    if (new Set(record.signatures.map(s => `${s.keyId} ${s.role}`)).size !== record.signatures.length)
        refuse('Duplicate (keyId, role) signature on checkpoint evidence record!');

    // What it verifies
    if (record.roamingNetworkId !== anchor['@id'])
        refuse('Checkpoint evidence record belongs to a different roaming network!');
    if (time(record.createdAt) > at)
        refuse('Checkpoint evidence record createdAt is in the future!');

    // Which algorithms count is the verifier's choice: of its acceptedAlgorithms, ML-DSA-65 and ML-DSA-87 unless given.
    const acceptedAlgorithms = vector.acceptedAlgorithms ?? DEFAULT_ACCEPTED_ALGORITHMS;
    if (!record.signatureAlgorithms.some(algorithm => acceptedAlgorithms.includes(algorithm)))
        refuse(`Checkpoint evidence record accepts none of the signature algorithms of the verifier (${[ ...acceptedAlgorithms ].sort(ordinal).join(', ')})!`);

    const content = without(record, 'signatures');

    if (record.sequence > 0) {
        if (vector.previousRecord === undefined)
            refuse('Renewal evidence record (sequence >= 1) requires the previous evidence record!');
        const previous = JSON.parse(vector.previousRecord);
        if (previous.roamingNetworkId !== record.roamingNetworkId || record.sequence !== previous.sequence + 1 ||
            record.previousRecordDigest !== digestOf(record.hashAlgorithm, canonical(without(previous, 'signatures'))) ||
            time(record.createdAt) < time(previous.createdAt) || record.targetEpoch < previous.targetEpoch)
            refuse('Renewal evidence record does not validly chain from previous evidence record!');
    }

    const checkpoints = (vector.checkpoints ?? []).map(text => JSON.parse(text));
    if (checkpoints.length === 0)
        refuse('At least one checkpoint must be supplied to verify against the evidence record!');

    for (const checkpoint of checkpoints) {
        const id    = checkpoint['@id'];
        if (checkpointIdOf(checkpoint, 'sha256') !== id)
            fail(`control: the checkpoint ${id} of an evidence record vector is not identified by its content`);
        const entry = record.checkpoints.find(e => e.checkpointId === id);
        if (entry === undefined)
            refuse(`Checkpoint '${id}' is not bound in this checkpoint evidence record!`);
        if (checkpoint.roamingNetworkId !== record.roamingNetworkId || checkpoint.epoch !== record.sourceEpoch ||
            checkpoint.sequence !== entry.sequence || checkpoint.commitId !== entry.commitId ||
            canonical(checkpoint.eTags) !== canonical(entry.eTags) ||
            digestOf(record.hashAlgorithm, canonical(checkpoint)) !== entry.fullCheckpointDigest)
            refuse(`Checkpoint '${id}' fullCheckpointDigest mismatch in checkpoint evidence record!`);
    }

    // Which signatures count: of an algorithm of the record the verifier accepts, signed between createdAt and the time of evaluation, by a
    // key not revoked then; an RNO holder's by a signing key the operator certified then, a witness's by its trusted key.
    const holders       = new Set();
    const witnessedBy   = new Set();
    const witnessKeys   = new Set();
    let requiredHolders = anchor.minConsensus ?? 1;

    for (const signature of record.signatures) {

        const signedAt = time(signature.signedAt);
        if (!record.signatureAlgorithms.includes(signature.algorithm) || !acceptedAlgorithms.includes(signature.algorithm) || signedAt < time(record.createdAt) || signedAt > at || revoked(signature.keyId, signedAt))
            continue;

        const input = canonical({
            '@context':     EVIDENCE_SIGNATURE_CONTEXT,
            algorithm:      signature.algorithm,
            evidenceRecord: content,
            keyId:          signature.keyId,
            role:           signature.role,
            signedAt:       signature.signedAt,
            ...(signature.signer === undefined ? {} : { signer: signature.signer }),
        });

        if (signature.role === 'roamingNetworkOperator') {
            const trust = operator === undefined ? undefined : operatorTrustAt(anchor, operator, signedAt, revoked);
            if (trust === undefined)
                continue;
            requiredHolders = Math.max(requiredHolders, trust.requiredConsensus);
            const certified = trust.holderOf(signature.keyId);
            if (certified !== undefined && verifies(signature.algorithm, certified.signingKey, input, signature.value))
                holders.add(certified.holder);
        }
        else if (signature.role === 'witness') {
            const trusted = witnesses.find(w => w.witness === signature.signer && w.key['@id'] === signature.keyId);
            if (trusted !== undefined && validAt(trusted.key, signedAt) && maySign(trusted.key, 'party') && !witnessKeys.has(trusted.key['@id']) &&
                verifies(signature.algorithm, trusted.key, input, signature.value)) {
                witnessedBy.add(trusted.witness);
                witnessKeys.add(trusted.key['@id']);
            }
        }

    }

    const requireOperatorQuorum = vector.requireOperatorQuorum ?? true;
    const requiredWitnesses     = vector.requiredWitnesses     ?? 0;

    if (requireOperatorQuorum && holders.size < requiredHolders)
        refuse(`Checkpoint evidence record carries ${holders.size} RNO holder signature(s), requiring ${requiredHolders}!`);

    if (witnessedBy.size < requiredWitnesses || (!requireOperatorQuorum && requiredWitnesses === 0 && holders.size === 0 && witnessedBy.size === 0))
        refuse(`Checkpoint evidence record is witnessed by ${witnessedBy.size} trusted witness(es), requiring ${requiredWitnesses}!`);

    return {
        recordDigest:          digestOf(record.hashAlgorithm, canonical(content)),
        sequence:              record.sequence,
        signedByHoldersCount:  holders.size,
        witnessedBy:           [ ...witnessedBy ].sort(ordinal),
        verifiedCheckpointIds: checkpoints.map(checkpoint => checkpoint['@id']),
    };

}


/** An epoch recovery of 14.14 verified: its result, or an Error in the words of WWCP_POI3. */
export function epochRecoveryControl(vector) {

    const recovery   = JSON.parse(vector.recovery);
    const oldAnchor  = JSON.parse(vector.oldAnchor);
    const checkpoint = JSON.parse(vector.anchorCheckpoint);
    const witnesses  = (vector.witnesses ?? []).map(w => ({ witness: w.witness, key: JSON.parse(w.key), organization: w.organization }));
    const oldKeys    = (vector.oldIdentityKeys ?? []).map(text => JSON.parse(text));
    const at         = vector.at === undefined ? undefined : time(vector.at);
    const refuse     = (message) => { throw new Error(message); };

    const requiredSurvivingHolders  = vector.requiredSurvivingHolders  ?? 1;
    const requiredAnchorWitnesses   = vector.requiredAnchorWitnesses   ?? 2;
    const requiredRecoveryWitnesses = vector.requiredRecoveryWitnesses ?? 2;

    // What its parser refuses
    if (recovery['@context'] !== EPOCH_RECOVERY_CONTEXT)
        refuse(`The JSON-LD context of an epoch recovery document must be '${EPOCH_RECOVERY_CONTEXT}'!`);
    if (recovery.newEpoch?.epoch !== recovery.abandonedEpoch + 1)
        refuse('Epoch recovery newEpoch must equal abandonedEpoch + 1!');

    // Its genesis identified as WWCP_POI3 writes it: its profiles with their list of signature algorithms, an absent one
    // as [] (Achim's decision; WWCP_POI.TS 92eb108).
    const genesis   = recovery.recoveryGenesis;
    const written   = { ...without(genesis, '@id', 'signatures'), ...(genesis.profiles === undefined ? {} : { profiles: { ...genesis.profiles, signatureAlgorithms: genesis.profiles.signatureAlgorithms ?? [] } }) };
    const genesisId = digestHex(genesis.profiles?.identificationHash ?? 'sha256', canonical(written));
    if (genesisId !== genesis['@id'])
        refuse(`The commit identification '${genesis['@id']}' is not the one of its content, '${genesisId}'!`);

    // A signature that counts uses an algorithm of the new epoch, any it verifies where it names none (14.14, invariant 4).
    const newEpochAlgorithms = recovery.newEpoch.profiles?.signatureAlgorithms ?? [];
    const permitted          = (algorithm) => newEpochAlgorithms.length === 0 || newEpochAlgorithms.includes(algorithm);

    // The new operator is the operator of the recovery genesis: its key statement and the certificates of its signing
    // keys are signed in algorithms of the new epoch (14.14, invariant 1).
    for (const signature of recovery.newOperator.keyStatement.signatures)
        if (!permitted(signature.algorithm))
            refuse(`Epoch recovery newOperator keyStatement signature algorithm '${signature.algorithm}' is not permitted by newEpoch!`);
    for (const certificate of recovery.newOperator.signingKeyCertificates ?? [])
        if (!permitted(certificate.algorithm))
            refuse(`Epoch recovery newOperator certificate of the signing key '${certificate.signingKey['@id']}' algorithm '${certificate.algorithm}' is not permitted by newEpoch!`);

    if (time(recovery.signedAt) > time(recovery.validUntil))
        refuse('Invalid signedAt / validUntil window on epoch recovery document!');

    // What it verifies
    if (oldAnchor['@id'] !== recovery.roamingNetworkId)
        refuse('Epoch recovery roamingNetworkId does not match the local pre-loss trust anchor!');
    if (requiredSurvivingHolders < 0 || (requiredSurvivingHolders === 0 && vector.allowZeroSurvivingHolders !== true))
        refuse('Zero surviving holders require explicit AllowZeroSurvivingHolders policy override!');
    if (requiredAnchorWitnesses < 1 || requiredRecoveryWitnesses < 1)
        refuse('Epoch recovery requires at least 1 anchor witness and 1 recovery witness!');
    if (at !== undefined && !(time(recovery.signedAt) <= at && at <= time(recovery.validUntil)))
        refuse('Epoch recovery ceremony is not valid at the evaluation timestamp!');

    // 1. The anchor checkpoint, and the witness organizations that signed it
    const anchored = recovery.anchorCheckpoint;
    if (checkpointIdOf(checkpoint, 'sha256') !== checkpoint['@id'])
        fail(`control: the anchor checkpoint ${checkpoint['@id']} of an epoch recovery vector is not identified by its content`);
    if (checkpoint.roamingNetworkId !== recovery.roamingNetworkId || checkpoint.epoch !== recovery.abandonedEpoch ||
        checkpoint['@id'] !== anchored.checkpointId || checkpoint.sequence !== anchored.sequence || checkpoint.commitId !== anchored.commitId ||
        checkpoint.revision !== anchored.revision || canonical(checkpoint.eTags) !== canonical(anchored.eTags))
        refuse('Supplied anchor checkpoint does not match epoch recovery anchorCheckpoint!');

    const anchorOrganizations = new Set();
    const anchorWitnesses     = new Set();
    const anchorWitnessKeys   = new Set();

    for (const signature of checkpoint.signatures ?? []) {
        if (signature.role !== 'witness')
            continue;
        const trusted = witnesses.find(w => w.witness === signature.signer && w.key['@id'] === signature.keyId);
        if (trusted !== undefined && validAt(trusted.key, time(signature.signedAt)) && maySign(trusted.key, 'party') && !anchorWitnessKeys.has(trusted.key['@id']) &&
            verifies(signature.algorithm, trusted.key, roleSignatureInput(CONTEXTS.checkpointSignature, signature, 'checkpoint', checkpointAsSigned(checkpoint)), signature.value)) {
            anchorWitnessKeys.add(trusted.key['@id']);
            anchorWitnesses.add(trusted.witness);
            anchorOrganizations.add(trusted.organization ?? `id:${trusted.witness}`);
        }
    }

    if (anchorOrganizations.size < requiredAnchorWitnesses)
        refuse(`Anchor checkpoint carries ${anchorOrganizations.size} trusted witness organization(s), requiring ${requiredAnchorWitnesses}!`);

    // 2. The infrastructure preserved, both versions required: as their ETags name them, the operator the new one, the
    //    rest alike (14.14, invariant 3)
    if (vector.anchorVersion === undefined || vector.recoveryVersion === undefined)
        refuse('Epoch recovery requires both anchorVersion and recoveryVersion!');
    const anchorVersion   = parseRaw(vector.anchorVersion);
    const recoveryVersion = parseRaw(vector.recoveryVersion);
    if (canonical(eTagsOf(anchorVersion)) !== canonical(anchored.eTags))
        refuse('anchorVersion does not match anchorCheckpoint ETags!');
    if (canonical(eTagsOf(recoveryVersion)) !== canonical(recovery.recoveryGenesis.eTags))
        refuse('recoveryVersion does not match recoveryGenesis ETags!');
    if (recoveryVersion.operator === undefined || canonical(recoveryVersion.operator) !== canonical(recovery.newOperator))
        refuse('RecoveryVersion operator does not match epoch recovery newOperator!');
    const stripped = (version) => canonical(without(version, '@context', 'eTags', 'revision', 'lastChange', 'operator'));
    if (stripped(anchorVersion) !== stripped(recoveryVersion))
        refuse('RecoveryVersion alters non-operator network infrastructure relative to AnchorVersion!');

    // 2a. The anchor checkpoint carries the quorum of the operator of the old trust anchor, as the anchor version names
    //     it: witnesses alone make no anchor (14.14, invariant 2).
    const anchorHolders = operatorHoldersSigning(anchorVersion.operator, oldAnchor, checkpoint.signatures,
                                                 signature => roleSignatureInput(CONTEXTS.checkpointSignature, signature, 'checkpoint', checkpointAsSigned(checkpoint)), undefined, refuse);
    if (anchorHolders.size < (oldAnchor.minConsensus ?? 1))
        refuse(`Anchor checkpoint carries roamingNetworkOperator signatures of ${anchorHolders.size} holder(s) of the pre-loss trust anchor, requiring ${oldAnchor.minConsensus ?? 1}!`);

    // 2b. The recovery genesis carries the quorum of newAnchor, every roamingNetworkOperator signature of it valid, in an
    //     algorithm of the new epoch (14.14, invariant 3). It signs the genesis as WWCP_POI3 writes it, its profiles with
    //     their list of signature algorithms.
    const genesisHolders = operatorHoldersSigning(recoveryVersion.operator, recovery.newAnchor, genesis.signatures,
                                                  signature => commitSignatureInput(signature, { '@id': genesis['@id'], ...written }), permitted, refuse);
    if (genesisHolders.size < (recovery.newAnchor.minConsensus ?? 1))
        refuse(`Recovery genesis carries roamingNetworkOperator signatures of ${genesisHolders.size} holder(s) of newAnchor, requiring ${recovery.newAnchor.minConsensus ?? 1}!`);

    const contentPreserved = true;
    const content          = without(recovery, 'survivingHolderSignatures', 'witnessSignatures');

    // 3. The surviving holders of the old trust anchor
    const holderIndexOf = new Map();
    holdersOf(oldAnchor).forEach((keys, index) => keys.forEach(id => holderIndexOf.set(id, index)));

    const survivingHolders = new Set();
    for (const signature of recovery.survivingHolderSignatures ?? []) {
        const oldKey = oldKeys.find(key => key['@id'] === signature.keyId);
        if (!holderIndexOf.has(signature.keyId) || oldKey === undefined)
            continue;
        if (!validAt(oldKey, time(recovery.signedAt)))
            refuse(`Surviving holder identity key '${oldKey['@id']}' was not valid at signedAt!`);
        if (!permitted(signature.algorithm))
            refuse(`Surviving holder signature algorithm '${signature.algorithm}' is not permitted by newEpoch!`);
        if (!verifies(signature.algorithm, oldKey, canonical({ ...content, algorithm: signature.algorithm, keyId: signature.keyId, role: 'survivingHolder' }), signature.value))
            refuse('Invalid surviving holder signature on epoch recovery!');
        survivingHolders.add(holderIndexOf.get(signature.keyId));
    }

    if (survivingHolders.size < requiredSurvivingHolders)
        refuse(`Epoch recovery carries ${survivingHolders.size} surviving holder signature(s), requiring ${requiredSurvivingHolders}!`);

    // 4. The recovery witnesses, of independent organizations, within [signedAt, validUntil]
    const recoveryOrganizations = new Set();
    const recoveryWitnesses     = new Set();

    for (const signature of recovery.witnessSignatures ?? []) {
        const signedAt = time(signature.signedAt);
        if (signedAt < time(recovery.signedAt) || signedAt > time(recovery.validUntil))
            continue;
        const trusted = witnesses.find(w => w.witness === signature.witness && w.key['@id'] === signature.keyId);
        if (trusted === undefined)
            continue;
        if (!validAt(trusted.key, signedAt) || !maySign(trusted.key, 'party'))
            refuse(`Recovery witness key '${trusted.key['@id']}' is not valid or authorized for 'party'!`);
        if (!permitted(signature.algorithm))
            refuse(`Recovery witness signature algorithm '${signature.algorithm}' is not permitted by newEpoch!`);
        const input = canonical({ ...content, algorithm: signature.algorithm, keyId: signature.keyId, role: 'witness', signedAt: signature.signedAt, witness: signature.witness });
        if (!verifies(signature.algorithm, trusted.key, input, signature.value))
            refuse('Invalid witness signature on epoch recovery!');
        recoveryWitnesses.add(trusted.witness);
        recoveryOrganizations.add(trusted.organization ?? `id:${trusted.witness}`);
    }

    if (recoveryOrganizations.size < requiredRecoveryWitnesses)
        refuse(`Epoch recovery is signed by ${recoveryOrganizations.size} trusted witness organization(s), requiring ${requiredRecoveryWitnesses}!`);

    return {
        recoveryDigest:             sha256(utf8(canonical(content))),
        oldPolicyId:                policyIdOf(oldAnchor),
        newPolicyId:                policyIdOf(recovery.newAnchor),
        newEpoch:                   recovery.newEpoch.epoch,
        anchorWitnesses:            [ ...anchorWitnesses ].sort(ordinal),
        signedBySurvivingHolderIds: [ ...survivingHolders ].sort((a, b) => a - b),
        signedByWitnesses:          [ ...recoveryWitnesses ].sort(ordinal),
        contentPreserved,
    };

}

