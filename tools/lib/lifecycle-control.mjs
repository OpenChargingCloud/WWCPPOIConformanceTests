/*
 * Copyright (c) 2014-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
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
import { decodeCbor, sha256, utf8, verifiesWith } from './crypto.mjs';
import { isPublicHTTPS, isPublicationId } from './discovery-control.mjs';
import { CHILD_PARENTS, canonical, childArrays, eTagsOf, hashOf, mth, numberOf, parseRaw } from './encoding.mjs';
import { certificateSignatureInput, chainControlOf, checkpointAsSigned, checkpointIdOf, commitIdOf, commitSignatureInput, digestHex, policyIdOf, roleSignatureInput } from './poi.mjs';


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

    const { record, content, holders, witnessedBy, checkpoints } = evidenceRecordCheck(vector);

    return {
        recordDigest:          digestOf(record.hashAlgorithm, canonical(content)),
        sequence:              record.sequence,
        signedByHoldersCount:  holders.length,
        witnessedBy,
        verifiedCheckpointIds: checkpoints.map(checkpoint => checkpoint['@id']),
    };

}

/** An Error of a quorum missed, which the policy of an evidence chain may be blamed for (P9 of WWCP_POI.TS). */
const quorumMissed = (message) => Object.assign(new Error(message), { quorum: true });

/** The signature algorithms of section 4 of SPECIFICATION.md. */
const COSE_SIGNING_ALGORITHMS = [ 'Ed25519', 'Ed448', 'EdDSA', 'ES256', 'ES384', 'ES512', 'ES256K', 'ESP256', 'ESP384', 'ESP512', 'ESB256', 'ESB320', 'ESB384', 'ESB512',
                                  'ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87', 'ML-DSA-44-Ed25519', 'PS256', 'PS384', 'PS512', 'RS256', 'RS384', 'RS512' ];

/** What a reader asks of the values of a document, each refusal in the words of WWCP_POI3. */
const refuse   = (message) => { throw new Error(message); };
const only     = (object, what, ...names) => {
    const other = Object.keys(object).find(name => !names.includes(name));
    if (other !== undefined)
        refuse(`${what} must not name the property '${other}'!`);
};
const isObject = (value) => value !== null && typeof value === 'object' && !Array.isArray(value);
const isNumber = (value, least) => Number.isSafeInteger(value) && value >= least;
const isHex    = (value, ...lengths) => typeof value === 'string' && lengths.includes(value.length) && /^[0-9a-f]+$/.test(value);
const isText   = (value) => typeof value === 'string' && value.trim() !== '';
const isTime   = (value) => typeof value === 'string' && /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/.test(value) && !Number.isNaN(time(value)) && new Date(value).toISOString() === value;

/** A checkpoint evidence record of 14.13 read, in the order of WWCP_POI3, or an Error in its words. */
function evidenceRecordRead(text) {

    const record = JSON.parse(text);

    if (!isObject(record))
        refuse('A checkpoint evidence record must be a JSON object!');
    only(record, 'A checkpoint evidence record', '@context', 'roamingNetworkId', 'sourceEpoch', 'targetEpoch', 'sequence', 'previousRecordDigest', 'hashAlgorithm',
         'signatureAlgorithms', 'checkpoints', 'archiveTree', 'createdAt', 'signatures');
    if (record['@context'] !== EVIDENCE_RECORD_CONTEXT)
        refuse(`The JSON-LD context of a checkpoint evidence record must be '${EVIDENCE_RECORD_CONTEXT}'!`);
    if (!isPublicationId(record.roamingNetworkId, 128))
        refuse('Invalid roamingNetworkId in checkpoint evidence record!');
    if (!isNumber(record.sourceEpoch, 1) || !isNumber(record.targetEpoch, record.sourceEpoch) || record.targetEpoch > 0xffffffff)
        refuse('Invalid sourceEpoch / targetEpoch in checkpoint evidence record!');
    if (!isNumber(record.sequence, 0))
        refuse('Invalid sequence in checkpoint evidence record!');
    if (![ 'sha384', 'sha512' ].includes(record.hashAlgorithm))
        refuse('Checkpoint evidence record hashAlgorithm must be sha384 or sha512!');

    const digits = record.hashAlgorithm === 'sha384' ? 96 : 128;
    if (record.previousRecordDigest !== undefined && !isHex(record.previousRecordDigest, digits))
        refuse('Invalid previousRecordDigest in checkpoint evidence record!');
    if ((record.sequence === 0) !== (record.previousRecordDigest === undefined))
        refuse('Initial evidence record (sequence 0) omits previousRecordDigest; renewals (sequence >= 1) require it!');

    const algorithms = record.signatureAlgorithms;
    if (!Array.isArray(algorithms) || algorithms.length < 1 || algorithms.length > 8)
        refuse('Checkpoint evidence record signatureAlgorithms must hold 1 to 8 algorithms!');
    if (algorithms.some((algorithm, index) => !COSE_SIGNING_ALGORITHMS.includes(algorithm) || (index > 0 && ordinal(algorithms[index - 1], algorithm) >= 0)))
        refuse('Checkpoint evidence record signatureAlgorithms must be strictly ordered canonical COSE signing algorithms!');
    if (!algorithms.some(algorithm => POST_QUANTUM_ALGORITHMS.includes(algorithm)))
        refuse(`Checkpoint evidence record signatureAlgorithms must name a post-quantum algorithm (${POST_QUANTUM_ALGORITHMS.join(', ')})!`);

    const entries = record.checkpoints;
    if (!Array.isArray(entries) || entries.length < 1 || entries.length > 1024)
        refuse('Checkpoint evidence record checkpoints must hold 1 to 1024 entries!');
    for (const [ index, entry ] of entries.entries()) {
        if (!isObject(entry))
            refuse(`Checkpoint evidence entry ${index} must be a JSON object!`);
        only(entry, 'A checkpoint evidence entry', 'checkpointId', 'sequence', 'commitId', 'eTags', 'fullCheckpointDigest');
        if (!isHex(entry.checkpointId, 64, 96, 128) || !isHex(entry.commitId, 64, 96, 128) || !isHex(entry.fullCheckpointDigest, digits) ||
            !isNumber(entry.sequence, 0) || !Array.isArray(entry.eTags) || entry.eTags.length === 0)
            refuse(`Invalid fields on checkpoint evidence entry ${index}!`);
        if (index > 0 && entry.sequence <= entries[index - 1].sequence)
            refuse('Checkpoint evidence entries must be strictly ordered by checkpoint sequence!');
        if (entries.slice(0, index).some(other => other.checkpointId === entry.checkpointId))
            refuse('Checkpoint evidence entries must name every checkpoint once!');
        for (const eTag of entry.eTags) {
            if (!Array.isArray(eTag) || eTag.length !== 4 || eTag.some(part => typeof part !== 'string'))
                refuse('A JSON ETag must be [format, algorithm, encoding, encodedDigest].');
            if (eTag[2] !== 'hex')
                refuse(`An ETag of a change set or a commit must be written in hex, not in '${eTag[2]}': they are signed as they are written.`);
        }
    }

    const tree = record.archiveTree;
    if (!isObject(tree))
        refuse('Invalid archiveTree in checkpoint evidence record!');
    only(tree, 'An archiveTree', '@merkleRoot', '@size');
    if (!isHex(tree['@merkleRoot'], digits) || tree['@size'] !== entries.length)
        refuse('Invalid archiveTree in checkpoint evidence record!');
    if (mth(hashOf(record.hashAlgorithm), entries.map(entry => utf8(canonical(entry)))).toString('hex') !== tree['@merkleRoot'])
        refuse('Checkpoint evidence record archiveTree @merkleRoot does not match its checkpoints!');

    if (!isTime(record.createdAt))
        refuse('Invalid createdAt timestamp in checkpoint evidence record!');

    if (!Array.isArray(record.signatures) || record.signatures.length < 1 || record.signatures.length > 32)
        refuse('Checkpoint evidence record signatures must hold 1 to 32 entries!');
    const seen = new Set();
    for (const signature of record.signatures) {
        if (!isObject(signature))
            refuse('Each signature must be a JSON object!');
        only(signature, 'A checkpoint evidence record signature', 'algorithm', 'keyId', 'role', 'signer', 'signedAt', 'value');
        if (!isText(signature.algorithm) || !isHex(signature.keyId, 64) || !isText(signature.role) || !isText(signature.value) || !isTime(signature.signedAt) ||
            (signature.signer !== undefined && !isPublicationId(signature.signer, 128)))
            refuse('Invalid signature fields on checkpoint evidence record!');
        const signs = `${signature.keyId} ${signature.role}`;
        if (seen.has(signs))
            refuse('Duplicate (keyId, role) signature on checkpoint evidence record!');
        seen.add(signs);
    }

    return record;

}

/**
 * A checkpoint evidence record of 14.13 verified: what counted, or an Error in the words of WWCP_POI3. A constraint,
 * where given, is asked of every signature that verified, before it counts (the algorithm policy of an evidence chain).
 */
function evidenceRecordCheck(vector, constraint = () => true) {

    const record    = evidenceRecordRead(vector.record);
    const previous  = vector.previousRecord === undefined ? undefined : evidenceRecordRead(vector.previousRecord);
    const anchor    = JSON.parse(vector.trustAnchor);
    const operator  = vector.targetOperator === false ? undefined : JSON.parse(vector.operator);
    const at        = time(vector.at);
    const witnesses = (vector.witnesses ?? []).map(w => ({ witness: w.witness, key: JSON.parse(w.key) }));
    const revoked   = (keyId, t) => (vector.revocations ?? []).some(r => r.keyId === keyId && time(r.invalidFrom) <= t);
    const refuse    = (message) => { throw new Error(message); };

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
        if (previous === undefined)
            refuse('Renewal evidence record (sequence >= 1) requires the previous evidence record!');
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
            if (certified !== undefined && verifies(signature.algorithm, certified.signingKey, input, signature.value) && constraint(signature, certified.signingKey.key))
                holders.add(certified.holder);
        }
        else if (signature.role === 'witness') {
            const trusted = witnesses.find(w => w.witness === signature.signer && w.key['@id'] === signature.keyId);
            if (trusted !== undefined && validAt(trusted.key, signedAt) && maySign(trusted.key, 'party') && !witnessKeys.has(trusted.key['@id']) &&
                verifies(signature.algorithm, trusted.key, input, signature.value) && constraint(signature, trusted.key.key)) {
                witnessedBy.add(trusted.witness);
                witnessKeys.add(trusted.key['@id']);
            }
        }

    }

    const requireOperatorQuorum = vector.requireOperatorQuorum ?? true;
    const requiredWitnesses     = vector.requiredWitnesses     ?? 0;

    if (requireOperatorQuorum && holders.size < requiredHolders)
        throw quorumMissed(`Checkpoint evidence record carries ${holders.size} RNO holder signature(s), requiring ${requiredHolders}!`);

    if (witnessedBy.size < requiredWitnesses || (!requireOperatorQuorum && requiredWitnesses === 0 && holders.size === 0 && witnessedBy.size === 0))
        throw quorumMissed(`Checkpoint evidence record is witnessed by ${witnessedBy.size} trusted witness(es), requiring ${requiredWitnesses}!`);

    return {
        record,
        content,
        holders:     [ ...holders ].sort(ordinal),
        witnessedBy: [ ...witnessedBy ].sort(ordinal),
        checkpoints,
    };

}


/** An epoch recovery of 14.14 verified: its result, or an Error in the words of WWCP_POI3. */
export function epochRecoveryControl(vector) {

    const recovery   = JSON.parse(vector.recovery);
    const oldAnchor  = JSON.parse(vector.oldAnchor);
    const checkpoint = JSON.parse(vector.anchorCheckpoint);
    const witnesses  = (vector.witnesses ?? []).map(w => ({ witness: w.witness, key: JSON.parse(w.key), organization: w.organization }));
    const oldKeys    = (vector.oldIdentityKeys ?? []).map(text => JSON.parse(text));
    const at         = time(vector.at ?? fail(`${vector.id}: an epoch recovery is verified at a time the verifier gives (14.14, invariant 1)`));
    const refuse     = (message) => { throw new Error(message); };

    const requiredSurvivingHolders  = vector.requiredSurvivingHolders  ?? 1;
    const requiredAnchorWitnesses   = vector.requiredAnchorWitnesses   ?? 2;
    const requiredRecoveryWitnesses = vector.requiredRecoveryWitnesses ?? 2;

    // What its parser refuses, but what the trust anchor, the commit, the operator and the ETags of it are refused for
    // themselves: those vectors are not checked here (`read` of recoveryRefusals).
    only(recovery, 'An epoch recovery document', '@context', 'roamingNetworkId', 'abandonedEpoch', 'newEpoch', 'anchorCheckpoint', 'newAnchor', 'recoveryGenesis',
         'newOperator', 'reason', 'signedAt', 'validUntil', 'survivingHolderSignatures', 'witnessSignatures');
    if (recovery['@context'] !== EPOCH_RECOVERY_CONTEXT)
        refuse(`The JSON-LD context of an epoch recovery document must be '${EPOCH_RECOVERY_CONTEXT}'!`);
    if (!isPublicationId(recovery.roamingNetworkId, 128))
        refuse('Invalid roamingNetworkId in epoch recovery document!');
    if (!isNumber(recovery.abandonedEpoch, 1) || recovery.abandonedEpoch > 0xfffffffe)
        refuse('Invalid abandonedEpoch in epoch recovery document!');
    if (recovery.newEpoch?.epoch !== recovery.abandonedEpoch + 1)
        refuse('Epoch recovery newEpoch must equal abandonedEpoch + 1!');

    const reference = recovery.anchorCheckpoint;
    if (!isObject(reference))
        refuse('Invalid anchorCheckpoint in epoch recovery document!');
    only(reference, 'An anchorCheckpoint reference', 'checkpointId', 'sequence', 'commitId', 'revision', 'eTags');
    if (!isHex(reference.checkpointId, 64, 96, 128) || !isHex(reference.commitId, 64, 96, 128) || !isNumber(reference.sequence, 0) || !isNumber(reference.revision, 0) ||
        !Array.isArray(reference.eTags) || reference.eTags.length === 0)
        refuse('Invalid anchorCheckpoint fields in epoch recovery document!');

    // A trust anchor is written with an array for a holder of several keys alone, and its minConsensus unless 1 (8.6).
    const newAnchor = recovery.newAnchor;
    if (!isObject(newAnchor) || newAnchor['@context'] !== undefined)
        refuse("Epoch recovery newAnchor must be an embedded trust anchor without '@context'!");
    if (newAnchor['@id'] !== recovery.roamingNetworkId || !newAnchor.urls.every(isPublicHTTPS))
        refuse('Epoch recovery newAnchor must match roamingNetworkId and declare public HTTPS URLs!');
    if (newAnchor.keys.some(keys => Array.isArray(keys) && keys.length === 1) || newAnchor.minConsensus === 1)
        refuse('Epoch recovery newAnchor is not in canonical written form!');

    // Its genesis identified as WWCP_POI3 writes it: its profiles with their list of signature algorithms, an absent one
    // as [] (Achim's decision; WWCP_POI.TS 92eb108).
    const genesis   = recovery.recoveryGenesis;
    const written   = { ...without(genesis, '@id', 'signatures'), ...(genesis.profiles === undefined ? {} : { profiles: { ...genesis.profiles, signatureAlgorithms: genesis.profiles.signatureAlgorithms ?? [] } }) };
    const genesisId = digestHex(genesis.profiles?.identificationHash ?? 'sha256', canonical(written));
    if (genesisId !== genesis['@id'])
        refuse(`The commit identification '${genesis['@id']}' is not the one of its content, '${genesisId}'!`);
    if (genesis.roamingNetworkId !== recovery.roamingNetworkId || genesis.revision !== 0 || genesis.parentIds !== undefined || genesis.changeSet !== undefined ||
        genesis.profiles === undefined || genesis.epoch !== recovery.newEpoch.epoch ||
        canonical(written.profiles) !== canonical({ ...recovery.newEpoch.profiles, signatureAlgorithms: recovery.newEpoch.profiles.signatureAlgorithms ?? [] }))
        refuse('Epoch recovery recoveryGenesis must be a valid genesis commit of newEpoch!');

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

    if (!isPublicationId(recovery.reason, 1024))
        refuse('Epoch recovery reason must be a non-empty trimmed string!');
    if (!isTime(recovery.signedAt) || !isTime(recovery.validUntil) || time(recovery.validUntil) <= time(recovery.signedAt))
        refuse('Invalid signedAt / validUntil window on epoch recovery document!');

    const holderSignatures = recovery.survivingHolderSignatures ?? [];
    if (!Array.isArray(holderSignatures) || holderSignatures.length > 32)
        refuse('Invalid survivingHolderSignatures array!');
    const holderKeyIds = new Set();
    for (const signature of holderSignatures) {
        if (!isObject(signature))
            refuse('Invalid surviving holder signature!');
        only(signature, 'A surviving holder signature', 'algorithm', 'keyId', 'value');
        if (!isText(signature.algorithm) || !isHex(signature.keyId, 64) || !isText(signature.value) || holderKeyIds.has(signature.keyId))
            refuse('Invalid or duplicate surviving holder signature!');
        holderKeyIds.add(signature.keyId);
    }

    if (!Array.isArray(recovery.witnessSignatures) || recovery.witnessSignatures.length < 1 || recovery.witnessSignatures.length > 32)
        refuse('Epoch recovery witnessSignatures must hold 1 to 32 entries!');
    const witnessKeyIds = new Set();
    for (const signature of recovery.witnessSignatures) {
        if (!isObject(signature))
            refuse('Invalid recovery witness signature!');
        only(signature, 'A recovery witness signature', 'witness', 'algorithm', 'keyId', 'signedAt', 'value');
        if (!isPublicationId(signature.witness, 512) || !isText(signature.algorithm) || !isHex(signature.keyId, 64) || !isText(signature.value) ||
            !isTime(signature.signedAt) || witnessKeyIds.has(signature.keyId))
            refuse('Invalid or duplicate recovery witness signature!');
        witnessKeyIds.add(signature.keyId);
    }

    // What it verifies
    if (oldAnchor['@id'] !== recovery.roamingNetworkId)
        refuse('Epoch recovery roamingNetworkId does not match the local pre-loss trust anchor!');
    if (requiredSurvivingHolders < 0 || (requiredSurvivingHolders === 0 && vector.allowZeroSurvivingHolders !== true))
        refuse('Zero surviving holders require explicit AllowZeroSurvivingHolders policy override!');
    if (requiredAnchorWitnesses < 1 || requiredRecoveryWitnesses < 1)
        refuse('Epoch recovery requires at least 1 anchor witness and 1 recovery witness!');
    if (!(time(recovery.signedAt) <= at && at <= time(recovery.validUntil)))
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
    // Only the operator's identity keys, key statement, signing key certificates, quorum and lastChange, and the root's
    // lastChange, may differ (14.14; D31: WWCP_POI3 strips the whole operator).
    const stripped = (version) => canonical({ ...without(version, '@context', 'eTags', 'revision', 'lastChange', 'operator'),
                                              operator: without(version.operator ?? {}, 'identityKeys', 'keyStatement', 'signingKeyCertificates', 'minConsensus', 'lastChange') });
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
    };

}



// =====================================================================================================================
//  Long-term checkpoint evidence chains and trusted archive segments (P9 and P10 of WWCP_POI.TS 0.8.0; no part of
//  SPECIFICATION.md yet): what WWCP_POI.TS verifies, verifyCheckpointEvidenceChain and verifyTrustedArchiveSegment,
//  calculated again of the texts of a vector, in the order and the words of WWCP_POI.TS, the only implementation of them
// =====================================================================================================================

const iso       = (t) => new Date(t).toISOString();
const isInstant = (text) => typeof text === 'string' && !Number.isNaN(time(text));
const isMap     = (value) => typeof value === 'object' && value !== null && !Array.isArray(value);

/** The hash of an identification of POI, by its length (3). */
const identificationHashOf = (id) => ({ 64: 'sha256', 96: 'sha384', 128: 'sha512' })[id.length] ?? fail(`control: no identification ${id}`);

/** The signature algorithms an evidence chain policy may name, as WWCP_POI.TS knows them (SIGNATURE_ALGORITHMS). */
const SIGNATURE_ALGORITHMS = [ 'Ed25519', 'Ed448', 'ES256', 'ES384', 'ES512', 'ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87' ];

/** The bytes of a public key a signature is verified with: 04 || x || y of an EC2 key, x of an OKP key, pub of an AKP key. */
function publicKeyBytesOf(coseKey) {
    const map = decodeCbor(Buffer.from(coseKey, 'base64'));
    return map[1] === 1 ? map[-2].length
         : map[1] === 2 ? 1 + map[-2].length + map[-3].length
         : map[1] === 7 ? map[-1].length
         :                fail(`control: no public key bytes of a COSE key of kty ${map[1]}`);
}

/**
 * The holders and witnesses whose signatures of a checkpoint count (authorizeCheckpoint of WWCP_POI.TS): signed between
 * its createdAt and the time of evaluation, by a key not revoked then; an RNO holder's by a signing key the operator
 * certified then, a witness's by its trusted key; and the constraint, where given, asked of each that verified. Refused
 * in its words where the operator's quorum or the witnesses required are missed.
 */
function checkpointAuthority(anchor, operator, checkpoint, { at, witnesses, requiredWitnesses, revoked }, constraint = () => true) {

    if (checkpointIdOf(checkpoint, 'sha256') !== checkpoint['@id'])
        fail(`control: the checkpoint ${checkpoint['@id']} of a vector is not identified by its content`);
    if (checkpoint.roamingNetworkId !== anchor['@id'] || time(checkpoint.createdAt) > at)
        throw new Error('Foreign or future checkpoint');

    const holders     = new Set();
    const witnessedBy = new Set();
    const witnessKeys = new Set();
    let   required    = anchor.minConsensus ?? 1;

    for (const signature of checkpoint.signatures ?? []) {

        const signedAt = time(signature.signedAt);
        if (signedAt < time(checkpoint.createdAt) || signedAt > at || revoked(signature.keyId, signedAt))
            continue;

        const input = roleSignatureInput(CONTEXTS.checkpointSignature, signature, 'checkpoint', checkpointAsSigned(checkpoint));

        if (signature.role === 'roamingNetworkOperator') {
            const trust = operatorTrustAt(anchor, operator, signedAt, revoked);
            if (trust === undefined)
                continue;
            required = Math.max(required, trust.requiredConsensus);
            const certified = trust.holderOf(signature.keyId);
            if (certified !== undefined && verifies(signature.algorithm, certified.signingKey, input, signature.value) && constraint(signature, certified.signingKey.key))
                holders.add(certified.holder);
        }
        else if (signature.role === 'witness') {
            const trusted = witnesses.find(w => w.witness === signature.signer && w.key['@id'] === signature.keyId);
            if (trusted !== undefined && maySign(trusted.key, 'party') && validAt(trusted.key, signedAt) && !witnessKeys.has(signature.keyId) &&
                verifies(signature.algorithm, trusted.key, input, signature.value) && constraint(signature, trusted.key.key)) {
                witnessedBy.add(trusted.witness);
                witnessKeys.add(signature.keyId);
            }
        }

    }

    if (holders.size < required || witnessedBy.size < requiredWitnesses)
        throw quorumMissed('Historical checkpoint lacks the locally required RNO/witness quorum');

    return { holders: [ ...holders ].sort(ordinal), witnessedBy: [ ...witnessedBy ].sort(ordinal) };

}

/** A line of checkpoints (verifyCheckpointLine of WWCP_POI.TS): each following the one before, of a later revision. */
function checkpointLineControl(checkpoints) {
    checkpoints.forEach((checkpoint, index) => {
        const before = checkpoints[index - 1];
        if (before === undefined)
            return;
        if (checkpoint.roamingNetworkId !== before.roamingNetworkId || checkpoint.epoch !== before.epoch)
            throw new Error(`The checkpoint '${checkpoint['@id']}' is one of another roaming network or epoch!`);
        if (checkpoint.sequence !== before.sequence + 1 || checkpoint.previousId !== before['@id'])
            throw new Error(`The checkpoint '${checkpoint['@id']}' does not follow the checkpoint '${before['@id']}'!`);
        if (checkpoint.revision <= before.revision)
            throw new Error(`The checkpoint '${checkpoint['@id']}' is of an earlier revision than the one before!`);
    });
}

/** The witnesses, required witnesses and revocations of a policy, as a vector gives them. */
const historicalPolicyOf = (policy, at) => ({
    at,
    witnesses:         (policy.witnesses ?? []).map(w => ({ witness: w.witness, key: JSON.parse(w.key) })),
    requiredWitnesses: policy.requiredWitnesses ?? 0,
    revoked:           (keyId, t) => (policy.revocations ?? []).some(r => r.keyId === keyId && t >= time(r.invalidFrom)),
});


/**
 * A long-term checkpoint evidence chain verified (verifyCheckpointEvidenceChain of WWCP_POI.TS): its result, times as
 * ISO 8601 and names in ordinal order, or an Error in the words of WWCP_POI.TS. Every record is an evidence record of
 * 14.13 verified at the time it was observed, each checkpoint verified with its operator's quorum; and the local policy
 * of the verifier bounds when a hash or signature algorithm may create evidence and until when it preserves it.
 */
export function evidenceChainControl(vector) {

    const anchor   = JSON.parse(vector.trustAnchor);
    const operator = JSON.parse(vector.operator);
    const at       = time(vector.at);
    const policy   = vector.policy;
    const refuse   = (message) => { throw new Error(message); };

    // The policy: lifetimes [from, until) of creation, renewal strictly before renewBefore, the record algorithms of it.
    const lifetime = (rule) => isMap(rule) && isInstant(rule.from) && isInstant(rule.until) && isInstant(rule.renewBefore) &&
                               time(rule.from) < time(rule.until) && time(rule.until) <= time(rule.renewBefore);
    if (!isMap(policy) || typeof policy.version !== 'string' || policy.version.trim() === '' || !isMap(policy.hashes) || !isMap(policy.signatures) ||
        !Array.isArray(policy.recordAlgorithms) || !Number.isSafeInteger(policy.requiredWitnesses ?? 0) || (policy.requiredWitnesses ?? 0) < 0 ||
        (policy.revocations ?? []).some(r => !isInstant(r.invalidFrom) || !/^[0-9a-f]{64}$/u.test(r.keyId)) ||
        Object.entries(policy.hashes).some(([ name, rule ]) => ![ 'sha256', 'sha384', 'sha512' ].includes(name) || !lifetime(rule)) ||
        Object.entries(policy.signatures).some(([ name, rule ]) => !SIGNATURE_ALGORITHMS.includes(name) || !lifetime(rule) ||
                                                                   !Number.isSafeInteger(rule.minPublicKeyBytes) || rule.minPublicKeyBytes < 1) ||
        policy.recordAlgorithms.length === 0 || policy.recordAlgorithms.some(name => !Object.hasOwn(policy.signatures, name)))
        refuse('Invalid long-term verification policy');

    const checkpoints  = vector.checkpoints.map(text => JSON.parse(text));
    const chain        = vector.chain.map(text => JSON.parse(text));
    const observations = vector.observations ?? [];
    if (checkpoints.length === 0 || chain.length === 0 || chain.length !== observations.length)
        refuse('Expected checkpoints and one trusted observation per record');

    checkpointLineControl(checkpoints);

    // Every record observed independently, in sequence order: no later than the evaluation, no earlier than its
    // creation or the observation before, of the SHA-512 of the record as given, signatures and all.
    let lastObservation = -Infinity;
    chain.forEach((record, index) => {
        const observation = observations[index];
        if (record.sequence !== index)
            refuse(`record ${index}: Expected uninterrupted evidence starting at sequence zero`);
        if (!isInstant(observation.observedAt) || time(observation.observedAt) > at || time(observation.observedAt) < time(record.createdAt) ||
            time(observation.observedAt) < lastObservation || digestOf('sha512', canonical(record)) !== observation.fullRecordSHA512)
            refuse(`record ${index}: Missing or contradictory independent observation`);
        lastObservation = time(observation.observedAt);
    });

    const lifetimeFailure = (rule, createdAt, through) =>
        rule === undefined || createdAt < time(rule.from) || createdAt >= time(rule.until) ? 'EVIDENCE_ALGORITHM_INVALID'
      : through >= time(rule.renewBefore)                                                  ? 'EVIDENCE_RENEWAL_OVERDUE'
      :                                                                                      undefined;

    // The local lifetime policy applied to the signatures that verified, before they are counted; the policy blamed for a
    // missed quorum only where the quorum is reached without it.
    const decide = (stage, hashAlgorithm, createdAt, through, signedBy, verify) => {
        if (lifetimeFailure(Object.hasOwn(policy.hashes, hashAlgorithm) ? policy.hashes[hashAlgorithm] : undefined, createdAt, through) !== undefined)
            refuse(`${stage}: Hash outside its permitted lifetime`);
        const signatures = [];
        const constraint = (signature, coseKey) => {
            const rule           = Object.hasOwn(policy.signatures, signature.algorithm) ? policy.signatures[signature.algorithm] : undefined;
            const publicKeyBytes = publicKeyBytesOf(coseKey);
            const signedAt       = time(signature.signedAt);
            const result         = signedAt > signedBy ? 'EVIDENCE_ALGORITHM_INVALID'
                                 : lifetimeFailure(rule, signedAt, through) ?? (rule !== undefined && publicKeyBytes < rule.minPublicKeyBytes ? 'EVIDENCE_KEY_TOO_SMALL' : 'eligible');
            signatures.push({ algorithm: signature.algorithm, keyId: signature.keyId, signedAt: iso(signedAt), publicKeyBytes, result });
            return result === 'eligible';
        };
        try {
            const { holders, witnessedBy } = verify(constraint);
            return { hashAlgorithm, protectedThrough: iso(through), holders, witnesses: witnessedBy, signatures };
        }
        catch (error) {
            const reachedWithoutPolicy = () => { try { verify(() => true); return true; } catch (again) { if (again.quorum === true) return false; throw again; } };
            if (signatures.some(s => s.result !== 'eligible') && error.quorum === true && reachedWithoutPolicy())
                refuse(`${stage}: Quorum failed after algorithm policy filtering`);
            refuse(`${stage}: ${error.message}`);
        }
    };

    const first         = chain[0];
    const firstObserved = time(observations[0].observedAt);
    const historical    = historicalPolicyOf(policy, at);

    const checkpointDecisions = checkpoints.map((checkpoint, index) => {
        if (time(checkpoint.createdAt) > time(first.createdAt))
            refuse(`checkpoint ${index}: Evidence predates the checkpoint`);
        return {
            checkpointId: checkpoint['@id'],
            ...decide(`checkpoint ${index}`, identificationHashOf(checkpoint['@id']), time(checkpoint.createdAt), firstObserved, time(first.createdAt),
                      constraint => checkpointAuthority(anchor, operator, checkpoint, historical, constraint)),
        };
    });

    const recordDecisions = chain.map((record, index) => {
        const observedAt = time(observations[index].observedAt);
        const through    = index + 1 < chain.length ? time(observations[index + 1].observedAt) : at;
        const decision   = decide(`record ${index}`, record.hashAlgorithm, time(record.createdAt), through, observedAt, constraint => evidenceRecordCheck({
            trustAnchor:           vector.trustAnchor,
            operator:              vector.operator,
            record:                vector.chain[index],
            ...(index > 0 ? { previousRecord: vector.chain[index - 1] } : {}),
            checkpoints:           vector.checkpoints,
            at:                    iso(observedAt),
            requireOperatorQuorum: true,
            acceptedAlgorithms:    policy.recordAlgorithms,
            witnesses:             policy.witnesses ?? [],
            requiredWitnesses:     policy.requiredWitnesses ?? 0,
            revocations:           policy.revocations ?? [],
        }, constraint));
        return {
            sequence:         record.sequence,
            recordDigest:     digestOf(record.hashAlgorithm, canonical(without(record, 'signatures'))),
            observedAt:       iso(observedAt),
            fullRecordSHA512: observations[index].fullRecordSHA512,
            ...decision,
        };
    });

    return { policyVersion: policy.version, evaluatedAt: iso(at), checkpoints: checkpointDecisions, records: recordDecisions };

}


// ---- Trusted archive segments ---------------------------------------------------------------------------------------

/** The root of a Merkle tree of RFC 9162 of a leaf hash and its audit path (2.1.3.2), or undefined where it gives none. */
function rootOfAuditPath(hash, index, size, leafHash, path) {
    let fn = index, sn = size - 1, r = leafHash;
    for (const sibling of path) {
        const p = Buffer.from(sibling, 'hex');
        if (sn === 0)
            return undefined;
        if (fn % 2 === 1 || fn === sn) {
            r = hash(Buffer.concat([ Buffer.of(1), p, r ]));
            while (fn % 2 === 0 && fn !== 0) { fn >>= 1; sn >>= 1; }
        }
        else
            r = hash(Buffer.concat([ Buffer.of(1), r, p ]));
        fn >>= 1;
        sn >>= 1;
    }
    return sn === 0 ? r.toString('hex') : undefined;
}

/**
 * The skeleton of an entity of a pruned tree (8.2, 10.6): a child array given in full by the root of the tree of its
 * children, one given by some of its leaves and their audit paths by the root they give, one given as a skeleton as it is.
 */
function prunedSkeletonOf(entity, parent, hash) {
    const skeleton = { ...entity };
    for (const array of childArrays()[parent] ?? []) {
        const value = entity[array];
        const child = CHILD_PARENTS[array];
        if (Array.isArray(value))
            skeleton[array] = { '@merkleRoot': mth(hash, value.map(item => utf8(canonical(prunedSkeletonOf(item, child, hash))))).toString('hex'), '@size': value.length };
        else if (value?.['@leaves'] !== undefined) {
            const roots = value['@leaves'].map(leaf => rootOfAuditPath(hash, numberOf(leaf['@index']), numberOf(value['@size']),
                                                                         hash(Buffer.concat([ Buffer.of(0), utf8(canonical(prunedSkeletonOf(leaf['@entity'], child, hash))) ])), leaf['@auditPath']));
            if (roots.length === 0 || roots.some(root => root === undefined || root !== roots[0]))
                fail(`control: the leaves of the pruned child array ${array} of a vector give no one root`);
            skeleton[array] = { '@merkleRoot': roots[0], '@size': value['@size'] };
        }
    }
    return skeleton;
}

/**
 * An archive segment of 10.6 checked against authenticated checkpoints, ordered by sequence (checkSegment of
 * WWCP_POI.TS, authenticated): its base by the ETags of its root commit, its commits chained, every checkpoint's head a
 * commit of it and its commits Merkle tree that of its slice, the first one's head the base where the segment begins
 * later, and every archived statement batch of a checkpoint given matching its root. What the generator's own segments
 * cannot fail, the control does not word: it stops.
 */
function trustedSegmentCheck(text, checkpoints) {

    const segment = JSON.parse(text);
    const raw     = parseRaw(text);
    const info    = segment.info;
    const root    = segment.base.commit;
    const stop    = (what) => fail(`control: the archive segment ${info.number} of a vector ${what}`);

    if (root['@id'] !== info.rootId || root.revision !== info.fromRevision || commitIdOf(raw.base.commit, 'sha256') !== root['@id'])
        stop('has a base commit not of its info');

    const rootEpoch = root.epoch ?? 1;
    let   baseRedacted;
    if (segment.base.roamingNetwork !== undefined && segment.base.prunedRoamingNetwork === undefined) {
        baseRedacted = false;
        if (canonical(eTagsOf(raw.base.roamingNetwork)) !== canonical(root.eTags))
            stop('has a base roamingNetwork not of the ETags of its base commit');
    }
    else if (segment.base.roamingNetwork === undefined && segment.base.prunedRoamingNetwork !== undefined) {
        baseRedacted    = true;
        const algorithm = segment.base.hashAlgorithm;
        const hash      = hashOf(algorithm);
        const digest    = hash(Buffer.concat([ Buffer.of(0), utf8(canonical(prunedSkeletonOf(raw.base.prunedRoamingNetwork, 'roaming network', hash))) ])).toString('hex');
        if (!root.eTags.some(eTag => eTag[0] === 'effectiveTree' && eTag[1] === algorithm && eTag[3] === digest))
            stop('has a pruned base not of the effectiveTree ETag of its base commit');
    }
    else
        stop('has no base or two');

    if (segment.commits.length !== info.size)
        stop('has not as many commits as its info');

    const leaves            = new Map([ [ root['@id'], { commitId: root['@id'], eTags: root.eTags, revision: root.revision } ] ]);
    const redactedCommitIds = [];
    let   previous          = root;

    segment.commits.forEach((commit, index) => {
        if ((commit.epoch ?? 1) !== rootEpoch || commit['@id'] !== info.commitIds[index] || commit.roamingNetworkId !== root.roamingNetworkId ||
            commit.revision !== previous.revision + 1 || !commit.parentIds.includes(previous['@id']))
            stop(`has a commit ${commit['@id']} not chained`);
        if (commit.redacted !== undefined) {
            if (commit.changeSet !== undefined || commit.signatures !== undefined)
                stop(`has a redacted commit ${commit['@id']} with its changeSet or signatures`);
            redactedCommitIds.push(commit['@id']);
        }
        else if (commitIdOf(raw.commits[index], 'sha256') !== commit['@id'])
            stop(`has a commit ${commit['@id']} not identified by its content`);
        leaves.set(commit['@id'], { commitId: commit['@id'], eTags: commit.eTags, revision: commit.revision });
        previous = commit;
    });

    if (previous['@id'] !== info.endId || previous.revision !== info.toRevision)
        stop('does not end at its info.endId');

    // Every checkpoint covers the slice since the boundary before; the first one may authenticate the base directly.
    const proven                = new Set();
    const verifiedCheckpointIds = [];
    const after                 = new Map();
    info.commitIds.forEach((id, index) => { if (!after.has(id)) after.set(id, index + 1); });
    let boundary = info.rootId;

    for (const checkpoint of checkpoints) {
        const head = leaves.get(checkpoint.commitId);
        if (head === undefined || checkpoint.roamingNetworkId !== root.roamingNetworkId || checkpoint.epoch !== rootEpoch ||
            checkpoint.revision !== head.revision || canonical(checkpoint.eTags) !== canonical(head.eTags))
            throw new Error('Authenticated checkpoint head does not match the archive segment');
        if (checkpoint === checkpoints[0] && checkpoint.commitId === info.rootId && info.fromRevision > 0) {
            proven.add(info.rootId);
            continue;
        }
        const slice = [];
        if (checkpoint.commitId === info.rootId)
            slice.push(leaves.get(checkpoint.commitId));
        else {
            if (checkpoint.sequence === 0 && info.fromRevision === 0 && boundary === info.rootId)
                slice.push(leaves.get(info.rootId));
            for (let index = boundary === info.rootId ? 0 : after.get(boundary) ?? info.commitIds.length; index < info.commitIds.length; index++) {
                slice.push(leaves.get(info.commitIds[index]));
                if (info.commitIds[index] === checkpoint.commitId)
                    break;
            }
        }
        const hash = hashOf(identificationHashOf(checkpoint['@id']));
        if (slice.length !== checkpoint.commits['@size'] ||
            mth(hash, slice.map(leaf => utf8(canonical(leaf)))).toString('hex') !== checkpoint.commits['@merkleRoot'])
            stop(`does not give the commits Merkle tree of the checkpoint ${checkpoint['@id']}`);
        slice.forEach(leaf => proven.add(leaf.commitId));
        verifiedCheckpointIds.push(checkpoint['@id']);
        boundary = checkpoint.commitId;
    }

    // Every batch of archived statements read; one of a checkpoint given matching its root, one of another missing.
    const byId     = new Map(checkpoints.map(checkpoint => [ checkpoint['@id'], checkpoint ]));
    const coverage = (name, field) => {
        const batches = segment[name] ?? [];
        const missing = [];
        batches.forEach((batch, index) => {
            const checkpoint = byId.get(batch.checkpointId);
            if (checkpoint === undefined) {
                missing.push(batch.checkpointId);
                return;
            }
            const algorithm = identificationHashOf(checkpoint['@id']);
            const leafs     = raw[name][index][field].map(statement => createHash(algorithm).update(utf8(canonical(without(statement, 'value')))).digest());
            if (leafs.length !== 1)
                stop(`has more than one of archived ${field} of a checkpoint, whose order the control does not know`);
            if (checkpoint[field]?.['@size'] !== leafs.length || mth(hashOf(algorithm), leafs).toString('hex') !== checkpoint[field]['@merkleRoot'])
                stop(`has archived ${field} not of the root of the checkpoint ${checkpoint['@id']}`);
        });
        return { supplied: batches.length, parsed: batches.length, integrityVerified: batches.length - missing.length,
                 authorityVerified: batches.length - missing.length, missingCheckpointIds: [ ...new Set(missing) ] };
    };
    const priceCoverage  = coverage('checkpointPriceStatements',  'priceStatements');
    const statusCoverage = coverage('checkpointStatusStatements', 'statusStatements');

    return {
        segmentNumber:                 info.number,
        baseRedacted,
        redactedCommitIds,
        verifiedCheckpointIds,
        archivedPriceCheckpointCount:  priceCoverage.parsed,
        archivedStatusCheckpointCount: statusCoverage.parsed,
        priceCoverage,
        statusCoverage,
        uncoveredCommitIds:            [ ...leaves.keys() ].filter(id => !proven.has(id)),
    };

}

/**
 * A trusted archive segment verified (verifyTrustedArchiveSegment of WWCP_POI.TS): its result, or an Error in the words
 * of WWCP_POI.TS. Every checkpoint given is verified with its operator's quorum and the witnesses required, the line of
 * them continuous, and it covers every commit of the segment, its base, and every batch of archived statements.
 */
export function trustedArchiveSegmentControl(vector) {

    const anchor   = JSON.parse(vector.trustAnchor);
    const operator = JSON.parse(vector.operator);
    const policy   = historicalPolicyOf(vector, time(vector.at));

    if ((vector.evidence ?? []).length === 0)
        throw new Error('A trusted archive requires authenticated checkpoints');

    const authorities = vector.evidence.map(text => {
        const checkpoint = JSON.parse(text);
        const { holders, witnessedBy } = checkpointAuthority(anchor, operator, checkpoint, policy);
        return { checkpoint, authority: { checkpointId: checkpoint['@id'], signedBy: holders, witnessedBy } };
    }).sort((a, b) => a.checkpoint.sequence - b.checkpoint.sequence);

    const checkpoints = authorities.map(item => item.checkpoint);
    checkpointLineControl(checkpoints);

    const result = trustedSegmentCheck(vector.segment, checkpoints);
    if (result.uncoveredCommitIds.length > 0)
        throw new Error('The authenticated checkpoint line does not cover every archive commit');
    if (result.priceCoverage.missingCheckpointIds.length > 0 || result.statusCoverage.missingCheckpointIds.length > 0)
        throw new Error('An archived statement batch lacks an authenticated checkpoint');

    return { ...result, authorities: authorities.map(item => item.authority) };

}
