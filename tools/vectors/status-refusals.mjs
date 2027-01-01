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

// What operational status statements are refused for (SPECIFICATION.md 12.6 and 14.11), beside the cases of status.mjs: a
// statement and its reservation as they are read and verified, the statements of a station at a point in time, and an
// availability audit with its checkpoints, witnesses and proofs. One change of a control each, signed again, so that nothing
// else is wrong of it. What each is refused for is calculated here a second time, in the words of WWCP_POI3 (`readStatement`, `verifyStatement`,
// `stationControl`, `availabilityControl`).

import { CONTEXT, CSHARP, TYPESCRIPT, deviation, fail, without } from '../lib/config.mjs';
import { sha256, utf8, verifiesWith } from '../lib/crypto.mjs';
import { RAW, canonical, hashOf, mth } from '../lib/encoding.mjs';
import { keyOf, seedOf } from '../lib/poi.mjs';

const STATEMENT_CONTEXT = CONTEXT + 'statusStatement/v1', PROOF_CONTEXT = CONTEXT + 'statusStatementProof/v1';
const NETWORK = 'rn1', CPO = 'DE*GEF', EVSE = 'DE*GEF*E1*1';

const by      = (csharp, typescript) => ({ [CSHARP]: csharp, [TYPESCRIPT]: typescript });
const ofCS    = (reason) => typeof reason === 'string' ? reason : reason[CSHARP];
const given   = (object) => Object.fromEntries(Object.entries(object).filter(([ , value ]) => value !== undefined));
const isText  = (value) => typeof value === 'string';
const isHex   = (value, ...lengths) => isText(value) && lengths.includes(value.length) && /^[0-9a-f]*$/u.test(value);
const isExact = (value) => isText(value) && value.length > 0 && value.trim() === value;
const isTime  = (value) => isText(value) && /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/u.test(value) && !Number.isNaN(Date.parse(value)) && new Date(value).toISOString() === value;
const isWhole = (value, least, greatest = Number.MAX_SAFE_INTEGER) => Number.isSafeInteger(value) && value >= least && value <= greatest;

/** What a control finds: the sentence something is refused for. */
class Refusal extends Error {}
const refuse = (sentence) => { throw new Refusal(sentence); };
const found  = (run) => { try { run(); } catch (error) { if (error instanceof Refusal) return error.message; throw error; } return undefined; };


// ---- The control of a status statement (12.6)

const OF_BOTH  = [ 'available', 'charging', 'error', 'inDeployment', 'offline', 'outOfService', 'removed', 'reserved', 'unknown', 'unspecified' ];
const STATUSES = { EVSE:            [ ...OF_BOTH, 'blocked', 'doorNotClosed', 'inoperative', 'occupied', 'outOfOrder', 'pluggedIn', 'unavailable', 'waitingForPlugin' ],
                   ChargingStation: [ ...OF_BOTH, 'partialAvailable', 'planned' ], ChargingPool: [ ...OF_BOTH, 'partialAvailable', 'planned' ] };
const ADMIN    = [ 'inDeployment', 'internalUse', 'operational', 'outOfService', 'planned', 'unknown', 'unspecified' ];
const LETTER   = { EVSE: 'E', ChargingStation: 'S', ChargingPool: 'P' };

const PROPERTIES  = [ '@context', 'roamingNetworkId', 'entityType', 'entityId', 'status', 'adminStatus', 'reservation', 'validFrom', 'validUntil', 'sequence', 'previous', 'after', 'role', 'signer', 'signedAt', 'algorithm', 'keyId', 'value' ];
const RESERVATION = [ '@context', 'reservationId', 'expiresAt', 'eMobilityProviderId', 'holderCommitment' ];

const digestOf = (statement) => sha256(utf8(canonical(without(statement, 'value'))));

function readReservation(reservation) {
    for (const property of Object.keys(reservation))
        if (!RESERVATION.includes(property))                     refuse(`Unknown property '${property}' of a status reservation!`);
    if (reservation['@context'] !== undefined)                   refuse("An embedded status reservation must not carry '@context'!");
    if (!isExact(reservation.reservationId))                     refuse('A status reservation requires a non-empty reservationId without leading or trailing whitespace!');
    if (reservation.expiresAt !== undefined && !isTime(reservation.expiresAt))
                                                                 refuse('The expiresAt of a status reservation must be written as yyyy-MM-ddTHH:mm:ss.fffZ!');
    if (reservation.eMobilityProviderId !== undefined && !(isText(reservation.eMobilityProviderId) && /^[A-Z]{2}-[A-Z0-9]{3}$/u.test(reservation.eMobilityProviderId)))
                                                                 refuse('The eMobilityProviderId of a status reservation must be a canonical e-mobility provider identification!');
    if (reservation.holderCommitment !== undefined && !isHex(reservation.holderCommitment, 64))
                                                                 refuse('The holderCommitment of a status reservation must be 64 lowercase hexadecimal digits!');
}

/** Reads a statement, without verifying its signature. */
function readStatement(statement) {
    if (statement === null || typeof statement !== 'object' || Array.isArray(statement))
                                                                 refuse('The given JSON text must be a JSON object!');
    const { entityType: type, entityId: id, sequence, previous, reservation, validFrom, validUntil } = statement;
    for (const property of Object.keys(statement))
        if (!PROPERTIES.includes(property))                      refuse(`Unknown property '${property}' of a status statement!`);
    if (statement['@context'] !== undefined && statement['@context'] !== STATEMENT_CONTEXT)
                                                                 refuse(`The JSON-LD context of the status statement must be '${STATEMENT_CONTEXT}'!`);
    if (!isExact(statement.roamingNetworkId))                    refuse('Missing or invalid roaming network identification of the status statement!');
    if (!isText(type) || LETTER[type] === undefined)             refuse('The entity type of a status statement must be ChargingPool, ChargingStation or EVSE!');
    const operator = isText(id) ? new RegExp(`^([A-Za-z]{2}\\*[A-Za-z0-9]{3})\\*${LETTER[type]}[A-Za-z0-9*]+$`, 'u').exec(id)?.[1].toUpperCase() : undefined;
    if (operator === undefined)                                  refuse(`Missing or invalid identification of the ${type} of the status statement!`);
    if (!STATUSES[type].includes(statement.status))              refuse(`Missing or invalid operational status of the ${type} status statement!`);
    if (statement.adminStatus !== undefined && !ADMIN.includes(statement.adminStatus) && !(type === 'EVSE' && statement.adminStatus === 'blocked'))
                                                                 refuse(`Invalid administrative status of the ${type} status statement!`);
    if (reservation !== undefined) {
        if (statement.status !== 'reserved')                     refuse("A status statement may carry a reservation only when its status is 'reserved'!");
        if (reservation === null || typeof reservation !== 'object' || Array.isArray(reservation))
                                                                 refuse('The reservation of a status statement must be a JSON object!');
        const of = found(() => readReservation(reservation));
        if (of !== undefined)                                    refuse(`Invalid reservation of the status statement: ${of}`);
    }
    if (!isTime(validFrom))                                      refuse('The beginning of the validity must be written as yyyy-MM-ddTHH:mm:ss.fffZ!');
    if (validUntil !== undefined && !isTime(validUntil))         refuse('The end of the validity must be written as yyyy-MM-ddTHH:mm:ss.fffZ!');
    if (!isWhole(sequence, 0))                                   refuse('Missing or invalid sequence!');
    if (previous !== undefined && !isHex(previous, 64))          refuse('The digest of the statement before must be 64 lowercase hexadecimal digits!');
    if ((sequence === 0) !== (previous === undefined))           refuse('A status statement names the digest of the one before it, unless it is the first one of its entity!');
    if (statement.after !== undefined && !isHex(statement.after, 64, 96, 128))
                                                                 refuse('The checkpoint a status statement was made after must be a checkpoint identification!');
    if (statement.role !== 'chargingStationOperator')            refuse("A status statement is signed in the role 'chargingStationOperator'!");
    if (statement.signer !== operator)                           refuse(`A status statement of the ${type} '${id}' is signed by its operator '${operator}'!`);
    if (!isTime(statement.signedAt))                             refuse('The signing timestamp must be written as yyyy-MM-ddTHH:mm:ss.fffZ!');
    if (!isExact(statement.algorithm) || !isExact(statement.keyId) || !isText(statement.value) || statement.value === '')
                                                                 refuse('A status statement requires an algorithm, a key identification and a value!');
    if (validFrom < statement.signedAt)                          refuse('A status statement is not valid before it was signed!');
    if (validUntil !== undefined && validUntil <= validFrom)     refuse('A status statement must be valid until after it is valid from!');
    if (reservation?.expiresAt < validFrom)                      refuse('The reservation expiresAt must not be before validFrom!');
    if (validUntil !== undefined && reservation?.expiresAt > validUntil)
                                                                 refuse('The reservation expiresAt must not be after validUntil!');
}

const isValidAt = (key, time) => (key.notBefore === undefined || key.notBefore <= time) && (key.notAfter === undefined || time <= key.notAfter);

/** Verifies the signature of a statement with the signing keys of its operator, as JSON. */
function verifyStatement(statement, signingKeys) {
    const key = signingKeys.find(signingKey => signingKey['@id'] === statement.keyId), signing = `The signing key '${statement.keyId}' of the charging station operator '${statement.signer}'`;
    if (key === undefined)                                       refuse(`The key '${statement.keyId}' of the status statement is no signing key of the charging station operator '${statement.signer}'!`);
    if (!isValidAt(key, statement.signedAt))                     refuse(`${signing} is not valid at ${statement.signedAt}, when the status statement was signed!`);
    if (key.usages !== undefined && !key.usages.includes('statusStatements'))
                                                                 refuse(`${signing} may not sign 'statusStatements', only ${key.usages.map(usage => `'${usage}'`).join(', ')}!`);
    if (restrictedTo(key.key) !== undefined && restrictedTo(key.key) !== statement.algorithm)
                                                                 refuse(`The signature algorithm '${statement.algorithm}' differs from the key's algorithm restriction '${restrictedTo(key.key)}'!`);
    const value = Buffer.from(statement.value, 'base64');
    if (value.length === 0 || value.toString('base64') !== statement.value || statement.algorithm !== (key.key.startsWith('owEB') ? 'Ed25519' : 'ES256') ||
        !verifiesWith(statement.algorithm, unrestricted(key.key), canonical(without(statement, 'value')), statement.value))
                                                                 refuse('The signature of the status statement is invalid: ');
}


// ---- A key restricted to an algorithm: the COSE key of ES256 naming its algorithm (RFC 9052, label 3), of the same thumbprint (RFC 9679)

const ESP256 = Buffer.from([ 0x03, 0x28 ]);                                                 // 3: -9, ESP256

const restrictedTo = (coseKey) => { const bytes = Buffer.from(coseKey, 'base64'); return bytes[0] === 0xa5 && bytes.subarray(3, 5).equals(ESP256) ? 'ESP256' : undefined; };
const unrestricted = (coseKey) => { const bytes = Buffer.from(coseKey, 'base64'); return restrictedTo(coseKey) === undefined ? coseKey : Buffer.concat([ Buffer.of(0xa4), bytes.subarray(1, 3), bytes.subarray(5) ]).toString('base64'); };
const restricted   = (coseKey) => { const bytes = Buffer.from(coseKey, 'base64'); return bytes[0] === 0xa4 ? Buffer.concat([ Buffer.of(0xa5), bytes.subarray(1, 3), ESP256, bytes.subarray(3) ]).toString('base64') : fail('status-refusals: no COSE key of ES256'); };


// ---- The controls of the statements of a station (14.11), and of an availability audit

const STATION  = { ChargingPool: [ 'DE*GEF*P1' ], ChargingStation: [ 'DE*GEF*S1' ], EVSE: [ EVSE, 'DE*GEF*E1*2' ] };
const folded   = (id) => id.replaceAll('*', '').toUpperCase();
const keysOf   = (proofText) => JSON.parse(proofText).roamingNetwork.chargingStationOperators['@leaves'][0]['@entity'].signingKeys;
const inOrder  = (statements) => [ ...new Map(statements.map(statement => [ digestOf(statement), statement ])).values() ].sort((l, r) => l.sequence - r.sequence);

/** The statements of a station at a point in time. */
function stationControl({ stationProof, statements }) {
    const given = JSON.parse(statements).statusStatements, byEntity = new Map();
    for (const statement of given)
        readStatement(statement);
    for (const statement of given) {
        const { entityType: type, entityId: id } = statement, known = STATION[type].find(other => folded(other) === folded(id));
        if (known === undefined)                                 refuse(`The status statement of the ${type} '${id}' is none of the station, its pool or its EVSEs!`);
        if (known !== id)                                        refuse(`The status statement names the ${type} '${known}' as '${id}': it has to name it as the roaming network does!`);
        if (statement.roamingNetworkId !== NETWORK)              refuse(`The status statement is one of the roaming network '${statement.roamingNetworkId}', not of '${NETWORK}'!`);
        verifyStatement(statement, keysOf(stationProof));
        byEntity.set(`${type}:${id}`, [ ...byEntity.get(`${type}:${id}`) ?? [], statement ]);
    }
    for (const [ , statements ] of byEntity)
        inOrder(statements).forEach((statement, i, ordered) => {
            const before = ordered[i - 1], { entityType: type, entityId: id, sequence } = statement;
            if (before === undefined)
                return;
            if (sequence === before.sequence)                    refuse(`Two status statements of one sequence of '${type}:${folded(id)}': a split view!`);
            if (sequence !== before.sequence + 1 || statement.previous !== digestOf(before))
                                                                 refuse(`The status statement ${sequence} of the ${type} '${id}' does not follow the one before!`);
            if (statement.validFrom < before.validFrom)          refuse(`The status statement ${sequence} of the ${type} '${id}' has validFrom before statement ${before.sequence}!`);
        });
}

/** The root a path leads to (RFC 9162, 2.1.3.2), undefined where it does not fit the index and the size. */
function rootOfPath(leaf, index, size, path) {
    const node = (left, right) => hashOf('sha256')(Buffer.concat([ Buffer.of(1), left, right ]));
    const walk = (index, size, path) => {
        if (size === 1)
            return path.length === 0 ? mth(hashOf('sha256'), [ leaf ]) : undefined;
        let k = 1;
        while (k * 2 < size)
            k *= 2;
        const below = path.length === 0 ? undefined : index < k ? walk(index, k, path.slice(0, -1)) : walk(index - k, size - k, path.slice(0, -1));
        return below === undefined ? undefined : index < k ? node(below, path.at(-1)) : node(path.at(-1), below);
    };
    return index < size ? walk(index, size, path)?.toString('hex') : undefined;
}

function readProof(proof) {
    for (const property of Object.keys(proof))
        if (![ '@context', 'checkpointId', 'statusStatement', '@index', '@size', '@auditPath' ].includes(property))
                                                                 refuse(`Unknown property '${property}' of a proof of a status statement!`);
    if (proof['@context'] !== undefined && proof['@context'] !== PROOF_CONTEXT)
                                                                 refuse(`The JSON-LD context of the proof of a status statement must be '${PROOF_CONTEXT}'!`);
    if (!isHex(proof.checkpointId, 64, 96, 128))                 refuse('Missing or invalid checkpoint identification!');
    if (proof.statusStatement === undefined || proof.statusStatement === null || typeof proof.statusStatement !== 'object')
                                                                 refuse('A proof of a status statement needs its status statement!');
    const of = found(() => readStatement(proof.statusStatement));
    if (of !== undefined)                                        refuse(`Invalid status statement of the proof: ${of}`);
    if (!isWhole(proof['@index'], 0) || !isWhole(proof['@size'], 1) || !Array.isArray(proof['@auditPath']))
                                                                 refuse('A proof needs @index, @size and @auditPath!');
    if (!proof['@auditPath'].every(hash => isHex(hash, proof.checkpointId.length)))
                                                                 refuse('Every @auditPath entry of a proof of a status statement must be lowercase hexadecimal digits of the checkpoint hash!');
}

/** An availability audit: `certified` are the signing keys of the operator of the roaming network, by holder and identity key. */
function availabilityControl(spec, certified) {
    const { entityType: type, entityId: id, policy = {} } = spec, operatorKeys = keysOf(spec.stationProof);
    const statements  = JSON.parse(spec.statements).statusStatements, checkpoints = spec.checkpoints === undefined ? [] : JSON.parse(spec.checkpoints).checkpoints, proofs = spec.proofs === undefined ? [] : JSON.parse(spec.proofs).proofs;
    const revoked     = (keyId, time) => (policy.revocations ?? []).some(revocation => revocation.keyId === keyId && time >= revocation.invalidFrom);
    statements.forEach(readStatement);
    proofs.forEach(readProof);
    if (policy.minimumAvailabilityBasisPoints !== undefined && !isWhole(policy.minimumAvailabilityBasisPoints, 0, 10_000))
                                                                 refuse('minimumAvailabilityBasisPoints must be between 0 and 10000!');
    if (policy.requiredWitnesses < 0)                            refuse('requiredWitnesses must not be negative!');
    if (spec.windowEnd <= spec.windowStart)                      refuse('The availability audit windowEnd must be strictly after windowStart!');
    if (STATION[type] === undefined)                             refuse(`Invalid entityType '${type}' for availability verification!`);
    if (!STATION[type].includes(id))                             refuse(`The ${type} '${id}' is not given in exact spelling by the verified charging station proof!`);
    for (const statement of statements) {
        const name = digestOf(statement);
        if (statement.roamingNetworkId !== NETWORK)              refuse(`The status statement ${name} belongs to roaming network '${statement.roamingNetworkId}', not '${NETWORK}'!`);
        if (statement.entityType !== type || statement.entityId !== id)
                                                                 refuse(`The status statement ${name} targets ${statement.entityType} '${statement.entityId}', not ${type} '${id}'!`);
        if (revoked(statement.keyId, statement.signedAt))        refuse(`The signing key '${statement.keyId}' of status statement ${name} was revoked at ${statement.signedAt.replace('Z', '0000+00:00')}!`);
        verifyStatement(statement, operatorKeys);
    }
    if (statements.length === 0)                                 refuse('At least one status statement is required for availability verification!');
    const ordered = inOrder(statements);
    if (new Set(ordered.map(({ sequence }) => sequence)).size !== ordered.length)
                                                                 refuse(`Split view detected: multiple distinct status statements share one sequence for ${type} '${id}'!`);
    ordered.slice(1).forEach((statement, i) => {
        const before = ordered[i];
        if (statement.sequence !== before.sequence + 1 || statement.previous !== digestOf(before))
                                                                 refuse(`Status statement chain gap or digest mismatch between sequence ${before.sequence} and ${statement.sequence}!`);
        if (statement.validFrom < before.validFrom)              refuse(`Status statement ${statement.sequence} has validFrom before statement ${before.sequence}!`);
    });
    for (const checkpoint of checkpoints) {
        const content = without(checkpoint, 'signatures'), cp = `Checkpoint '${checkpoint['@id']}'`, holders = new Set(), witnesses = new Map();
        if (checkpoint.roamingNetworkId !== NETWORK)             refuse(`${cp} belongs to roaming network '${checkpoint.roamingNetworkId}', not '${NETWORK}'!`);
        for (const { role, signer, signedAt, algorithm, keyId, value } of checkpoint.signatures) {
            const verifies = (key) => verifiesWith(algorithm, key.key, canonical({ '@context': CONTEXT + 'checkpointSignature/v1', ...given({ algorithm, keyId, role, signer, signedAt }), checkpoint: content }), value);
            if (signedAt < checkpoint.createdAt || revoked(keyId, signedAt))
                continue;
            if (role === 'roamingNetworkOperator') {
                const certificate = certified.find(({ key }) => key['@id'] === keyId);
                if (certificate !== undefined && isValidAt(certificate.key, signedAt) && !revoked(certificate.identityKeyId, signedAt) && verifies(certificate.key))
                    holders.add(certificate.holder);
            }
            else {
                const witness = (policy.witnesses ?? []).map(witness => ({ id: witness.id, key: JSON.parse(witness.publicKey) })).find(witness => witness.id === signer && witness.key['@id'] === keyId);
                if (witness !== undefined && isValidAt(witness.key, signedAt) && (witness.key.usages ?? [ 'party' ]).includes('party') && verifies(witness.key) && !witnesses.has(keyId))
                    witnesses.set(keyId, signer);
            }
        }
        if (holders.size < 2)                                    refuse(`${cp} is signed by ${holders.size} holder(s) of the roaming network operator, not 2!`);
        const signed = new Set(witnesses.values()).size;
        if (signed < (policy.requiredWitnesses ?? 0))            refuse(`${cp} is signed by ${signed} trusted witness(es), not ${policy.requiredWitnesses}!`);
    }
    const proven = new Set();
    for (const proof of proofs) {
        const name = digestOf(proof.statusStatement), checkpoint = checkpoints.find(checkpoint => checkpoint['@id'] === proof.checkpointId), { '@index': index, '@size': size } = proof;
        if (!ordered.some(statement => digestOf(statement) === name))
                                                                 refuse(`Status statement proof references statement '${name}', which is not part of the audited chain!`);
        if (checkpoint === undefined)                            refuse(`Status statement proof references checkpoint '${proof.checkpointId}', which was not supplied!`);
        if (checkpoint.statusStatements?.['@size'] !== size)     refuse(`The checkpoint names ${checkpoint.statusStatements?.['@size'] ?? 0} status statements, not ${size}!`);
        const root = rootOfPath(Buffer.from(name, 'hex'), index, size, proof['@auditPath'].map(hash => Buffer.from(hash, 'hex')));
        if (root === undefined)                                  refuse('The audit path does not fit the index and the number of status statements!');
        if (root !== checkpoint.statusStatements['@merkleRoot']) refuse('The proof does not lead to the status statements of the checkpoint!');
        if (proof.statusStatement.signedAt > checkpoint.createdAt)
                                                                 refuse(`Status statement '${name}' was signed after checkpoint '${checkpoint['@id']}' was created!`);
        proven.add(name);
    }
    const unproven = policy.requireCheckpoints || policy.requiredWitnesses > 0 ? ordered.find(statement => !proven.has(digestOf(statement))) : undefined;
    if (unproven !== undefined)                                  refuse(`Status statement ${unproven.sequence} ('${digestOf(unproven)}') has no verified checkpoint inclusion proof!`);
}


// ---- The vectors

/** Adds the vectors to those of status.mjs, which gives its keys, its statements and what makes and keeps a vector. */
export function statusRefusals({ keys, statements: { available, reserved, minimal, charging, first, second }, bundle, policy, audit, proofWith, buildCheckpointAndProofs, statement, pointInTime, availability }) {

    const { ed, es, priceOnly, expiring, outsider, alpha, beta, alphaId, betaId, witness1, witness2 } = keys;

    /** A statement with some of its fields changed, one undefined left out, and signed again. */
    const changed = ({ json, key: signedWith }, fields, { key = signedWith, value } = {}) => {
        const content = given({ ...without(json, 'value'), algorithm: key.algorithm, keyId: key.id, ...fields });
        const signed  = { ...content, value: value === undefined ? key.sign(canonical(content)) : value };
        return { json: given(signed), text: canonical(given(signed)), digest: sha256(utf8(canonical(content))), key };
    };
    const checked = (id, run, reason) => {
        const sentence = found(run);
        if (sentence === undefined ? reason !== undefined : reason === undefined || !sentence.includes(ofCS(reason)))
            fail(`${id}: the control says ${sentence === undefined ? 'nothing' : `"${sentence}"`}, not ${reason === undefined ? 'nothing' : `"${ofCS(reason)}"`}`);
    };


    // ---- A statement as it is read and verified: [ id, what, control, fields, reason, { name, ...how it is signed } ]

    const inNoTime = (csharp, property, text) => by(`The ${csharp} must be written as yyyy-MM-ddTHH:mm:ss.fffZ!`, text === undefined ? `The ${property} of a status statement must be a text!` : `The ${property} of a status statement ${text}!`);
    const notAs    = (text) => `must be written as yyyy-MM-ddTHH:mm:ss.fffZ, not '${text}'`;
    const BEGIN = 'beginning of the validity', END = 'end of the validity', SIGNED = 'signing timestamp';
    const NO_NETWORK = 'Missing or invalid roaming network identification of the status statement!', NO_TYPE = 'The entity type of a status statement must be ChargingPool, ChargingStation or EVSE!';
    const NO_ENTITY  = 'Missing or invalid identification of the EVSE of the status statement!', NO_STATUS = 'Missing or invalid operational status of the EVSE status statement!';
    const NO_ADMIN   = 'Invalid administrative status of the EVSE status statement!', NO_SEQUENCE = 'Missing or invalid sequence!';
    const NO_DIGEST  = 'The digest of the statement before must be 64 lowercase hexadecimal digits!', NO_AFTER = 'The checkpoint a status statement was made after must be a checkpoint identification!';
    const NO_ROLE    = "A status statement is signed in the role 'chargingStationOperator'!", NO_SIGNER = `A status statement of the EVSE '${EVSE}' is signed by its operator '${CPO}'!`;
    const NEEDS      = 'A status statement requires an algorithm, a key identification and a value!', INVALID = 'The signature of the status statement is invalid:';
    const IN         = 'Invalid reservation of the status statement: ', noText = (what) => `The ${what} of a status statement must be a text!`;
    const PROVIDER   = `${IN}The eMobilityProviderId of a status reservation must be a canonical e-mobility provider identification!`, COMMITMENT = `${IN}The holderCommitment of a status reservation must be 64 lowercase hexadecimal digits!`;
    const EXPIRES    = `${IN}The expiresAt of a status reservation must be written as yyyy-MM-ddTHH:mm:ss.fffZ!`, NO_RESERVATION = `${IN}A status reservation requires a non-empty reservationId without leading or trailing whitespace!`;
    const noReservation = by('The reservation of a status statement must be a JSON object!', `${IN}A status reservation must be a JSON object!`);
    const ofTheReservation = (fields) => ({ reservation: given({ ...reserved.json.reservation, ...fields }) });
    const EMPTY      = ' of a status reservation must be a text!';

    const rows = [
        [ 'context-of-a-price-statement',  'naming the JSON-LD context of a price statement',                     available, { '@context': CONTEXT + 'priceStatement/v1' },     `status statement must be '${STATEMENT_CONTEXT}'!` ],
        [ 'context-null',                  'naming null as its JSON-LD context',                                  available, { '@context': null },                             `status statement must be '${STATEMENT_CONTEXT}'!` ],
        [ 'network-missing',               'naming no roaming network',                                           available, { roamingNetworkId: undefined },                  by(NO_NETWORK, noText('roaming network')) ],
        [ 'network-number',                'naming its roaming network as a number',                              available, { roamingNetworkId: 1 },                          by(NO_NETWORK, noText('roaming network')) ],
        [ 'network-empty',                 'naming an empty roaming network',                                     available, { roamingNetworkId: '' },                         NO_NETWORK ],
        [ 'network-whitespace',            'naming its roaming network with a space behind it',                   available, { roamingNetworkId: 'rn1 ' },                     NO_NETWORK ],
        [ 'entity-type-missing',           'naming no entity type',                                               available, { entityType: undefined },                        by(NO_TYPE, noText('entity type')) ],
        [ 'entity-type-lowercase',         'of the entity type evse, in lowercase',                               available, { entityType: 'evse' },                           NO_TYPE ],
        [ 'entity-id-missing',             'naming no entity',                                                    available, { entityId: undefined },                          by(NO_ENTITY, noText('entity')) ],
        [ 'entity-id-whitespace',          'naming its EVSE with a space before it',                              available, { entityId: ` ${EVSE}` },                         NO_ENTITY ],
        [ 'entity-id-of-a-station',        'of an EVSE, naming a charging station, DE*GEF*S1',                    available, { entityId: 'DE*GEF*S1' },                        NO_ENTITY ],
        [ 'entity-id-of-a-lowercase-letter', 'naming its EVSE DE*GEF*e1*1, its E in lowercase',             available, { entityId: 'DE*GEF*e1*1' },                      NO_ENTITY ],
        [ 'entity-id-of-an-operator',      'of an EVSE, naming a charging station operator, DE*GEF',              available, { entityId: CPO },                                NO_ENTITY ],
        [ 'status-missing',                'naming no status',                                                    available, { status: undefined },                            NO_STATUS ],
        [ 'status-null',                   'naming null as its status',                                           available, { status: null },                                 NO_STATUS ],
        [ 'status-capitalized',            'of the status Available, which is written available',                 available, { status: 'Available' },                          NO_STATUS ],
        [ 'station-status-on-evse',        'of an EVSE of the status partialAvailable, which only a station or a pool has', available, { status: 'partialAvailable' },         NO_STATUS ],
        [ 'admin-status-null',             'naming null as its administrative status',                            available, { adminStatus: null },                            by(NO_ADMIN, noText('adminStatus')) ],
        [ 'admin-status-capitalized',      'of the administrative status Operational, which is written operational', available, { adminStatus: 'Operational' },                NO_ADMIN ],
        [ 'reservation-null',              'of the status reserved, its reservation null',                        reserved,  { reservation: null },                            noReservation ],
        [ 'reservation-text',              'of the status reserved, its reservation a text',                      reserved,  { reservation: 'RES-2026-0042' },                 noReservation ],
        [ 'reservation-id-missing',        'whose reservation names no reservationId',                            reserved,  ofTheReservation({ reservationId: undefined }),   by(NO_RESERVATION, `${IN}The reservationId${EMPTY}`) ],
        [ 'reservation-id-number',         'whose reservation names its reservationId as a number',               reserved,  ofTheReservation({ reservationId: 42 }),          by(NO_RESERVATION, `${IN}The reservationId${EMPTY}`) ],
        [ 'reservation-expires-at-null',   'whose reservation expires at null',                                   reserved,  ofTheReservation({ expiresAt: null }),            EXPIRES ],
        [ 'reservation-provider-null',     'whose reservation names null as its e-mobility provider',             reserved,  ofTheReservation({ eMobilityProviderId: null }),  by(PROVIDER, `${IN}The eMobilityProviderId${EMPTY}`) ],
        [ 'reservation-provider-lowercase', 'whose reservation names its e-mobility provider de-emp, in lowercase', reserved, ofTheReservation({ eMobilityProviderId: 'de-emp' }), PROVIDER ],
        [ 'reservation-provider-of-no-form', 'whose reservation names the e-mobility provider EMP, without a country', reserved, ofTheReservation({ eMobilityProviderId: 'EMP' }), PROVIDER ],
        [ 'holder-commitment-null',        'whose reservation commits to null',                                   reserved,  ofTheReservation({ holderCommitment: null }),     by(COMMITMENT, `${IN}The holderCommitment${EMPTY}`) ],
        [ 'holder-commitment-uppercase',   'whose reservation commits to its holder in uppercase hexadecimal digits', reserved, ofTheReservation({ holderCommitment: reserved.json.reservation.holderCommitment.toUpperCase() }), COMMITMENT ],
        [ 'valid-from-missing',            'naming no validFrom',                                                 available, { validFrom: undefined },                         inNoTime(BEGIN, 'validFrom') ],
        [ 'valid-from-offset',             'valid from a time written with an offset, not with Z',                available, { validFrom: '2026-10-17T18:00:00.000+00:00' },   inNoTime(BEGIN, 'validFrom', notAs('2026-10-17T18:00:00.000+00:00')) ],
        [ 'valid-from-no-day',             'valid from the 31st of November',                                     available, { validFrom: '2026-11-31T18:00:00.000Z' },        inNoTime(BEGIN, 'validFrom', "'2026-11-31T18:00:00.000Z' is no point in time") ],
        [ 'valid-until-null',              'valid until null',                                                    reserved,  { validUntil: null },                             inNoTime(END, 'validUntil') ],
        [ 'valid-until-without-milliseconds', 'valid until a time written without milliseconds',                  reserved,  { validUntil: '2026-10-17T18:30:00Z' },           inNoTime(END, 'validUntil', notAs('2026-10-17T18:30:00Z')) ],
        [ 'valid-until-before-valid-from', 'valid until a minute before it is valid from',                        charging,  { validUntil: '2026-10-17T18:04:00.000Z' },       'A status statement must be valid until after it is valid from!' ],
        [ 'signed-at-missing',             'not naming when it was signed',                                       available, { signedAt: undefined },                          inNoTime(SIGNED, 'signedAt') ],
        [ 'signed-at-without-milliseconds', 'signed at a time written without milliseconds',                      available, { signedAt: '2026-10-17T18:00:00Z' },             inNoTime(SIGNED, 'signedAt', notAs('2026-10-17T18:00:00Z')) ],
        [ 'sequence-missing',              'naming no sequence',                                                  available, { sequence: undefined },                          NO_SEQUENCE ],
        [ 'sequence-text',                 'naming its sequence as a text',                                       charging,  { sequence: '1' },                                NO_SEQUENCE ],
        [ 'sequence-fraction',             'of the sequence 1.5',                                                 charging,  { sequence: { [RAW]: '1.5' } },                   NO_SEQUENCE ],
        [ 'sequence-decimal-places',       'of the sequence 1, written 1.0',                                      charging,  { sequence: { [RAW]: '1.0' } },                   NO_SEQUENCE ],
        [ 'previous-null',                 'of the sequence 0, naming null as the digest of the one before',      available, { previous: null },                               by(NO_DIGEST, noText('previous')) ],
        [ 'previous-of-sha-384',           'naming as the digest of the one before one of SHA-384, of 96 digits', charging,  { previous: 'ab'.repeat(48) },                    NO_DIGEST ],
        [ 'after-null',                    'made after the checkpoint null',                                      minimal,   { after: null },                                  by(NO_AFTER, noText('after')) ],
        [ 'after-uppercase',               'naming the checkpoint it was made after in uppercase hexadecimal digits', minimal, { after: minimal.json.after.toUpperCase() },    NO_AFTER ],
        [ 'role-missing',                  'naming no role',                                                      available, { role: undefined },                              NO_ROLE ],
        [ 'signer-missing',                'naming no signer',                                                    available, { signer: undefined },                            by(NO_SIGNER, noText('signer')) ],
        [ 'signer-without-star',           'naming its signer DEGEF, without its star',                           available, { signer: 'DEGEF' },                              NO_SIGNER ],
        [ 'algorithm-missing',             'naming no algorithm',                                                 available, { algorithm: undefined },                         by(NEEDS, noText('algorithm')) ],
        [ 'algorithm-empty',               'naming an empty algorithm',                                           available, { algorithm: '' },                                NEEDS ],
        [ 'key-id-missing',                'naming no key',                                                       available, { keyId: undefined },                             by(NEEDS, noText('keyId')) ],
        [ 'key-id-whitespace',             'naming its key with a space behind it',                               available, { keyId: `${ed.id} ` },                           NEEDS ],
        [ 'value-missing',                 'without a signature value',                                           available, {},                                               by(NEEDS, noText('value')), { value: null } ],
        [ 'value-empty',                   'of an empty signature value',                                         available, {},                                               NEEDS, { value: '' } ],
        // As it is verified.
        [ 'algorithm-unknown',             'signed in the algorithm Ed25519ph, which is none',                    available, { algorithm: 'Ed25519ph' },                       INVALID ],
        [ 'algorithm-lowercase',           'naming its algorithm ed25519, in lowercase',                          available, { algorithm: 'ed25519' },                         INVALID ],
        [ 'algorithm-of-another-key',      'naming the algorithm ES256 of a key of Ed25519',                      available, { algorithm: 'ES256' },                           INVALID ],
        [ 'value-without-padding',         'whose signature value is Base64 without its padding',                 available, {},                                               INVALID, { value: available.json.value.replace(/=+$/u, '') } ],
        [ 'value-no-base64',               'whose signature value is no Base64',                                  available, {},                                               INVALID, { value: '***' } ],
        [ 'value-of-another-key',          'signed with another key than the one it names',                       available, {},                                               INVALID, { value: outsider.sign(canonical(without(available.json, 'value'))) } ],
        [ 'key-of-nobody',                 'signed with a key that is no signing key of its operator',            available, {},                                               `is no signing key of the charging station operator '${CPO}'!`, { key: outsider } ],
        [ 'key-expired',                   'signed half an hour after its key expired',                           available, { signedAt: '2026-10-17T19:00:00.000Z', validFrom: '2026-10-17T19:00:00.000Z' }, 'when the status statement was signed!', { key: expiring, signingKeys: [ expiring ] } ],
        [ 'key-not-yet-valid',             'signed a minute before its key is valid',                             available, {},                                               'when the status statement was signed!', { key: keys.later, signingKeys: [ keys.later ] } ],
        [ 'key-restricted-to-another-algorithm', 'signed in ES256 with a key whose COSE key restricts it to ESP256', reserved, {},                                           by("differs from the key's algorithm restriction 'ESP256'!", "The signature algorithm 'ES256' differs from the algorithm 'ESP256' of the key!"), { signingKeys: [ { ...es, json: { ...es.json, key: restricted(es.json.key) } } ] } ],
    ];

    const read = (text, signingKeys) => () => { const statement = JSON.parse(text, (_, value, context) => typeof value === 'number' && /[.eE]/u.test(context?.source ?? '') ? 0.5 : value); readStatement(statement); verifyStatement(statement, signingKeys.map(key => key.json)); };
    for (const [ id, what, control, fields, reason, { name, signingKeys = [ ed, es ], value, key } = {} ] of rows) {
        const one = value === null ? { text: canonical(without(control.json, 'value')) } : changed(control, fields, { value, key });
        checked(`status-stmt-refuse-${id}`, read(one.text, signingKeys), reason);
        checked(`status-stmt-refuse-${id}, its control`, read(control.text, [ ed, es ]));
        statement.refused(`status-stmt-refuse-${id}`, `Refuses a status statement ${what}.`, reason, { statement: one.text, signingKeys }, control, [ ed, es ], name === undefined ? {} : deviation(name));
    }
    const noObject = by('The given JSON text must be a JSON object!', 'A status statement must be a JSON object!');
    checked('status-stmt-refuse-array', read(`[${available.text}]`, [ ed, es ]), noObject);
    statement.refused('status-stmt-refuse-array', 'Refuses a status statement within an array.', noObject, { statement: `[${available.text}]` }, available);

    for (const [ id, what, one ] of [
        [ 'without-context',      'EVSE available status statement given without its JSON-LD context, which is signed all the same.', { ...available, text: canonical(without(available.json, '@context')) } ],
        [ 'greatest-sequence',    'EVSE charging status statement of the greatest sequence, 2^53 - 1.', changed(charging, { sequence: Number.MAX_SAFE_INTEGER }) ],
        [ 'after-of-sha-512',     'EVSE reserved status statement made after a checkpoint of an epoch of SHA-512, of 128 digits.', changed(minimal, { after: 'ab'.repeat(64) }) ],
        [ 'expires-at-its-bounds', 'EVSE reserved status statement whose reservation expires when it begins to be valid: not before.', changed(reserved, ofTheReservation({ expiresAt: reserved.json.validFrom })) ],
        [ 'without-admin-status', 'EVSE available status statement without an administrative status (usable = true).', changed(available, { adminStatus: undefined }) ],
        [ 'valid-from-later',     'EVSE available status statement signed a day before it is valid.', changed(available, { signedAt: '2026-10-16T18:00:00.000Z' }) ],
    ]) {
        checked(`status-stmt-taken-${id}`, read(canonical({ '@context': STATEMENT_CONTEXT, ...one.json }), [ ed, es ]));
        statement.accepted(`status-stmt-taken-${id}`, what, one);
    }


    // ---- The statements of a station at a point in time: [ id, what, chain, reason, { control, stationProof } ]

    const ofNobody = `is no signing key of the charging station operator '${CPO}'!`;
    const noneOf   = (type, id) => `The status statement of the ${type} '${id}' is none of the station, its pool or its EVSEs!`;
    const withTwo  = [ available, charging ];
    for (const [ id, what, chain, reason, { stationProof = proofWith([ ed, es ]) } = {} ] of [
        [ 'another-network',         'a status statement of the roaming network rn2',                       [ changed(available, { roamingNetworkId: 'rn2' }) ],             "is one of the roaming network 'rn2', not of 'rn1'!" ],
        [ 'another-station',         'a status statement of the charging station DE*GEF*S2',                [ changed(available, { entityType: 'ChargingStation', entityId: 'DE*GEF*S2' }) ], noneOf('ChargingStation', 'DE*GEF*S2') ],
        [ 'another-pool',            'a status statement of the charging pool DE*GEF*P2',                   [ changed(available, { entityType: 'ChargingPool', entityId: 'DE*GEF*P2' }) ],    noneOf('ChargingPool', 'DE*GEF*P2') ],
        [ 'evse-of-another-operator', 'a status statement of an EVSE of DE*XYZ, signed in its name',        [ changed(available, { entityId: 'DE*XYZ*E1*1', signer: 'DE*XYZ' }) ],            noneOf('EVSE', 'DE*XYZ*E1*1') ],
        [ 'evse-lowercase',          'a status statement naming its EVSE de*gef*E1*1, its operator in lowercase', [ changed(available, { entityId: 'de*gef*E1*1' }) ], 'it has to name it as the roaming network does!' ],
        [ 'key-of-nobody',           'a status statement signed with a key that is none of the operator',   [ changed(available, {}, { key: outsider }) ],                   ofNobody ],
        [ 'key-expired',             'a status statement signed half an hour after its key expired',        [ changed(available, { signedAt: '2026-10-17T19:00:00.000Z', validFrom: '2026-10-17T19:00:00.000Z' }, { key: expiring }) ], 'when the status statement was signed!', { stationProof: proofWith([ ed, expiring ]) } ],
        [ 'altered',                 'a status statement altered after it was signed, beside one that holds', [ available, changed(charging, { status: 'occupied' }, { value: charging.json.value }) ], INVALID ],
        [ 'previous-of-another',     'a status statement of the sequence 1 naming the digest of another statement than the one of the sequence 0 given', [ available, changed(charging, { previous: 'ab'.repeat(32) }) ], `The status statement 1 of the EVSE '${EVSE}' does not follow the one before!` ],
    ]) {
        const text = canonical({ statusStatements: chain.map(({ json }) => json) });
        checked(`status-pit-refuse-${id}`, () => stationControl({ stationProof, statements: text }), reason);
        pointInTime.refused(`status-pit-refuse-${id}`, `Refuses ${what}.`, reason, { chain }, { chain: stationProof === proofWith([ ed, es ]) ? withTwo : [ available ], stationProof });
    }
    for (const [ id, what, chain, at, active ] of [
        [ 'given-twice',             'A status statement given twice is one.',                              [ available, charging, available ],                              '2026-10-17T18:20:00.000Z', [ charging ] ],
        [ 'not-yet-valid',           'Of an EVSE whose only status statement is not valid yet, no status is known.', [ changed(available, { validFrom: '2026-10-17T18:30:00.000Z' }) ], '2026-10-17T18:20:00.000Z', [] ],
        [ 'at-valid-until',          'A status statement is valid at its validUntil still.',                [ available, reserved ],                                         '2026-10-17T18:30:00.000Z', [ reserved ] ],
        [ 'begins-at-sequence-1',    'A chain given from the sequence 1 on: what came before is not asked for.', [ charging ],                                               '2026-10-17T18:20:00.000Z', [ charging ] ],
    ]) {
        checked(`status-pit-taken-${id}`, () => stationControl({ stationProof: proofWith([ ed, es ]), statements: canonical({ statusStatements: chain.map(({ json }) => json) }) }));
        pointInTime.accepted(`status-pit-taken-${id}`, what, { at, chain, active });
    }


    // ---- An availability audit: [ id, what, what is changed of the audit, reason ]

    const certified = [ [ alpha, alphaId, 'Alpha' ], [ beta, betaId, 'Beta' ] ].map(([ key, identity, holder ]) => ({ key: key.json, identityKeyId: identity.id, holder }));
    const ofChain   = (chain, more = {}) => ({ chain, checkpoints: undefined, proofs: undefined, policy: undefined, ...more });
    const named     = (options) => { const { checkpoint, proofs } = buildCheckpointAndProofs([ first, second ], { createdAt: bundle.checkpoint.createdAt, ...options }); return { checkpoints: [ checkpoint ], proofs }; };
    const signers   = (...entries) => ({ signatures: entries });
    const OPERATOR  = (key, more = {}) => ({ role: 'roamingNetworkOperator', signer: 'DE*RNO', key, ...more });
    const WITNESS   = (id, key, more = {}) => ({ role: 'witness', signer: id, key, ...more });
    const ALL       = [ OPERATOR(alpha), OPERATOR(beta), WITNESS('witness-1', witness1), WITNESS('witness-2', witness2) ];
    const BEFORE    = { signedAt: '2026-10-17T18:59:59.999Z' };
    const holders   = (count) => `is signed by ${count} holder(s) of the roaming network operator, not 2!`, witnesses = (count) => `is signed by ${count} trusted witness(es), not 2!`;
    const revoking  = (key, invalidFrom) => ({ policy: { ...policy, revocations: [ { keyId: key.id, invalidFrom } ] } });
    const trusting  = (...entries) => ({ ...policy, witnesses: entries.map(([ id, key ]) => ({ id, publicKey: canonical(key.json) })) });
    const proofs    = (fields, which = 0) => ({ proofs: bundle.proofs.map((proof, i) => i === which ? given({ ...proof, ...fields }) : proof) });
    const PATH      = 'The audit path does not fit the index and the number of status statements!', NEEDED = 'A proof needs @index, @size and @auditPath!';
    const ofProof   = (what) => `The ${what} of a proof of a status statement`;
    const entries   = by('Every @auditPath entry of a proof of a status statement must be lowercase hexadecimal digits of the checkpoint hash!', 'A hash of the @auditPath of a proof of a status statement must be 64 lowercase hexadecimal digits!');
    const other     = changed(available, { status: 'charging' }), ofOthers = buildCheckpointAndProofs([ first, second, other ], { createdAt: bundle.checkpoint.createdAt, signatures: ALL });
    const withoutAny = named({ content: { statusStatements: undefined }, signatures: ALL }), TOO_LONG = [ ...bundle.proofs[0]['@auditPath'], 'ab'.repeat(32) ];
    const usable    = keyOf('Ed25519', seedOf('status-witness-of-prices'), { usages: [ 'priceStatements' ] }), ended = keyOf('Ed25519', seedOf('status-witness-ended'), { notAfter: '2026-10-17T18:30:00.000Z' });

    const audits = [
        [ 'minimum-below-0',          'asking for an availability of -1 basis points',                       { policy: { ...policy, minimumAvailabilityBasisPoints: -1 } },     by('must be between 0 and 10000!', 'must be an integer between 0 and 10000!') ],
        [ 'minimum-above-10000',      'asking for an availability of 10,001 basis points',                   { policy: { ...policy, minimumAvailabilityBasisPoints: 10_001 } }, by('must be between 0 and 10000!', 'must be an integer between 0 and 10000!') ],
        [ 'required-witnesses-negative', 'asking for -1 witnesses',                                          { policy: { ...policy, requiredWitnesses: -1 } },                  by('requiredWitnesses must not be negative!', 'requiredWitnesses must be a non-negative integer!') ],
        [ 'window-end-before-start',  'whose window ends an hour before it starts',                          { windowEnd: '2026-10-17T17:00:00.000Z' },                         'The availability audit windowEnd must be strictly after windowStart!' ],
        [ 'entity-type-operator',     'of a charging station operator',                                      { entityType: 'ChargingStationOperator', entityId: CPO },          "Invalid entityType 'ChargingStationOperator' for availability verification!" ],
        [ 'evse-without-star',        'of an EVSE named without its last star, DE*GEF*E11',                  { entityId: 'DE*GEF*E11' },                                        "The EVSE 'DE*GEF*E11' is not given in exact spelling by the verified charging station proof!" ],
        [ 'another-station',          'of a charging station the proof does not give, DE*GEF*S2',            { entityType: 'ChargingStation', entityId: 'DE*GEF*S2' },          "The ChargingStation 'DE*GEF*S2' is not given in exact spelling by the verified charging station proof!" ],
        [ 'another-pool',             'of a charging pool the proof does not give, DE*GEF*P2',               { entityType: 'ChargingPool', entityId: 'DE*GEF*P2' },             "The ChargingPool 'DE*GEF*P2' is not given in exact spelling by the verified charging station proof!" ],
        [ 'no-statements',            'without a status statement',                                          ofChain([]),                                                       'At least one status statement is required for availability verification!' ],
        [ 'statement-of-another-network', 'of a status statement of the roaming network rn2',                ofChain([ changed(first, { roamingNetworkId: 'rn2' }) ]),          "belongs to roaming network 'rn2', not 'rn1'!" ],
        [ 'statement-of-another-evse', 'of two status statements, one of the other EVSE of the station',     ofChain([ first, changed(available, { entityId: 'DE*GEF*E1*2' }) ]), `targets EVSE 'DE*GEF*E1*2', not EVSE '${EVSE}'!` ],
        [ 'statement-of-the-station', 'of an EVSE by a status statement of its charging station',            ofChain([ changed(first, { entityType: 'ChargingStation', entityId: 'DE*GEF*S1' }) ]), `targets ChargingStation 'DE*GEF*S1', not EVSE '${EVSE}'!` ],
        [ 'statement-key-of-nobody',  'of a status statement signed with a key that is none of the operator', ofChain([ changed(first, {}, { key: outsider }) ]),               ofNobody ],
        [ 'statement-key-of-prices',  'of a status statement signed with a key that may sign price statements alone', ofChain([ changed(first, {}, { key: priceOnly }) ], { stationProof: proofWith([ ed, priceOnly ]) }), "may not sign 'statusStatements', only 'priceStatements'!", { stationProof: proofWith([ ed, priceOnly ]) } ],
        [ 'statement-altered',        'of a status statement altered after it was signed',                   ofChain([ changed(first, { adminStatus: 'operational' }, { value: first.json.value }) ]), INVALID ],
        [ 'split-view',               'of two status statements of the sequence 1',                          ofChain([ first, second, changed(second, { status: 'charging' }) ]), `Split view detected: multiple distinct status statements share one sequence for EVSE '${EVSE}'!` ],
        [ 'chain-gap',                'of status statements of the sequences 0 and 2',                       ofChain([ first, changed(second, { sequence: 2 }) ]),              by('Status statement chain gap or digest mismatch between sequence 0 and 2!', `The status statement 2 of the EVSE '${EVSE}' does not follow the one before!`) ],
        [ 'chain-of-another-digest',  'of a status statement of the sequence 1 naming another digest than the one of the sequence 0', ofChain([ first, changed(second, { previous: 'ab'.repeat(32) }) ]), by('Status statement chain gap or digest mismatch between sequence 0 and 1!', `The status statement 1 of the EVSE '${EVSE}' does not follow the one before!`) ],
        [ 'backwards-valid-from',     'of a status statement valid from before the one before it',           ofChain([ first, changed(second, { signedAt: '2026-10-17T17:59:00.000Z', validFrom: '2026-10-17T17:59:00.000Z' }) ]), 'has validFrom before statement 0!' ],
        [ 'checkpoint-of-another-network', 'by a checkpoint of the roaming network rn2',                     named({ content: { roamingNetworkId: 'rn2' }, signatures: ALL }),   "belongs to roaming network 'rn2', not 'rn1'!" ],
        [ 'checkpoint-of-one-holder', 'by a checkpoint one of the two holders of the roaming network operator signed', named({ signatures: ALL.filter(({ key }) => key !== beta) }), holders(1) ],
        [ 'checkpoint-signed-before-created', 'by a checkpoint one holder signed a millisecond before it was created', named({ signatures: ALL.map(entry => entry.key === beta ? { ...entry, ...BEFORE } : entry) }), holders(1) ],
        [ 'checkpoint-of-an-invalid-signature', 'by a checkpoint one of whose two holders signed with another key than the one named', named({ signatures: ALL.map(entry => entry.key === beta ? { ...entry, signs: outsider } : entry) }), holders(1) ],
        [ 'checkpoint-of-an-uncertified-key', 'by a checkpoint one of whose two signatures is of a key nobody certified', named({ signatures: ALL.map(entry => entry.key === beta ? { ...entry, key: outsider } : entry) }), holders(1) ],
        [ 'checkpoint-signing-key-revoked', 'by a checkpoint, the signing key of one of its two holders revoked when it signed', revoking(beta, '2026-10-17T19:00:00.000Z'), holders(1) ],
        [ 'checkpoint-identity-key-revoked', 'by a checkpoint, the identity key that certified one of its two signing keys revoked when it signed', revoking(betaId, '2026-10-17T19:00:00.000Z'), holders(1) ],
        [ 'witness-revoked',          'by a checkpoint, the key of one of the two witnesses revoked when it signed', revoking(witness2, '2026-10-17T19:00:00.000Z'),        witnesses(1) ],
        [ 'witness-signed-before-created', 'by a checkpoint one witness signed a millisecond before it was created', named({ signatures: ALL.map(entry => entry.key === witness2 ? { ...entry, ...BEFORE } : entry) }), witnesses(1) ],
        [ 'witness-of-an-invalid-signature', 'by a checkpoint one witness signed with another key than the one named', named({ signatures: ALL.map(entry => entry.key === witness2 ? { ...entry, signs: es } : entry) }), witnesses(1) ],
        [ 'witness-of-another-key',   'by a checkpoint, one of the two witnesses trusted with another key than it signed with', { policy: trusting([ 'witness-1', witness1 ], [ 'witness-2', outsider ]) }, witnesses(1) ],
        [ 'witness-of-another-name',  'by a checkpoint, the key of one of the two witnesses trusted under another name', { policy: trusting([ 'witness-1', witness1 ], [ 'witness-3', witness2 ]) }, witnesses(1) ],
        [ 'one-key-of-two-witnesses', 'by a checkpoint two witnesses signed with one key, which counts once', { ...named({ signatures: [ ...ALL.slice(0, 3), WITNESS('witness-2', witness1) ] }), policy: trusting([ 'witness-1', witness1 ], [ 'witness-2', witness1 ]) }, witnesses(1) ],
        [ 'witness-key-expired',      'by a checkpoint one witness signed after its key expired',            { ...named({ signatures: [ ...ALL.slice(0, 3), WITNESS('witness-2', ended) ] }), policy: trusting([ 'witness-1', witness1 ], [ 'witness-2', ended ]) }, witnesses(1) ],
        [ 'witness-key-of-another-usage', 'by a checkpoint one witness signed with a key that may sign price statements alone', { ...named({ signatures: [ ...ALL.slice(0, 3), WITNESS('witness-2', usable) ] }), policy: trusting([ 'witness-1', witness1 ], [ 'witness-2', usable ]) }, witnesses(1) ],
        [ 'witnesses-without-checkpoints', 'asking for two witnesses, without a checkpoint',                 { checkpoints: undefined, proofs: undefined, policy: without(policy, 'requireCheckpoints') }, 'has no verified checkpoint inclusion proof!' ],
        [ 'proof-of-another-statement', 'by the proof of a status statement that is not given',              { checkpoints: [ ofOthers.checkpoint ], proofs: ofOthers.proofs },  'which is not part of the audited chain!' ],
        [ 'proof-of-another-checkpoint', 'by proofs of a checkpoint that is not given',                      { checkpoints: named({ content: { revision: 2 }, signatures: ALL }).checkpoints }, 'which was not supplied!' ],
        [ 'proof-of-another-size',    'by a proof of a tree of three status statements, of a checkpoint of two', proofs({ '@size': 3 }),                                        by('The checkpoint names 2 status statements, not 3!', 'The proof is for a tree of 3 status statements, the checkpoint names 2!') ],
        [ 'checkpoint-of-no-statements', 'by the proofs of a checkpoint naming no status statements',        withoutAny,                                                        by('The checkpoint names 0 status statements, not 2!', 'names no status statements!') ],
        [ 'proof-index-beyond-size',  'by a proof of the index 2 of two status statements',                  proofs({ '@index': 2 }),                                           by(PATH, 'The index 2 of a proof must be below its size 2!') ],
        [ 'proof-of-another-index',   'by a proof naming the index of the other status statement',           proofs({ '@index': 1 }),                                           'The proof does not lead to the status statements of the checkpoint!' ],
        [ 'proof-path-too-short',     'by a proof of an empty audit path',                                   proofs({ '@auditPath': [] }),                                      by(PATH, 'The audit path is shorter than the tree is deep!') ],
        [ 'proof-path-too-long',      'by a proof whose audit path has one hash more than the tree is deep', proofs({ '@auditPath': TOO_LONG }),                                by(PATH, 'The audit path is longer than the tree is deep!') ],
        [ 'proof-unknown-property',   'by a proof naming a colour',                                          proofs({ colour: 'blue' }),                                        by("Unknown property 'colour' of a proof of a status statement!", "A proof of a status statement must not name the property 'colour'!") ],
        [ 'proof-context',            'by a proof naming the JSON-LD context of a status statement',         proofs({ '@context': STATEMENT_CONTEXT }),                         `proof of a status statement must be '${PROOF_CONTEXT}'!` ],
        [ 'proof-checkpoint-id-missing', 'by a proof naming no checkpoint',                                  proofs({ checkpointId: undefined }),                               by('Missing or invalid checkpoint identification!', `${ofProof('checkpoint')} must be a text!`) ],
        [ 'proof-checkpoint-id-uppercase', 'by a proof naming its checkpoint in uppercase hexadecimal digits', proofs({ checkpointId: bundle.proofs[0].checkpointId.toUpperCase() }), 'Missing or invalid checkpoint identification!' ],
        [ 'proof-statement-missing',  'by a proof without its status statement',                             proofs({ statusStatement: undefined }),                            by('A proof of a status statement needs its status statement!', 'A status statement must be a JSON object!') ],
        [ 'proof-statement-unread',   'by a proof whose status statement is of no status',                   proofs({ statusStatement: without(first.json, 'status') }),        NO_STATUS ],
        [ 'proof-index-missing',      'by a proof without an index',                                         proofs({ '@index': undefined }),                                   by(NEEDED, `${ofProof('@index')} must be a whole number`) ],
        [ 'proof-index-negative',     'by a proof of the index -1',                                          proofs({ '@index': -1 }),                                          by(NEEDED, `${ofProof('@index')} must be a whole number`) ],
        [ 'proof-size-0',             'by a proof of a tree of no status statements',                        proofs({ '@size': 0 }),                                            by(NEEDED, `${ofProof('@size')} must be a whole number`) ],
        [ 'proof-path-missing',       'by a proof without an audit path',                                    proofs({ '@auditPath': undefined }),                               by(NEEDED, 'The @auditPath of a proof of a status statement must be a JSON array!') ],
        [ 'proof-path-uppercase',     'by a proof whose audit path is written in uppercase hexadecimal digits', proofs({ '@auditPath': bundle.proofs[0]['@auditPath'].map(hash => hash.toUpperCase()) }), entries ],
        [ 'proof-path-of-sha-384',    'by a proof whose audit path holds a hash of SHA-384, of 96 digits',   proofs({ '@auditPath': [ 'ab'.repeat(48) ] }),                     entries ],
    ];
    for (const [ id, what, change, reason, control = {} ] of audits) {
        const plain = 'chain' in change ? { checkpoints: undefined, proofs: undefined, policy: undefined } : {};
        const { candidate, control: taken } = availability.encoded(change, { ...audit, ...plain, ...control });
        checked(`status-avail-refuse-${id}`, () => availabilityControl(candidate, certified), reason);
        checked(`status-avail-refuse-${id}, its control`, () => availabilityControl(taken, certified));
        availability.refused(`status-avail-refuse-${id}`, `Refuses an availability audit ${what}.`, reason, change, { ...audit, ...plain, ...control });
    }

    const window = { windowStart: audit.windowStart, windowEnd: audit.windowEnd };
    for (const [ id, what, spec ] of [
        [ 'revoked-after-signing',    'A signing key revoked a millisecond after the last status statement was signed does not undo what it signed.', { ...window, chain: [ first, second ], policy: { revocations: [ { keyId: ed.id, invalidFrom: '2026-10-17T18:15:00.001Z' } ] } } ],
        [ 'statement-given-twice',    'A status statement given twice counts once.',                         { ...window, chain: [ second, first, second ] } ],
        [ 'checkpoint-not-asked-for', 'A checkpoint given with its proofs anchors the status statements also where no policy asks for it: its witnesses are not trusted, so that none is named.', { ...window, chain: [ first, second ], checkpoints: [ bundle.checkpoint ], proofs: bundle.proofs, checkpointIds: [ bundle.checkpoint['@id'] ] } ],
        [ 'checkpoint-without-proofs', 'A checkpoint no proof names anchors nothing.',                       { ...window, chain: [ first, second ], checkpoints: [ bundle.checkpoint ] } ],
        [ 'begun-before-the-window',  'Status statements valid from before the window on, and after its end, count within it alone; 10,000 basis points asked for are reached.', { windowStart: '2026-10-17T18:20:00.000Z', windowEnd: '2026-10-17T18:50:00.000Z', chain: [ first, second, changed(second, { sequence: 2, previous: second.digest, status: 'error', signedAt: '2026-10-17T18:50:00.000Z', validFrom: '2026-10-17T18:50:00.000Z' }) ], policy: { minimumAvailabilityBasisPoints: 10_000, requireCompleteCoverage: true } } ],
        [ 'nothing-within-the-window', 'Status statements valid only after the window leave it unknown, and 0 basis points asked for are reached.', { windowStart: '2026-10-17T16:00:00.000Z', windowEnd: '2026-10-17T17:00:00.000Z', chain: [ first, second ], policy: { minimumAvailabilityBasisPoints: 0 } } ],
    ]) {
        checked(`status-avail-taken-${id}`, () => availabilityControl(availability.encoded({}, spec).control, certified));
        availability.accepted(`status-avail-taken-${id}`, what, { ...spec, chain: spec.chain });
    }

}
