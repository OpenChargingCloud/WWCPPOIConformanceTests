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
import { existsSync, readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { CONTEXT, CONTEXTS, CSHARP, OUT, RUN_DIR, anchor, fail, without } from './config.mjs';
import { ML_DSA, RSA_HASHES, coseKeyOf, decodeCbor, ed25519, ed448, es256, es256Of, fromBase45, mlDsa, mlDsa44Ed25519, rsa, sha256, utf8, verifiesWith } from './crypto.mjs';
import { RAW, canonical, cborOf, eTagsOf, effectiveTreeOf, etagText, hashOf, mth, numberOf, parseRaw } from './encoding.mjs';
import { at, rawRun, readRun, runFile, walk } from './io.mjs';


/** The JSON form of a trust anchor of its QR code: `WWCP/TA-2:` and the Base45 of its CBOR, the key @ids as 32 bytes each. */
/** What a signature that does not verify is refused with here: each implementation words that its own way. */
const INVALID_SIGNATURE = 'a signature is invalid';

/** Compared without case as OrdinalIgnoreCase does (section 2): code point by code point, one for one, and none beyond ASCII as one of ASCII (`ı`, `ſ`).
 * What has no uppercase of one character in JavaScript (`ᾳ`) stays as it is: no vector of this control names it. */
const withoutCase = (text) => [ ...text ].map(one => {
    const upper = one.toUpperCase();
    return [ ...upper ].length === 1 && (one.codePointAt(0) < 0x80 || upper.codePointAt(0) >= 0x80) ? upper : one;
}).join('');

/**
 * The key statements of an operator one after the other against the identity keys trusted per holder (8.6,
 * Succession), as TryVerifyChain of WWCP_POI3 does it and in its words: the holder of every identity key of the last
 * one, or an Error. `verifies(identityKey, signature, input)` verifies a signature over its input.
 */
function chainControlOf(verifies) {

    const holdersOf = (statement) => {
        const holders = new Map();
        for (const identityKey of statement.identityKeys)
            holders.set(identityKey.holder ?? '', [ ...(holders.get(identityKey.holder ?? '') ?? []), identityKey['@id'] ]);
        return [ ...holders.values() ];
    };

    const requiring = (statement, trustedHolders, otherKeys, required, at) => {

        const trusted = new Map();

        trustedHolders.forEach((keys, holder) => {
            for (const id of keys) {
                if (trusted.has(id))
                    throw new Error(`The identity key '${id}' is trusted as one of two holders!`);
                trusted.set(id, holder);
            }
        });

        const nameOf   = new Map();
        const holderOf = new Map();

        for (const identityKey of statement.identityKeys) {
            if (!trusted.has(identityKey['@id']))
                continue;
            const holder = trusted.get(identityKey['@id']);
            const name   = identityKey.holder ?? '';
            if ((nameOf.has(holder) && nameOf.get(holder) !== name) || (holderOf.has(name) && holderOf.get(name) !== holder))
                throw new Error(`The key statement names the holder of the trusted identity key '${identityKey['@id']}' otherwise than it is trusted!`);
            nameOf.set(holder, name);
            holderOf.set(name, holder);
        }

        const keys    = [ ...statement.identityKeys, ...otherKeys ];
        const signed  = new Set();
        const { signatures, ...fields } = statement;

        if (signatures.length === 1 && required === 1 && !trusted.has(signatures[0].keyId))
            throw new Error(`The key statement is signed by the key '${signatures[0].keyId}', which is not trusted!`);

        for (const signature of signatures) {

            // By a key neither the statement names nor the verifier was given: passed over, it counts for nothing.
            const identityKey = keys.find(key => key['@id'] === signature.keyId);

            if (identityKey === undefined)
                continue;

            if ((identityKey.notBefore !== undefined && Date.parse(identityKey.notBefore) > Date.parse(statement.signedAt)) ||
                (identityKey.notAfter  !== undefined && Date.parse(identityKey.notAfter)  < Date.parse(statement.signedAt)))
                throw new Error(`The identity key '${signature.keyId}' was not valid when the key statement was signed!`);

            if (!verifies(identityKey, signature, canonical({ '@context': CONTEXT + 'keyStatement/v3', algorithm: signature.algorithm, keyId: signature.keyId, ...fields })))
                throw new Error(INVALID_SIGNATURE);

            if (trusted.has(signature.keyId))
                signed.add(trusted.get(signature.keyId));

        }

        if (signed.size < required)
            throw new Error(`The key statement is signed by trusted identity keys of ${signed.size} holder${signed.size === 1 ? '' : 's'}, not of ${required}!`);

        if (at !== undefined && !(Date.parse(statement.signedAt) <= Date.parse(at) && Date.parse(at) <= Date.parse(statement.validUntil)))
            throw new Error(`The key statement is not valid at ${at}: it was signed at ${statement.signedAt} and is valid until ${statement.validUntil}!`);

    };

    return (statements, trustedHolders, { minConsensus = 1, at, otherIdentityKeys = [] }) => {

        const others = otherIdentityKeys;
        let before, firstError;

        statements.forEach((statement, index) => {

            const of     = `The key statement ${index + 1} of ${statements.length}`;
            const valid  = statements[index + 1]?.signedAt ?? at;

            if (before === undefined) {
                try {
                    requiring(statement, trustedHolders, others, Math.max(minConsensus, statement.minConsensus), valid);
                    before = statement;
                }
                catch (error) {
                    firstError ??= error.message;
                }
                return;
            }

            // Without case, as the versions of a history compare them: decided on 2027-01-01.
            if (withoutCase(statement.roamingNetworkId)         !== withoutCase(before.roamingNetworkId) ||
                withoutCase(statement.roamingNetworkOperatorId) !== withoutCase(before.roamingNetworkOperatorId))
                throw new Error(`${of} is one of the roaming network operator '${statement.roamingNetworkOperatorId}' of '${statement.roamingNetworkId}', not of '${before.roamingNetworkOperatorId}' of '${before.roamingNetworkId}'!`);

            // Not signed before the one it follows: that one was verified at the signedAt of this one, which covers the
            // order (WWCP_POI b1d4113 took the check that could not fail out of TryVerifyChain).

            const keys = [ ...before.identityKeys, ...others ];

            try { requiring(statement, holdersOf(before), keys, before.minConsensus, valid); }
            catch (error) { throw new Error(`${of} does not follow the one before: ${error.message}`); }

            try { requiring(statement, holdersOf(statement), keys, statement.minConsensus, valid); }
            catch (error) { throw new Error(`${of} is not signed by its own quorum: ${error.message}`); }

            before = statement;

        });

        if (before === undefined)
            throw new Error(statements.length === 0
                                ? 'No key statement is given!'
                                : `None of the ${statements.length} key statements is signed by the trusted identity keys: ${firstError}`);

        return Object.fromEntries(before.identityKeys.map(identityKey => [ identityKey['@id'], identityKey.holder ?? '' ]));

    };

}


function trustAnchorOfQRCode(text) {
    if (!text.startsWith('WWCP/TA-2:'))
        fail(`no trust anchor: ${text.slice(0, 20)}`);
    const map  = decodeCbor(fromBase45(text.slice('WWCP/TA-2:'.length)));
    // One entry of keys per holder: the thumbprint of its key, or the array of the thumbprints of its keys.
    const hex  = (key) => Buffer.from(key).toString('hex');
    const json = { '@id': map['@id'], '@context': map['@context'], urls: map.urls, keys: map.keys.flatMap(key => Array.isArray(key) ? key.map(hex) : [ hex(key) ]) };
    if (map.name         !== undefined) json.name         = map.name;
    if (map.description  !== undefined) json.description  = map.description;
    if (map.minConsensus !== undefined) json.minConsensus = map.minConsensus;
    return json;
}

// ---- Identifications and signature inputs (4, 5.1, 5.4, 8.6, 10.1, 10.2) -----------------------------------------------

const IDENTIFICATION_LENGTHS = { sha256: 64, sha384: 96, sha512: 128 };

const identificationHashOf = (id) => Object.keys(IDENTIFICATION_LENGTHS).find(hash => IDENTIFICATION_LENGTHS[hash] === id.length) ?? fail(`no identification: ${id}`);

const digestHex = (hash, text) => createHash(hash).update(utf8(text)).digest('hex');

/** The @id of a change set (4): the SHA-256 of its canonical JSON with its @context, without @id and signatures. */
const changeSetIdOf = (changeSet) => sha256(utf8(canonical({ ...without(changeSet, '@id', '@context', 'signatures'), '@context': CONTEXTS.changeSet })));

/** The @id of a commit (5.1): the digest, with the identification hash of its epoch, of its content. */
const commitIdOf = (commit, hash) => digestHex(hash, canonical({ ...without(commit, '@id', '@context', 'signatures', 'changeSet'), '@context': CONTEXTS.commit,
                                                                 ...(commit.changeSet === undefined ? {} : { changeSet: without(commit.changeSet, '@context', 'signatures') }) }));

/** The @id of a checkpoint (10.1): the digest of the checkpoint with its @context, without @id and signatures. */
const checkpointIdOf = (checkpoint, hash) => digestHex(hash, canonical({ ...without(checkpoint, '@id', '@context', 'signatures'), '@context': CONTEXTS.checkpoint }));

/** A leaf of the commits of a checkpoint (10.1). */
const commitLeafOf = (commit) => utf8(canonical({ commitId: commit['@id'], eTags: commit.eTags, revision: commit.revision }));

/** The signature input of a change set (4): the change set without its signatures and @context, with its @id. */
const changeSetSignatureInput = (changeSet, { algorithm, keyId }) => canonical({ '@context': CONTEXTS.changeSet, algorithm, keyId, changeSet: without(changeSet, '@context', 'signatures') });

/** The signature input of a commit or a checkpoint in a role (5.4, 10.2): the signature without its value, and what it signs. */
const roleSignatureInput = (context, signature, name, signed) => canonical({ '@context': context, ...without(signature, 'value'), [name]: signed });

/** A commit as its signatures sign it: with its @context, its @id and the signatures of its change set (5.4). */
const commitAsSigned = (commit) => ({ ...without(commit, 'signatures'), '@context': CONTEXTS.commit, ...(commit.changeSet === undefined ? {} : { changeSet: without(commit.changeSet, '@context') }) });

/**
 * A commit as a signature naming the signatures of its change set signs it (commitSignature/v2, 5.4): with exactly the
 * signatures of its change set named, in the order named, whichever others it holds.
 */
const commitAsSignedNaming = (commit, keyIds) => commitAsSigned({ ...commit, changeSet: { ...commit.changeSet, signatures: keyIds.map(keyId =>
    commit.changeSet.signatures.find(signature => signature.keyId === keyId) ?? fail(`the commit ${commit['@id']} holds no signature of its change set by ${keyId}`)) } });

/** The signature input of a commit signature (5.4): commitSignature/v2 where it names `changeSetSignatures`, else v1. */
const commitSignatureInput = (signature, commit) => signature.changeSetSignatures === undefined
    ? roleSignatureInput(CONTEXTS.commitSignature,   signature, 'commit', commitAsSigned(commit))
    : roleSignatureInput(CONTEXTS.commitSignatureV2, signature, 'commit', commitAsSignedNaming(commit, signature.changeSetSignatures));

/** The signatures of a change set in the order a server holds them (5.4): the first one first, the others by keyId (ordinal). */
const inChangeSetSignatureOrder = (signatures) => signatures.length === 0 ? [] :
    [ signatures[0], ...signatures.slice(1).sort((left, right) => left.keyId < right.keyId ? -1 : left.keyId > right.keyId ? 1 : 0) ];

/** A checkpoint as its signatures sign it: with its @context and @id (10.2). */
const checkpointAsSigned = (checkpoint) => ({ ...without(checkpoint, 'signatures'), '@context': CONTEXTS.checkpoint });

/** The signature input of a key statement (8.6) and of the certificate of a signing key (8.6). */
const keyStatementSignatureInput = (statement, { algorithm, keyId }) => canonical({ '@context': CONTEXTS.keyStatement, algorithm, keyId, ...without(statement, 'signatures') });
const certificateSignatureInput  = (certificate)                     => canonical({ '@context': CONTEXTS.certificate, ...without(certificate, 'value') });

/** The signature input of an attestation (8.5): the attestation without its value, with its @context. */
const attestationSignatureInput  = (attestation)                     => canonical({ '@context': CONTEXTS.attestation, ...without(attestation, 'value') });


// ---- The anchors: what section 7 calculates, calculated first of the frozen run --------------------------------------

/** Every JSON document of the frozen run, read with its numbers as written. */
const runDocuments = () => walk(RUN_DIR).map(runFile).filter(file => file.endsWith('.json')).map(file => ({ file, json: rawRun(file) }));

function anchorTheRun(history) {

    const documentOf = (vector) => at(rawRun(vector.file), vector.pointer);

    // Deterministic CBOR and the ETags of the content: of every version of the run, as its commit names them; the effective
    // tree of the genesis, whose effective content is its content.
    for (const vector of history.versions) {
        const content = without(documentOf(vector), 'eTags');
        anchor(`the json ETag of ${vector.id}`, etagText(eTagsOf(content)[0], vector.id), vector.eTags[0]);
        anchor(`the cbor ETag of ${vector.id}`, etagText(eTagsOf(content)[1], vector.id), vector.eTags[1]);
        if (vector.file === 'published/QA-genesis.json')
            anchor(`the effective tree of ${vector.id}`, etagText(eTagsOf(content)[2], vector.id), vector.eTags[2]);
    }

    // Identifications: of every commit and its change set, of every checkpoint and the tree of its commits.
    const commits = new Map();

    for (const vector of history.commits) {
        const commit = documentOf(vector);
        anchor(`the identification of ${vector.id}`, commitIdOf(commit, identificationHashOf(commit['@id'])), vector.commitId);
        if (commit.changeSet !== undefined && !commit.changeSet['@id'].startsWith('merge-'))
            anchor(`the identification of the change set of ${vector.id}`, changeSetIdOf(commit.changeSet), commit.changeSet['@id']);
        commits.set(commit['@id'], commit);
    }

    const checkpoints = history.checkpoints.map(vector => ({ vector, checkpoint: documentOf(vector) }));

    for (const { vector, checkpoint } of checkpoints) {

        const hash  = identificationHashOf(checkpoint['@id']);
        anchor(`the identification of ${vector.id}`, checkpointIdOf(checkpoint, hash), vector.checkpointId);

        // Its commits: back from its commit to the commit of the checkpoint before it, or to the genesis of its epoch.
        const before   = checkpoints.find(other => other.checkpoint['@id'] === checkpoint.previousId)?.checkpoint;
        const own      = [];
        for (let commit = commits.get(checkpoint.commitId); commit !== undefined && commit['@id'] !== before?.commitId; commit = commits.get(commit.parentIds?.[0]))
            own.push(commit);
        if (checkpoint.final === true && before?.commitId === checkpoint.commitId)
            own.push(commits.get(checkpoint.commitId));
        own.sort((left, right) => numberOf(left.revision) - numberOf(right.revision) || (left['@id'] < right['@id'] ? -1 : 1));
        anchor(`the tree of the commits of ${vector.id}`, mth(hashOf(hash), own.map(commitLeafOf)).toString('hex') + '/' + own.length,
               `${checkpoint.commits['@merkleRoot']}/${numberOf(checkpoint.commits['@size'])}`);

    }

    // Signature inputs: every signature of the run node:crypto verifies (ECDSA, Ed25519, Ed448; not ML-DSA) verifies with
    // its key over the input as section 7 writes it.
    const keys = new Map();
    const visit = (value) => {
        if (Array.isArray(value))
            value.forEach(visit);
        else if (value !== null && typeof value === 'object' && value[RAW] === undefined) {
            if (typeof value['@id'] === 'string' && typeof value.key === 'string')
                keys.set(value['@id'], value.key);
            Object.values(value).forEach(visit);
        }
    };
    const documents = runDocuments();
    documents.forEach(({ json }) => visit(json));

    let verified = 0;
    const check = (what, { algorithm, keyId, value }, input) => {
        const result = verifiesWith(algorithm, keys.get(keyId) ?? fail(`anchor: no key ${keyId} of ${what} in the run`), input, value);
        if (result === false)
            fail(`anchor: the signature of ${what} (${algorithm}) does not verify over its input as section 7 writes it`);
        if (result === true)
            verified++;
    };

    for (const commit of commits.values()) {
        for (const signature of commit.signatures ?? [])
            check(`the commit ${commit['@id']}`, signature, commitSignatureInput(signature, commit));
        for (const signature of commit.changeSet?.signatures ?? [])
            check(`the change set of the commit ${commit['@id']}`, signature, changeSetSignatureInput(commit.changeSet, signature));
    }

    for (const { checkpoint } of checkpoints)
        for (const signature of checkpoint.signatures ?? [])
            check(`the checkpoint ${checkpoint['@id']}`, signature, roleSignatureInput(CONTEXTS.checkpointSignature, signature, 'checkpoint', checkpointAsSigned(checkpoint)));

    for (const vector of history.versions) {
        const operator = documentOf(vector).operator;
        for (const signature of operator?.keyStatement?.signatures ?? [])
            check(`the key statement of ${vector.id}`, signature, keyStatementSignatureInput(operator.keyStatement, signature));
        for (const certificate of operator?.signingKeyCertificates ?? [])
            check(`a certificate of ${vector.id}`, certificate, certificateSignatureInput(certificate));
    }

    if (verified < 100)
        fail(`anchor: only ${verified} signatures of the run verified, the inputs of section 7 are not checked`);

    // The attestations the run embeds, in its proofs and the evidence of its driver: as section 7 signs those of a snapshot.
    const attestations = [];
    const embedded = (value) => {
        if (Array.isArray(value))
            value.forEach(embedded);
        else if (value !== null && typeof value === 'object' && value[RAW] === undefined) {
            if (Array.isArray(value.attestations))
                attestations.push(...value.attestations);
            Object.values(value).forEach(embedded);
        }
    };
    documents.forEach(({ json }) => embedded(json));

    const verifiedBefore = verified;
    for (const attestation of attestations)
        check(`an attestation of the commit ${attestation.commitId}`, attestation, attestationSignatureInput(attestation));
    if (verified === verifiedBefore)
        fail('anchor: no attestation of the run verified, the input of an attestation of section 7 is not checked');

    // ES256 with the nonces of RFC 6979: its example of P-256 and SHA-256 (A.2.5), and verified by node:crypto.
    const rfc = es256Of(0xc9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721n);
    anchor('the public key of RFC 6979, A.2.5', Buffer.from(rfc.coseKey, 'base64').subarray(8).toString('hex').replace('225820', ''),
           '60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6' + '7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299');
    anchor('the ES256 signature of "sample" of RFC 6979, A.2.5', Buffer.from(rfc.sign('sample'), 'base64').toString('hex'),
           'efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716' + 'f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8');
    anchor('the ES256 signature of "test" of RFC 6979, A.2.5', Buffer.from(rfc.sign('test'), 'base64').toString('hex'),
           'f1abb023518351cd71d881567b1ea663ed3efcf6c5132b354f28d3b0b7d38367' + '019f4113742a2b14bd25926b49c649155f267e60d3814b4c0cc84250e46f0083');
    if (verifiesWith('ES256', rfc.coseKey, 'sample', rfc.sign('sample')) !== true)
        fail('anchor: node:crypto does not verify the ES256 signature of RFC 6979, A.2.5');

}

// ---- Keys of its own: of seeds of their names (sections 7 and 8) ----------------------------------------------------

/** A seed of a key of its own, of its name: deterministic, and no key of anyone. */
const seedOf = (name, bytes = 32) => createHash('shake256', { outputLength: bytes }).update(`WWCPPOIConformanceTests: ${name}`).digest('hex');

/**
 * The ML-DSA signatures the vector files hold, by key: node:crypto signs ML-DSA hedged, so a signature of an input the
 * files hold one of, verifying, is taken from them, and only one of a new input is made anew. So the files stay what the
 * generator emits (--check) as long as what is signed does not change.
 */
let heldSignatures;
function heldSignaturesOf(keyId) {
    if (heldSignatures === undefined) {
        heldSignatures = new Map();
        const collect = (value) => {
            if (typeof value === 'string') {
                if (value.startsWith('{') || value.startsWith('['))
                    try { collect(JSON.parse(value)); } catch { /* a text, not JSON */ }
                // The signatures of an XML calibration certificate name no key: held for any key, tried as they verify.
                for (const [ , signature ] of value.matchAll(/<SignatureValue>([^<]+)<\/SignatureValue>/gu))
                    heldSignatures.set(XML_SIGNATURES, new Set([ ...(heldSignatures.get(XML_SIGNATURES) ?? []), signature ]));
            }
            else if (Array.isArray(value))
                value.forEach(collect);
            else if (value !== null && typeof value === 'object') {
                if (typeof value.algorithm === 'string' && HEDGED(value.algorithm) && typeof value.keyId === 'string' && typeof value.value === 'string')
                    heldSignatures.set(value.keyId, new Set([ ...(heldSignatures.get(value.keyId) ?? []), value.value ]));
                Object.values(value).forEach(collect);
            }
        };
        for (const file of existsSync(OUT) ? readdirSync(OUT).filter(name => /^poi-.*.json$/u.test(name)) : [])
            collect(JSON.parse(readFileSync(join(OUT, file), 'utf8')));
    }
    return new Set([ ...(heldSignatures.get(keyId) ?? []), ...(heldSignatures.get(XML_SIGNATURES) ?? []) ]);
}

/** The key the signatures of XML calibration certificates are held by: none of them names its key. */
const XML_SIGNATURES = Symbol('the signatures of XML calibration certificates');

/** Whether node:crypto signs an algorithm hedged, so that a signature the vector files hold is taken again: ML-DSA, and the composite of it. */
const HEDGED = (algorithm) => ML_DSA[algorithm] !== undefined || algorithm === 'ML-DSA-44-Ed25519';

/**
 * A key of POI (4.1): its COSE key, its @id (the RFC 9679 thumbprint), its JSON with what it names, and its signatures.
 * An RSA key is 2048 bits wide but where `bits` says otherwise; a composite one takes a seed of 64 bytes.
 */
const keyOf = (algorithm, seed, { bits, ...more } = {}) => {
    const pair = algorithm === 'Ed25519'            ? (() => { const ed = ed25519(seed); return { coseKey: coseKeyOf(ed.publicKey), sign: ed.sign }; })()
               : algorithm === 'Ed448'              ? ed448(seed)
               : algorithm === 'ES256'              ? es256(seed)
               : ML_DSA[algorithm]                  ? mlDsa(algorithm, seed)
               : algorithm === 'ML-DSA-44-Ed25519'  ? mlDsa44Ed25519(seed)
               : RSA_HASHES[algorithm]              ? rsa(algorithm, seed, bits)
               :                                      fail(`no keys of ${algorithm}`);
    const id   = sha256(Buffer.from(pair.coseKey, 'base64'));
    if (verifiesWith(algorithm, pair.coseKey, id, pair.sign(id)) !== (bits === undefined || bits >= 2048))
        fail(`anchor: node:crypto does not verify a signature of the ${algorithm} key ${id} as it should`);
    const sign = !HEDGED(algorithm) ? pair.sign
               : (text) => [ ...heldSignaturesOf(id) ].find(value => verifiesWith(algorithm, pair.coseKey, text, value) === true) ?? pair.sign(text);
    return { algorithm, id, sign, pair, json: { '@id': id, key: pair.coseKey, ...more } };
};

// ---- The controls of the generator: what a vector claims, calculated a second time of its own texts ----------------

/** The policy of a trust anchor (13, Trust transitions): the digest of its holders, its quorum, its network and URLs. */
function policyIdOf(anchor) {
    const urls = (anchor.urls ?? []).map(u => new URL(u).href.replace(/\/+$/u, '')).sort((a, b) => a < b ? -1 : a > b ? 1 : 0);
    return sha256(utf8(canonical({ holders: anchor.keys.map(holder => Array.isArray(holder) ? holder : [ holder ]), minConsensus: anchor.minConsensus ?? 1, network: anchor['@id'], urls })));
}

/**
 * Every vector of a list checked against a control, a function of the inputs of a vector to its result, or an Error in
 * the words of WWCP_POI3: an accepted one must give its result, a refused one must be refused with its reason
 * (WWCP_POI3's where they are worded otherwise), its control accepted.
 */
function checkAgainstControl(what, vectors, control) {

    const run = (inputs) => {
        try { return { result: control(inputs) }; }
        catch (error) { return { error: error.message }; }
    };

    for (const vector of vectors) {

        const { result, error } = run(vector);

        if (vector.expected === 'accepted') {
            if (error !== undefined)
                fail(`control: ${what} ${vector.id} is accepted, the generator refuses it: ${error}`);
            if (canonical(result) !== canonical(vector.result))
                fail(`control: ${what} ${vector.id} gives ${canonical(result)}, not ${canonical(vector.result)}`);
            continue;
        }

        const reason = vector.reason ?? vector.reasons?.[CSHARP];
        if (error === undefined)
            fail(`control: ${what} ${vector.id} is refused, the generator accepts it`);
        if (!error.includes(reason))
            fail(`control: ${what} ${vector.id} is refused with "${reason}", the generator refuses it with "${error}"`);
        if (vector.control === undefined)
            fail(`control: ${what} ${vector.id} is refused and names no control`);
        const controlled = run(vector.control);
        if (controlled.error !== undefined)
            fail(`control: the control of ${what} ${vector.id} is refused: ${controlled.error}`);

    }

}

export {
    policyIdOf, checkAgainstControl,
    INVALID_SIGNATURE, chainControlOf, trustAnchorOfQRCode,
    IDENTIFICATION_LENGTHS, identificationHashOf, digestHex,
    changeSetIdOf, commitIdOf, checkpointIdOf, commitLeafOf,
    changeSetSignatureInput, roleSignatureInput, commitAsSigned, checkpointAsSigned,
    commitAsSignedNaming, commitSignatureInput, inChangeSetSignatureOrder,
    keyStatementSignatureInput, certificateSignatureInput, attestationSignatureInput,
    runDocuments, anchorTheRun, seedOf, keyOf,
};
