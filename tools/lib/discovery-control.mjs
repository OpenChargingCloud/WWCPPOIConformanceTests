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

import { fail, without } from './config.mjs';
import { sha256, utf8, verifiesWith } from './crypto.mjs';
import { canonical } from './encoding.mjs';
import { policyIdOf } from './poi.mjs';


// =====================================================================================================================
//  The control of a trust list (13.4): what a vector of poi-discovery.json claims of its list, calculated again of the
//  texts of the vector alone, every signature verified with node:crypto
// =====================================================================================================================
//
// In the order and the words of TrustListCuratorAnchor.TryParse, TrustList.TryParse and TrustList.TryVerify of
// WWCP_POI3: the curator, the list with its issuer, networks, witnesses and signatures as 13.4 has them written, then the
// curator of the list, its holders, the signatures and their quorum, the time of evaluation and the list before. What a
// public key and a trust anchor are on their own (4.1, 8.6) other vectors hold; here is what a list asks of them. A review (reviewTrustList) starts from the
// list verified: its diffs and selections are not calculated here, its list is.

const TRUST_LIST_CONTEXT     = 'https://open.charging.cloud/contexts/wwcp/trustList/v1';
const CURATOR_ANCHOR_CONTEXT = 'https://open.charging.cloud/contexts/wwcp/trustListCuratorAnchor/v1';

const time    = (text) => Date.parse(text);
const ordinal = (a, b) => a < b ? -1 : a > b ? 1 : 0;
const refuse  = (message) => { throw new Error(message); };

/**
 * A public HTTPS URL (14.6): written with `https://`, no user, no fragment, no backslash, no blank or control character, its
 * host not percent-encoded; and the host once normalized, without a dot at its end, a name with a dot, neither local nor an
 * address, nor ending with a number.
 */
export function isPublicHTTPS(text) {
    if (typeof text !== 'string' || text.length > 2048 || !/^https:\/\/[^/?#%@]+(?:[/?]|$)/iu.test(text) || /[\\#\x00-\x20\x7f]/u.test(text))
        return false;
    let url;
    try { url = new URL(text); } catch { return false; }
    const host = url.hostname.replace(/\.$/u, '');
    return url.protocol === 'https:' && host.includes('.') && !host.includes(':') && !/(?:^|\.)(?:localhost|local)$/u.test(host) &&
           !/(?:^|\.)(?:\d+|0x[\da-f]*)$/u.test(host);
}

const isObject   = (value) => value !== null && typeof value === 'object' && !Array.isArray(value);
const holds      = (value, max) => Array.isArray(value) && value.length >= 1 && value.length <= max;
const isInteger  = (value, min, max) => Number.isSafeInteger(value) && value >= min && value <= max;
const isDigest   = (value) => typeof value === 'string' && /^[0-9a-f]{64}$/u.test(value);
const only       = (value, what, properties) => Object.keys(value).forEach(name => properties.includes(name) || refuse(`${what} must not name the property '${name}'!`));

/** A publication identifier: a trimmed text of 1 to max characters, none of them a control character. */
export const isPublicationId = (value, max) => typeof value === 'string' && value.length >= 1 && value.length <= max && value.trim() === value && !/[\u0000-\u001f\u007f-\u009f]/u.test(value);

/** A localized name: at least one text, none of them blank, each under a language. */
const checkName = (name) => {
    if (name !== undefined && !(isObject(name) && Object.keys(name).length > 0 &&
                                Object.entries(name).every(([ language, text ]) => language.trim() !== '' && language.trim() === language && typeof text === 'string' && text.trim() !== '')))
        refuse('Invalid localized name!');
};

const checkURL = (url) => { if (url !== undefined && !isPublicHTTPS(url)) refuse('Public HTTPS URL required!'); };

/** A timestamp as POI writes it, a point in time. */
const checkTimestamp = (object, property) => {
    const text = object[property];
    if (typeof text !== 'string' || !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/u.test(text) || Number.isNaN(time(text)) || new Date(time(text)).toISOString() !== text)
        refuse(`The ${property} must be written as yyyy-MM-ddTHH:mm:ss.fffZ!`);
};

/** The public keys of a list: how many, without a context, as 4.1 writes them, in the order of their @ids. */
const checkKeys = (keys, max) => {
    if (!holds(keys, max))
        refuse(`Expected 1 to ${max} public keys!`);
    let before;
    for (const key of keys) {
        if (!isObject(key))
            refuse('Each public key in a trust list must be a JSON object!');
        if (key['@context'] !== undefined)
            refuse("Embedded keys in a trust list must not carry '@context'!");
        if (Object.keys(key).some(name => ![ '@id', 'key', 'notBefore', 'notAfter', 'holder', 'usages' ].includes(name)))
            refuse('A key in a trust list is not in canonical POI written form!');
        if (before !== undefined && ordinal(before, key['@id']) >= 0)
            refuse('Keys in a trust list must be strictly ordered by @id!');
        before = key['@id'];
    }
};

/** A trust anchor as 8.6 writes it: a holder of one key as that key, a minConsensus of 1 left out. */
const writtenAnchorOf = (anchor) => ({ ...without(anchor, 'minConsensus'), ...((anchor.minConsensus ?? 1) > 1 ? { minConsensus: anchor.minConsensus } : {}),
                                       keys: anchor.keys.map(keys => Array.isArray(keys) && keys.length === 1 ? keys[0] : keys) });

const strictlyOrdered = (values) => values.every((value, index) => index === 0 || ordinal(values[index - 1], value) < 0);
const maySign         = (key, usage) => key.usages === undefined || key.usages.includes(usage);
const holderName      = (key) => typeof key.holder === 'string' && key.holder.length > 0 ? `h:${key.holder}` : '__unnamed__';

/** Whether a signature verifies with a key: one naming an algorithm of another key, node:crypto throws on. */
const verifies = (signature, key, input) => { try { return verifiesWith(signature.algorithm, key.key, input, signature.value) === true; } catch { return false; } };

/** The fingerprint of a curator anchor: the digest of its issuer, holders, quorum and URLs. */
export function curatorFingerprintOf(curator) {
    const urls = (curator.urls ?? []).map(u => new URL(u).href.replace(/\/+$/u, '')).sort(ordinal);
    return sha256(utf8(canonical({ holders: curator.holders.map(h => typeof h === 'string' ? [ h ] : h), issuerId: curator.issuerId, minConsensus: curator.minConsensus ?? 1, urls })));
}

/** A trust list verified: its result, or an Error in the words of WWCP_POI3. */
export function trustListControl(vector) {

    const curator = JSON.parse(vector.curator);
    const list    = JSON.parse(vector.trustList, (_key, value, context) => typeof value === 'number' && !/^-?\d+$/u.test(context.source) ? `${context.source}, no integer` : value);

    // What the parser of the curator refuses
    only(curator, 'A curator anchor', [ '@context', 'issuerId', 'urls', 'holders', 'minConsensus', 'name' ]);
    if (curator['@context'] !== undefined && curator['@context'] !== CURATOR_ANCHOR_CONTEXT)
        refuse(`The JSON-LD context of a curator anchor must be '${CURATOR_ANCHOR_CONTEXT}'!`);
    if (!isPublicationId(curator.issuerId, 512))
        refuse('Invalid curator issuerId!');
    if (curator.urls !== undefined && !(holds(curator.urls, 8) && curator.urls.every(isPublicHTTPS) && new Set(curator.urls.map(url => new URL(url).href)).size === curator.urls.length))
        refuse('Invalid curator URLs!');
    if (!holds(curator.holders, 32) || !curator.holders.every(keys => isDigest(keys) || (holds(keys, 8) && keys.every(isDigest))) || new Set(curator.holders.flat()).size !== curator.holders.flat().length)
        refuse('Invalid curator holders!');
    if (curator.minConsensus !== undefined && !isInteger(curator.minConsensus, 1, curator.holders.length))
        refuse('Invalid curator minConsensus!');
    checkName(curator.name);

    // What the parser of the list refuses
    only(list, 'A trust list', [ '@context', 'issuer', 'sequence', 'previous', 'signedAt', 'validUntil', 'networks', 'witnesses', 'signatures' ]);
    if (list['@context'] !== TRUST_LIST_CONTEXT)
        refuse(`The JSON-LD context of a trust list must be '${TRUST_LIST_CONTEXT}'!`);

    const issuer = list.issuer;
    if (!isObject(issuer))
        refuse('A trust list requires an issuer object!');
    only(issuer, 'A trust list issuer', [ 'id', 'name', 'url', 'minConsensus', 'identityKeys' ]);
    if (!isPublicationId(issuer.id, 512))
        refuse('Invalid trust list issuer id!');
    checkName(issuer.name);
    checkURL(issuer.url);
    checkKeys(issuer.identityKeys, 32);
    if (issuer.identityKeys.some(key => key.usages !== undefined && key.usages.length > 0))
        refuse('Curator identity keys must not declare usages!');
    if (issuer.minConsensus !== undefined && !isInteger(issuer.minConsensus, 1, new Set(issuer.identityKeys.map(holderName)).size))
        refuse('Invalid curator minConsensus!');

    if (!isInteger(list.sequence, 0, Number.MAX_SAFE_INTEGER))
        refuse('Invalid trust list sequence!');
    if ((list.previous !== undefined && !isDigest(list.previous)) || (list.sequence === 0) !== (list.previous === undefined))
        refuse('Invalid trust list previous digest!');
    checkTimestamp(list, 'signedAt');
    checkTimestamp(list, 'validUntil');
    if (time(list.validUntil) <= time(list.signedAt))
        refuse('Trust list validUntil must be strictly after signedAt!');
    if (list.networks === undefined && list.witnesses === undefined)
        refuse('A trust list must contain at least one network or witness entry!');

    const rnoIdentityKeys = new Set();
    if (list.networks !== undefined && !holds(list.networks, 256))
        refuse('Trust list networks must hold 1 to 256 entries!');
    let before;
    for (const entry of list.networks ?? []) {
        if (!isObject(entry))
            refuse('Each network entry in a trust list must be a JSON object!');
        only(entry, 'A trust list network entry', [ 'trustAnchor', 'operatorId', 'jurisdictions' ]);
        const anchor = entry.trustAnchor;
        if (!isObject(anchor))
            refuse('Each network entry requires an embedded trustAnchor object!');
        if (anchor['@context'] !== undefined)
            refuse("An embedded trust anchor must not carry '@context'!");
        (anchor.urls ?? []).forEach(checkURL);
        if (canonical(anchor) !== canonical(writtenAnchorOf(anchor)))
            refuse('Embedded trust anchor is not in canonical written form!');
        if (before !== undefined && ordinal(before, anchor['@id']) >= 0)
            refuse('Trust list networks must be strictly ordered by @id without duplicates!');
        before = anchor['@id'];
        anchor.keys.flat().forEach(id => rnoIdentityKeys.add(id));
        if (entry.operatorId !== undefined && !isPublicationId(entry.operatorId, 128))
            refuse('Invalid network operatorId!');
        if (entry.jurisdictions !== undefined && !(holds(entry.jurisdictions, 64) && entry.jurisdictions.every(code => typeof code === 'string' && /^[A-Z]{3}$/u.test(code)) && strictlyOrdered(entry.jurisdictions)))
            refuse('Jurisdictions must be strictly ordered 3-letter uppercase ISO codes!');
    }

    if (list.witnesses !== undefined && !holds(list.witnesses, 256))
        refuse('Trust list witnesses must hold 1 to 256 entries!');
    const organizationOfKey = new Map();
    before = undefined;
    for (const witness of list.witnesses ?? []) {
        if (!isObject(witness))
            refuse('Each witness entry in a trust list must be a JSON object!');
        only(witness, 'A trust list witness entry', [ 'id', 'organization', 'name', 'networks', 'checkpointKeys', 'publicationKeys', 'clockErrorMs', 'notBefore', 'notAfter', 'journalURL', 'receiptEndpoints' ]);
        if (!isPublicationId(witness.id, 512) || !isPublicationId(witness.organization, 512))
            refuse('Invalid witness identifier or organization!');
        if (before !== undefined && ordinal(before, witness.id) >= 0)
            refuse('Trust list witnesses must be strictly ordered by id without duplicates!');
        before = witness.id;
        checkName(witness.name);
        if (!holds(witness.networks, 64) || !witness.networks.every(id => id !== '*' && isPublicationId(id, 128)) || !strictlyOrdered(witness.networks))
            refuse('Witness networks must be strictly ordered explicit network identifications!');
        if (witness.checkpointKeys !== undefined) {
            checkKeys(witness.checkpointKeys, 8);
            if (witness.checkpointKeys.some(key => !maySign(key, 'party')))
                refuse("Checkpoint witness key usage must allow 'party'!");
        }
        if (witness.publicationKeys !== undefined) {
            checkKeys(witness.publicationKeys, 8);
            if (witness.publicationKeys.some(key => !maySign(key, 'witnessPublications')))
                refuse("Publication witness key usage must allow 'witnessPublications'!");
        }
        const keys = [ ...witness.checkpointKeys ?? [], ...witness.publicationKeys ?? [] ];
        if (keys.length === 0)
            refuse('A witness entry must declare checkpointKeys or publicationKeys!');
        for (const key of keys) {
            if (rnoIdentityKeys.has(key['@id']))
                refuse('Witness key thumbprint conflicts with a roaming network operator identity key!');
            if (organizationOfKey.has(key['@id']) && organizationOfKey.get(key['@id']) !== witness.organization)
                refuse('The same witness key cannot represent different organizations!');
            organizationOfKey.set(key['@id'], witness.organization);
        }
        if (witness.clockErrorMs !== undefined && !isInteger(witness.clockErrorMs, 0, 300_000))
            refuse('Witness clockErrorMs must be an integer from 0 to 300000!');
        if (witness.clockErrorMs === undefined && witness.publicationKeys !== undefined)
            refuse('Witness clockErrorMs is required when publicationKeys are declared!');
        checkTimestamp(witness, 'notBefore');
        checkTimestamp(witness, 'notAfter');
        if (time(witness.notAfter) <= time(witness.notBefore))
            refuse('Witness notAfter must be strictly after notBefore!');
        checkURL(witness.journalURL);
        const endpoints = witness.receiptEndpoints;
        if (endpoints !== undefined && !(holds(endpoints, 4) && endpoints.every(isPublicHTTPS) && new Set(endpoints.map(url => new URL(url).href)).size === endpoints.length))
            refuse('Witness receiptEndpoints must hold 1 to 4 distinct public HTTPS URLs!');
    }

    if (!holds(list.signatures, 32))
        refuse('A trust list requires 1 to 32 signatures!');
    const signers = new Set();
    for (const signature of list.signatures) {
        if (!isObject(signature))
            refuse('Each signature of a trust list must be a JSON object!');
        only(signature, 'A trust list signature', [ 'algorithm', 'keyId', 'value' ]);
        if ([ 'algorithm', 'keyId', 'value' ].some(name => typeof signature[name] !== 'string'))
            refuse('Each signature of a trust list requires algorithm, keyId and value!');
        if (!isPublicationId(signature.algorithm, 64) || !isDigest(signature.keyId) || signature.value === '')
            refuse('Invalid signature fields on trust list!');
        if (signers.has(signature.keyId))
            refuse('Duplicate signature keyId on trust list!');
        signers.add(signature.keyId);
    }

    // What it verifies
    if (issuer.id !== curator.issuerId)
        refuse(`Trust list issuer '${issuer.id}' does not match pinned curator '${curator.issuerId}'!`);

    const pinnedHolderOf = new Map();
    curator.holders.forEach((keys, index) => (typeof keys === 'string' ? [ keys ] : keys).forEach(id => pinnedHolderOf.set(id, index)));

    const nameOfHolder = new Map();
    const holderOfName = new Map();
    for (const key of issuer.identityKeys) {
        if (!pinnedHolderOf.has(key['@id']))
            continue;
        const holder = pinnedHolderOf.get(key['@id']);
        const name   = holderName(key);
        if ((nameOfHolder.has(holder) && nameOfHolder.get(holder) !== name) || (holderOfName.has(name) && holderOfName.get(name) !== holder))
            refuse('Trust list re-groups pinned curator holders inconsistently!');
        nameOfHolder.set(holder, name);
        holderOfName.set(name, holder);
    }

    const content = without(list, 'signatures');
    const signed  = new Set();
    for (const signature of list.signatures) {
        const key = issuer.identityKeys.find(candidate => candidate['@id'] === signature.keyId);
        if (key === undefined)
            continue;
        if ((key.notBefore !== undefined && time(list.signedAt) < time(key.notBefore)) || (key.notAfter !== undefined && time(list.signedAt) > time(key.notAfter)))
            refuse(`Curator identity key '${key['@id']}' was not valid at signedAt!`);
        if (!verifies(signature, key, canonical({ ...content, algorithm: signature.algorithm, keyId: signature.keyId })))
            refuse('Invalid signature on trust list!');
        if (pinnedHolderOf.has(key['@id']))
            signed.add(pinnedHolderOf.get(key['@id']));
    }

    const requiredConsensus = Math.max(curator.minConsensus ?? 1, issuer.minConsensus ?? 1);
    if (signed.size < requiredConsensus)
        refuse(`Trust list is signed by ${signed.size} trusted curator holder(s), requiring ${requiredConsensus}!`);

    const at = time(vector.at ?? fail(`${vector.id}: a trust list is verified at a time the verifier gives (13.4)`));
    if (!(time(list.signedAt) <= at && at <= time(list.validUntil)))
        refuse('Trust list is not valid at the evaluation timestamp!');

    const listDigest = sha256(utf8(canonical(content)));

    if (vector.previous !== undefined) {
        if (vector.previous.issuerId !== issuer.id)
            refuse('Previous trust list state belongs to a different curator!');
        if (list.sequence !== vector.previous.sequence + 1 || vector.previous.digest !== list.previous)
            refuse('Trust list does not follow the previous sequence and digest!');
        if (time(list.signedAt) < time(vector.previous.signedAt))
            refuse('Trust list signedAt precedes the previous trust list!');
    }

    return {
        issuerId:              issuer.id,
        sequence:              list.sequence,
        listDigest,
        curatorFingerprint:    curatorFingerprintOf(curator),
        requiredConsensus,
        signedByHolderIndices: [ ...signed ].sort((a, b) => a - b),
        networkIds:            (list.networks ?? []).map(entry => entry.trustAnchor['@id']),
        networkPolicyIds:      Object.fromEntries((list.networks ?? []).map(entry => [ entry.trustAnchor['@id'], policyIdOf(entry.trustAnchor) ])),
        witnessIds:            (list.witnesses ?? []).map(witness => witness.id),
        witnessFingerprints:   Object.fromEntries((list.witnesses ?? []).map(witness => [ witness.id, sha256(utf8(canonical(witness))) ])),
    };

}

/** The list of every review verified as the review starts from it: its digest and the fingerprint of its curator. */
export function checkReviewLists(reviews) {
    for (const review of reviews) {
        let result;
        try { result = trustListControl(review); }
        catch (error) { fail(`control: the trust list of the review ${review.id} is refused: ${error.message}`); }
        if (review.result !== undefined && (result.listDigest !== review.result.listDigest || result.curatorFingerprint !== review.result.curatorFingerprint))
            fail(`control: the review ${review.id} names the list ${review.result.listDigest} of ${review.result.curatorFingerprint}, the generator calculates ${result.listDigest} of ${result.curatorFingerprint}`);
    }
}
