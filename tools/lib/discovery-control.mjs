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

import { fail, without } from './config.mjs';
import { sha256, utf8, verifiesWith } from './crypto.mjs';
import { canonical } from './encoding.mjs';
import { policyIdOf } from './poi.mjs';


// =====================================================================================================================
//  The control of a trust list (13.4): what a vector of poi-discovery.json claims of its list, calculated again of the
//  texts of the vector alone, every signature verified with node:crypto
// =====================================================================================================================
//
// In the order and the words of TrustList.TryParse and TrustList.TryVerify of WWCP_POI3, as far as the vectors need
// them: the public HTTPS URLs, the keys of curators, networks and witnesses, then the curator, its holders, the
// signatures and their quorum, the time of evaluation and the list before. A review (reviewTrustList) starts from the
// list verified: its diffs and selections are not calculated here, its list is.

const TRUST_LIST_CONTEXT = 'https://open.charging.cloud/contexts/wwcp/trustList/v1';

const time    = (text) => Date.parse(text);
const ordinal = (a, b) => a < b ? -1 : a > b ? 1 : 0;
const refuse  = (message) => { throw new Error(message); };

/** A public HTTPS URL (NormalizePublicHTTPSURL): no user, no fragment, a host of a name with a dot, no address. */
function isPublicHTTPS(text) {
    let url;
    try { url = new URL(text); } catch { return false; }
    const host = url.hostname.toLowerCase().replace(/^\[|\]$/gu, '');
    return text.trim() === text && url.protocol === 'https:' && url.username === '' && url.password === '' && url.hash === '' &&
           host !== 'localhost' && !host.endsWith('.localhost') && !host.endsWith('.local') && !host.includes(':') &&
           !/^\d{1,3}(\.\d{1,3}){3}$/u.test(host) && host.includes('.');
}

const strictlyOrdered = (values) => values.every((value, index) => index === 0 || ordinal(values[index - 1], value) < 0);
const maySign         = (key, usage) => key.usages === undefined || key.usages.includes(usage);
const holderName      = (key) => typeof key.holder === 'string' && key.holder.length > 0 ? `h:${key.holder}` : '__unnamed__';

/** The fingerprint of a curator anchor: the digest of its issuer, holders, quorum and URLs. */
export function curatorFingerprintOf(curator) {
    const urls = (curator.urls ?? []).map(u => new URL(u).href.replace(/\/+$/u, '')).sort(ordinal);
    return sha256(utf8(canonical({ holders: curator.holders.map(h => typeof h === 'string' ? [ h ] : h), issuerId: curator.issuerId, minConsensus: curator.minConsensus ?? 1, urls })));
}

/** A trust list verified: its result, or an Error in the words of WWCP_POI3. */
export function trustListControl(vector) {

    const curator = JSON.parse(vector.curator);
    const list    = JSON.parse(vector.trustList);
    const issuer  = list.issuer;

    // What its parser refuses
    if (list['@context'] !== TRUST_LIST_CONTEXT)
        refuse(`The JSON-LD context of a trust list must be '${TRUST_LIST_CONTEXT}'!`);
    if (issuer.url !== undefined && !isPublicHTTPS(issuer.url))
        refuse('Public HTTPS URL required!');
    if (issuer.identityKeys.some(key => key.usages !== undefined && key.usages.length > 0))
        refuse('Curator identity keys must not declare usages!');
    if ((list.sequence === 0) !== (list.previous === undefined))
        refuse('Invalid trust list previous digest!');
    if (time(list.validUntil) <= time(list.signedAt))
        refuse('Trust list validUntil must be strictly after signedAt!');
    if (list.networks === undefined && list.witnesses === undefined)
        refuse('A trust list must contain at least one network or witness entry!');

    const rnoIdentityKeys = new Set();
    for (const entry of list.networks ?? []) {
        if (entry.trustAnchor['@context'] !== undefined)
            refuse("An embedded trust anchor must not carry '@context'!");
        if ((entry.trustAnchor.urls ?? []).some(u => !isPublicHTTPS(u)))
            refuse('Public HTTPS URL required!');
        entry.trustAnchor.keys.flat().forEach(id => rnoIdentityKeys.add(id));
    }
    if (!strictlyOrdered((list.networks ?? []).map(entry => entry.trustAnchor['@id'])))
        refuse('Trust list networks must be strictly ordered by @id without duplicates!');

    if (!strictlyOrdered((list.witnesses ?? []).map(witness => witness.id)))
        refuse('Trust list witnesses must be strictly ordered by id without duplicates!');
    const organizationOfKey = new Map();
    for (const witness of list.witnesses ?? []) {
        const checkpointKeys  = witness.checkpointKeys  ?? [];
        const publicationKeys = witness.publicationKeys ?? [];
        if (checkpointKeys.some(key => !maySign(key, 'party')))
            refuse("Checkpoint witness key usage must allow 'party'!");
        if (publicationKeys.some(key => !maySign(key, 'witnessPublications')))
            refuse("Publication witness key usage must allow 'witnessPublications'!");
        for (const key of [ ...checkpointKeys, ...publicationKeys ]) {
            if (rnoIdentityKeys.has(key['@id']))
                refuse('Witness key thumbprint conflicts with a roaming network operator identity key!');
            if (organizationOfKey.has(key['@id']) && organizationOfKey.get(key['@id']) !== witness.organization)
                refuse('The same witness key cannot represent different organizations!');
            organizationOfKey.set(key['@id'], witness.organization);
        }
        if (witness.clockErrorMs === undefined && publicationKeys.length > 0)
            refuse('Witness clockErrorMs is required when publicationKeys are declared!');
        if ([ witness.journalURL, ...(witness.receiptEndpoints ?? []) ].some(u => u !== undefined && !isPublicHTTPS(u)))
            refuse('Public HTTPS URL required!');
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
        if (verifiesWith(signature.algorithm, key.key, canonical({ ...content, algorithm: signature.algorithm, keyId: signature.keyId }), signature.value) !== true)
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
