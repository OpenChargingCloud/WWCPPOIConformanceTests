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
    TrustAnchor,
    TrustList,
    TrustListCuratorAnchor,
    applyTrustListSelection,
    ordinal,
    parseJSON,
    reviewTrustList,
    verifyTrustList,
    type JSONObject,
    type VerifiedTrustList,
} from '../../../libs/WWCP_POI.TS/src/index.ts';

import {
    assertLoaded,
    deviates,
    expectRefusal,
    discovery,
    skipReason,
    type DiscoveryReviewCase,
    type DiscoveryTrustListCase,
} from './vectors.ts';


/** Stops a vector that gives no value where the verifier must give one. */
function fail(message: string): never {
    throw new Error(message);
}


function verifyDiscoveryCase(c: DiscoveryTrustListCase): VerifiedTrustList {
    const curator = TrustListCuratorAnchor.parse(c.curator);
    const list    = TrustList.parse(c.trustList);
    return verifyTrustList(list, curator, {
        at: c.at ?? fail(`A trust list vector gives no at: a trust list is verified at a time the verifier gives (13.4)`),
        ...(c.previous === undefined ? {} : { previous: c.previous }),
    });
}

function runTrustListCase(c: DiscoveryTrustListCase): JSONObject {
    const verified = verifyDiscoveryCase(c);

    const networkPolicyIds: JSONObject = {};
    for (const net of verified.list.networks)
        networkPolicyIds[net.trustAnchor.id] = net.policyId;

    const witnessFingerprints: JSONObject = {};
    for (const wit of verified.list.witnesses)
        witnessFingerprints[wit.id] = wit.fingerprint;

    return {
        issuerId:              verified.list.issuer.id,
        sequence:              verified.list.sequence,
        listDigest:            verified.listDigest,
        curatorFingerprint:    verified.curatorFingerprint,
        requiredConsensus:     verified.requiredConsensus,
        signedByHolderIndices: [ ...verified.signedByHolderIndices ],
        networkIds:            verified.list.networks.map(n => n.trustAnchor.id),
        networkPolicyIds,
        witnessIds:            verified.list.witnesses.map(w => w.id),
        witnessFingerprints,
    };
}

function runReviewCase(c: DiscoveryReviewCase): JSONObject {
    const verified     = verifyDiscoveryCase(c);
    const localAnchors = (c.localAnchors ?? []).map(text => TrustAnchor.fromJSON(parseJSON(text)));
    const review       = reviewTrustList(verified, {
        localAnchors,
        ...(c.localWitnesses === undefined ? {} : { localWitnesses: c.localWitnesses }),
    });
    const selection    = applyTrustListSelection(review, c.selection ?? {});

    const networkDiffs: JSONObject = {};
    for (const n of review.networks)
        networkDiffs[n.roamingNetworkId] = n.diffStatus;

    const witnessDiffs: JSONObject = {};
    for (const w of review.witnesses)
        witnessDiffs[w.witnessId] = w.diffStatus;

    const pubWitnessCountRnDe = selection.witnesses.filter(
        w => w.networks.includes('rn-de') && w.publicationKeys.length > 0
    ).length;

    const result: JSONObject = {
        listDigest:                 review.listDigest,
        curatorFingerprint:         review.curatorFingerprint,
        networkDiffs,
        witnessDiffs,
        importedNetworkIds:         [ ...selection.trustAnchors.keys() ].sort(ordinal),
        importedWitnessIds:         selection.witnesses.map(w => w.id).sort(ordinal),
        checkpointWitnessCountRnDe: selection.checkpointWitnessesFor('rn-de').length,
    };

    if (pubWitnessCountRnDe >= 2) {
        const policy = selection.publicationPolicyFor('rn-de', 2);
        result['publicationPolicyRnDe'] = {
            requiredOrganizations: policy.requiredOrganizations,
            witnessIds:            policy.witnesses.map(w => w.id).sort(ordinal),
        };
    }

    return result;
}


describe('poi-discovery.json: curator-signed trust and witness discovery lists and review-before-trust import (13.4)', () => {

    assertLoaded('poi-discovery.json', 'trustLists', discovery.trustLists, 130);
    assertLoaded('poi-discovery.json', 'reviews',    discovery.reviews,    10);

    describe('trustLists', () => {
        for (const vector of discovery.trustLists) {
            const skip = skipReason(vector);
            it.skipIf(skip !== undefined)(`${vector.id} (${vector.expected}): ${vector.description}`, () => {
                const run = (): JSONObject => runTrustListCase(vector);

                if (deviates(vector)) {
                    // Of one to be accepted: refused, or taken with another result.
                    if (vector.expected === 'accepted')
                        expect(() => expect(run()).toEqual(vector.result)).toThrow();
                    else
                        run();
                    return;
                }

                if (vector.expected === 'refused') {
                    expect(vector.control).toBeDefined();
                    if (vector.control !== undefined)
                        runTrustListCase(vector.control);
                    expectRefusal(run, vector);
                    return;
                }

                expect(run()).toEqual(vector.result);
            });
        }
    });

    describe('reviews', () => {
        for (const vector of discovery.reviews) {
            const skip = skipReason(vector);
            it.skipIf(skip !== undefined)(`${vector.id} (${vector.expected}): ${vector.description}`, () => {
                const run = (): JSONObject => runReviewCase(vector);

                if (deviates(vector)) {
                    if (vector.expected === 'accepted')
                        expect(run).toThrow();
                    else
                        run();
                    return;
                }

                if (vector.expected === 'refused') {
                    expect(vector.control).toBeDefined();
                    if (vector.control !== undefined)
                        runReviewCase(vector.control);
                    expectRefusal(run, vector);
                    return;
                }

                expect(run()).toEqual(vector.result);
            });
        }
    });

});
