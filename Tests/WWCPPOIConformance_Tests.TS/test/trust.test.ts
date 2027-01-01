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

import { describe, expect, it } from 'vitest';

import { canonicalJSON, ChargingStationProof, etagToText, KeyStatement, parseJSON, parseJSONObject, POIPublicKey, TrustAnchor, verifyChargingStation, verifyChargingTariffOffers, type JSONObject, type VerifiedChargingTariffOffers } from '../../../libs/WWCP_POI.TS/src/index.ts';

import { deviates, expectRefusal, reasonOf, skipReason, trust } from './vectors.ts';

/** What the given check ends with, or undefined where it passes. */
function messageOf(run: () => unknown): string | undefined {
    try {
        run();
        return undefined;
    }
    catch (error) {
        return error instanceof Error ? error.message : String(error);
    }
}


describe('poi-trust.json: station proofs of the example network, against a trust anchor', () => {

    for (const vector of trust.stationProofs) {
        it.skipIf(skipReason(vector) !== undefined)(`${vector.id} (${vector.expected}): ${vector.description}`, () => {

            const proof   = parseJSONObject(vector.proof);
            const anchor  = TrustAnchor.fromJSON(parseJSON(vector.trustAnchor));
            const verify  = (): unknown => verifyChargingStation(anchor, proof, { at: vector.at, evseId: vector.evseId });

            // The root the proof leads to, whatever its attestations: also a proof refused for one of them, e.g. one without
            // a validUntil, leads to it.
            expect(etagToText(ChargingStationProof.parse({ ...proof, attestations: [] }).calculate().eTag)).toBe(vector.root);

            // A known deviation is pinned: the day it is gone, this turns red and the marker is removed in the generator.
            if ((vector.expected === 'accepted') !== deviates(vector))
                verify();
            else if (deviates(vector))
                expect(verify).toThrow();
            else
                expectRefusal(verify, vector);

        });
    }

});


describe('poi-trust.json: trust anchors by themselves', () => {

    for (const vector of trust.trustAnchors) {
        it.skipIf(skipReason(vector) !== undefined)(`${vector.id} (${vector.expected}): ${vector.description}`, () => {

            const read = (text: string): TrustAnchor => vector.form === 'text' ? TrustAnchor.parse(text) : TrustAnchor.fromJSON(parseJSON(text));

            if (vector.expected === 'refused') {
                expect(vector.control).toBeDefined();
                read(vector.control ?? '{}');
            }

            // A known deviation is pinned: the day it is gone, this turns red and the marker is removed in the generator.
            if (deviates(vector)) {
                if (vector.expected === 'accepted')
                    expect(() => read(vector.trustAnchor)).toThrow();
                else
                    // Taken, or ended by something else than what it is about, e.g. a URIError (D70).
                    expect(messageOf(() => read(vector.trustAnchor)) ?? '').not.toContain(reasonOf(vector));
                return;
            }

            if (vector.expected === 'refused') {
                expectRefusal(() => read(vector.trustAnchor), vector);
                return;
            }

            const anchor = read(vector.trustAnchor);
            expect(canonicalJSON(anchor.toJSON())).toBe(vector.json);
            expect(anchor.toQRCode()).toBe(vector.qrCode);

        });
    }

});


describe('poi-trust.json: the key statements of an operator one after the other, against the identity keys trusted', () => {

    for (const vector of trust.keyStatementChains) {
        it.skipIf(skipReason(vector) !== undefined)(`${vector.id} (${vector.expected}): ${vector.description}`, () => {

            const verify = (): { verified: KeyStatement, holderOf: Map<string, string>, last: KeyStatement | undefined } => {
                const statements = KeyStatement.parseChain(parseJSON(vector.keyStatements));
                return { ...KeyStatement.verifyChain(statements,
                                                     vector.trustedHolders,
                                                     { at: Date.parse(vector.at),
                                                       ...(vector.minConsensus      === undefined ? {} : { minConsensus:      vector.minConsensus }),
                                                       ...(vector.otherIdentityKeys === undefined ? {} : { otherIdentityKeys: vector.otherIdentityKeys.map(key => POIPublicKey.parse(parseJSON(key))) }) }),
                         last: statements.at(-1) };
            };

            // A known deviation is pinned: the day it is gone, this turns red and the marker is removed in the generator.
            if (deviates(vector)) {
                if (vector.expected === 'accepted')
                    expect(verify).toThrow();
                else
                    verify();
                return;
            }

            if (vector.expected === 'refused') {
                expectRefusal(verify, vector);
                return;
            }

            const { verified, holderOf, last } = verify();

            expect(verified).toBe(last);
            expect(Object.fromEntries([ ...holderOf ].sort(([ left ], [ right ]) => left < right ? -1 : 1))).toEqual(vector.holderOf);

        });
    }

});


describe('poi-trust.json: charging tariff offer proofs of an EVSE, against a trust anchor (8.4 and 14.7)', () => {

    const idsOf = (items: readonly JSONObject[]): string[] => items.map(item => String(item['@id']));

    for (const vector of trust.offerProofs) {
        it.skipIf(skipReason(vector) !== undefined)(`${vector.id} (${vector.expected}): ${vector.description}`, () => {

            const proof   = parseJSONObject(vector.proof);
            const anchor  = TrustAnchor.fromJSON(parseJSON(vector.trustAnchor));
            const options = {
                evseId: vector.evseId,
                at:     vector.at,
                ...(vector.eMobilityProviderId === undefined ? {} : { eMobilityProviderId: vector.eMobilityProviderId }),
            };
            const verify  = (): VerifiedChargingTariffOffers => verifyChargingTariffOffers(anchor, proof, options);

            expect(etagToText(ChargingStationProof.parse({ ...proof, attestations: [] }).calculate().eTag)).toBe(vector.root);

            if (deviates(vector)) {
                if (vector.expected === 'accepted')
                    expect(verify).toThrow();
                else
                    verify();
                return;
            }

            if (vector.expected === 'refused') {
                expect(vector.control).toBeDefined();
                verifyChargingTariffOffers(anchor, parseJSONObject(vector.control ?? '{}'), vector.controlQuery === undefined ? options : { ...vector.controlQuery, at: vector.at });
                expectRefusal(verify, vector);
                return;
            }

            const offers   = verify();
            const expected = vector.result;
            expect(expected).toBeDefined();

            expect(offers.timeZone).toBe(expected?.timeZone);
            expect(idsOf(offers.regularTariffs)).toEqual(expected?.regularTariffIds);
            expect(offers.provider !== undefined).toBe(expected?.providerPresent);
            expect(idsOf(offers.operatorCoveringOffers)).toEqual(expected?.operatorCoveringOfferIds);
            expect(idsOf(offers.operatorApplicableOffers)).toEqual(expected?.operatorApplicableOfferIds);
            expect(idsOf(offers.providerCoveringOffers)).toEqual(expected?.providerCoveringOfferIds);
            expect(offers.providerApplicableOffer?.['@id']).toBe(expected?.providerApplicableOfferId);
            expect(idsOf(offers.applicableOffers)).toEqual(expected?.applicableOfferIds);
            expect(offers.exhaustionStatus).toBe('not-proven');
            expect(offers.sessionEligibility).toBe('not-proven');

        });
    }

});
