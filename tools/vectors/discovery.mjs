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

import { SPEC, without } from '../lib/config.mjs';
import { sha256, utf8 } from '../lib/crypto.mjs';
import { canonical } from '../lib/encoding.mjs';
import { checkReviewLists, trustListControl } from '../lib/discovery-control.mjs';
import { ids, quoted, vectorFile } from '../lib/io.mjs';
import { checkAgainstControl, keyOf, seedOf } from '../lib/poi.mjs';


// =====================================================================================================================
//  13. Signed trust and witness discovery lists and review-before-trust materialization (13.4)
// =====================================================================================================================
//
// Every curator fingerprint, trust-anchor policyId, witness entry fingerprint, list digest, quorum signature and
// review-before-trust diff classification below is derived here from first principles with node:crypto alone,
// independent of both WWCP_POI3 and WWCP_POI.TS.

const TRUST_LIST_CONTEXT                = 'https://open.charging.cloud/contexts/wwcp/trustList/v1';
const TRUST_LIST_CURATOR_ANCHOR_CONTEXT = 'https://open.charging.cloud/contexts/wwcp/trustListCuratorAnchor/v1';
const TRUST_ANCHOR_CONTEXT              = 'https://open.charging.cloud/contexts/wwcp/roamingNetwork/trustAnchor/v2';

const ordinal = (a, b) => a < b ? -1 : a > b ? 1 : 0;

function normalizeUrl(u) {
    return new URL(u).href.replace(/\/+$/u, '');
}

function curatorFingerprintOf(curator) {
    const holders = curator.holders.map(h => typeof h === 'string' ? [ h ] : [ ...h ]);
    const urls    = (curator.urls ?? []).map(normalizeUrl).sort(ordinal);
    return sha256(utf8(canonical({
        holders,
        issuerId:     curator.issuerId,
        minConsensus: curator.minConsensus ?? 1,
        urls,
    })));
}

function policyIdOf(anchor) {
    const holders = anchor.keys.map(h => typeof h === 'string' ? [ h ] : [ ...h ]);
    const urls    = (anchor.urls ?? []).map(normalizeUrl).sort(ordinal);
    return sha256(utf8(canonical({
        holders,
        minConsensus: anchor.minConsensus ?? 1,
        network:      anchor['@id'],
        urls,
    })));
}

function witnessFingerprintOf(entry) {
    return sha256(utf8(canonical(entry)));
}

function signList(content, signerKeys) {
    const orderedSigners = [ ...signerKeys ].sort((a, b) => ordinal(a.id, b.id));
    const signatures = orderedSigners.map(k => ({
        algorithm: k.algorithm,
        keyId:     k.id,
        value:     k.sign(canonical({ ...content, algorithm: k.algorithm, keyId: k.id })),
    }));
    const full   = { ...content, signatures };
    const digest = sha256(utf8(canonical(content)));
    return { json: full, text: canonical(full), digest };
}

function embeddedKey(k) {
    return without(k.json, '@context');
}


export function discoveryVectors() {

    quoted(SPEC, '### 13.4 Signed trust and witness discovery lists', 'section 13.4 of SPECIFICATION.md');
    quoted(SPEC, TRUST_LIST_CONTEXT, 'trustList/v1 context in SPECIFICATION.md');
    quoted(SPEC, TRUST_LIST_CURATOR_ANCHOR_CONTEXT, 'trustListCuratorAnchor/v1 context in SPECIFICATION.md');
    quoted('libs/WWCP_POI/WWCP_POI3/Verifier/TrustList.cs', 'public sealed class TrustList', 'TrustList in WWCP_POI3');
    quoted('libs/WWCP_POI/WWCP_POI3/Verifier/TrustList.cs', 'public sealed class TrustListReview', 'TrustListReview in WWCP_POI3');
    quoted('libs/WWCP_POI.TS/src/verifier/trustList.ts', 'export function verifyTrustList(', 'verifyTrustList in WWCP_POI.TS');
    quoted('libs/WWCP_POI.TS/src/verifier/trustList.ts', 'export function reviewTrustList(', 'reviewTrustList in WWCP_POI.TS');
    quoted('libs/WWCP_POI.TS/src/verifier/trustList.ts', 'export function applyTrustListSelection(', 'applyTrustListSelection in WWCP_POI.TS');

    const BASIS_LIST   = `${SPEC}, 8.8, 10.7 & 13.4; WWCP_POI3 TrustList.TryVerify; WWCP_POI.TS verifyTrustList`;
    const BASIS_REVIEW = `${SPEC}, 13.4 & 14.12; WWCP_POI3 TrustListReview; WWCP_POI.TS reviewTrustList & applyTrustListSelection`;

    // Deterministic keys for curators, RNOs, and independent witness organizations.
    const metroCurator = keyOf('Ed25519', seedOf('discovery-curator-metro'), { holder: 'EU-Metrology' });

    const napCurA = keyOf('Ed25519', seedOf('discovery-nap-alpha'),   { holder: 'NAP-Alpha' });
    const napCurB = keyOf('ES256',   seedOf('discovery-nap-beta'),    { holder: 'NAP-Beta' });
    const napCurC = keyOf('Ed25519', seedOf('discovery-nap-gamma'),   { holder: 'NAP-Gamma' });
    const napCurD = keyOf('Ed25519', seedOf('discovery-nap-unpinned'), { holder: 'NAP-Rotated' });

    const rnoDeA  = keyOf('Ed25519', seedOf('discovery-rno-de-a'));
    const rnoDeB  = keyOf('Ed25519', seedOf('discovery-rno-de-b'));
    const rnoDeC  = keyOf('Ed25519', seedOf('discovery-rno-de-c'));
    const rnoAtA  = keyOf('Ed25519', seedOf('discovery-rno-at-a'));
    const rnoDisjoint = keyOf('Ed25519', seedOf('discovery-rno-disjoint'));

    const witDe1Cp  = keyOf('Ed25519', seedOf('discovery-wit-de1-cp'));
    const witDe1Pub = keyOf('Ed25519', seedOf('discovery-wit-de1-pub'), { usages: [ 'witnessPublications' ] });
    const witDe2Cp  = keyOf('Ed25519', seedOf('discovery-wit-de2-cp'));
    const witDe2Pub = keyOf('ES256',   seedOf('discovery-wit-de2-pub'), { usages: [ 'witnessPublications' ] });
    const witDe2Rot = keyOf('Ed25519', seedOf('discovery-wit-de2-rot'), { usages: [ 'witnessPublications' ] });
    const witAt1Cp  = keyOf('Ed25519', seedOf('discovery-wit-at1-cp'));

    const T0        = '2026-10-17T12:00:00.000Z';
    const T0_EVAL   = '2026-10-17T12:30:00.000Z';
    const T0_EXP    = '2026-11-17T12:00:00.000Z';
    const T1        = '2026-10-18T12:00:00.000Z';
    const T1_EVAL   = '2026-10-18T12:30:00.000Z';
    const T1_EXP    = '2026-11-18T12:00:00.000Z';
    const WIT_START = '2026-01-01T00:00:00.000Z';
    const WIT_END   = '2027-01-01T00:00:00.000Z';

    // ---- Curators ---------------------------------------------------------------------------------------------------

    const metroAnchorJSON = {
        '@context': TRUST_LIST_CURATOR_ANCHOR_CONTEXT,
        issuerId:   'EU-METROLOGY',
        urls:       [ 'https://metrology.example.eu/poi/trustLists/EU-METROLOGY' ],
        holders:    [ [ metroCurator.id ] ],
        name:       { en: 'European Metrology Curator' },
    };
    const metroAnchorText = canonical(metroAnchorJSON);

    const napHolders     = [ [ napCurA.id ], [ napCurB.id ], [ napCurC.id ] ];
    const napAnchorJSON  = {
        '@context':   TRUST_LIST_CURATOR_ANCHOR_CONTEXT,
        issuerId:     'DE-NAP',
        urls:         [ 'https://backup.nap.example.de/poi/trustLists/DE-NAP', 'https://nap.example.de/poi/trustLists/DE-NAP' ],
        holders:      napHolders,
        minConsensus: 2,
        name:         { de: 'Nationaler Zugangspunkt Deutschland', en: 'German National Access Point' },
    };
    const napAnchorText = canonical(napAnchorJSON);

    const napLowQuorumAnchorJSON = {
        '@context':   TRUST_LIST_CURATOR_ANCHOR_CONTEXT,
        issuerId:     'DE-NAP',
        urls:         [ 'https://nap.example.de/poi/trustLists/DE-NAP' ],
        holders:      [ [ napCurA.id ], [ napCurB.id ] ],
        minConsensus: 1,
    };
    const napLowQuorumAnchorText = canonical(napLowQuorumAnchorJSON);

    // ---- Embedded Networks & Witnesses ------------------------------------------------------------------------------

    const rnAtEmbedded = {
        '@id': 'rn-at',
        urls:  [ 'https://hub.example.at/poi/RNs/rn-at' ],
        keys:  [ rnoAtA.id ],
        name:  { en: 'Austria Charging Hub' },
    };

    const rnDeEmbedded = {
        '@id':        'rn-de',
        urls:         [ 'https://hub.example.de/poi/RNs/rn-de' ],
        keys:         [ rnoDeA.id, rnoDeB.id ].sort(ordinal),
        minConsensus: 2,
        name:         { en: 'Germany Charging Hub' },
    };

    const witAt1Entry = {
        id:             'WITNESS-AT-1',
        organization:   'BEV Metrology Austria',
        networks:       [ 'rn-at' ],
        checkpointKeys: [ embeddedKey(witAt1Cp) ],
        notBefore:      WIT_START,
        notAfter:       WIT_END,
        journalURL:     'https://bev-witness.example.at/journal',
    };

    const witDe1Entry = {
        id:               'WITNESS-DE-1',
        organization:     'PTB Metrology Witness',
        name:             { en: 'PTB Transparency Witness 1' },
        networks:         [ 'rn-at', 'rn-de' ],
        checkpointKeys:   [ embeddedKey(witDe1Cp) ],
        publicationKeys:  [ embeddedKey(witDe1Pub) ],
        clockErrorMs:     500,
        notBefore:        WIT_START,
        notAfter:         WIT_END,
        journalURL:       'https://ptb-witness.example.de/journal',
        receiptEndpoints: [ 'https://ptb-witness.example.de/poi/receipts' ],
    };

    const witDe2Entry = {
        id:               'WITNESS-DE-2',
        organization:     'ADAC Consumer Witness',
        networks:         [ 'rn-de' ],
        checkpointKeys:   [ embeddedKey(witDe2Cp) ],
        publicationKeys:  [ embeddedKey(witDe2Pub) ],
        clockErrorMs:     1000,
        notBefore:        WIT_START,
        notAfter:         WIT_END,
        receiptEndpoints: [ 'https://adac-witness.example.de/poi/receipts' ],
    };

    // ---- 1. TrustList verification vectors --------------------------------------------------------------------------

    const metroContentV0 = {
        '@context': TRUST_LIST_CONTEXT,
        issuer: {
            id:           'EU-METROLOGY',
            name:         { en: 'European Metrology Curator' },
            url:          'https://metrology.example.eu/poi/trustLists/EU-METROLOGY',
            identityKeys: [ embeddedKey(metroCurator) ],
        },
        sequence:   0,
        signedAt:   T0,
        validUntil: T0_EXP,
        networks: [ {
            trustAnchor:   rnDeEmbedded,
            operatorId:    'DE*RNO',
            jurisdictions: [ 'DEU' ],
        } ],
        witnesses: [ witDe1Entry ],
    };
    const metroListV0 = signList(metroContentV0, [ metroCurator ]);

    const napIdentityKeys = [ napCurA, napCurB, napCurC, napCurD ]
        .sort((a, b) => ordinal(a.id, b.id))
        .map(embeddedKey);

    const napContentV0 = {
        '@context': TRUST_LIST_CONTEXT,
        issuer: {
            id:           'DE-NAP',
            name:         { en: 'German National Access Point' },
            url:          'https://nap.example.de/poi/trustLists/DE-NAP',
            minConsensus: 2,
            identityKeys: napIdentityKeys,
        },
        sequence:   0,
        signedAt:   T0,
        validUntil: T0_EXP,
        networks: [
            {
                trustAnchor:   rnAtEmbedded,
                operatorId:    'AT*RNO',
                jurisdictions: [ 'AUT' ],
            },
            {
                trustAnchor:   rnDeEmbedded,
                operatorId:    'DE*RNO',
                jurisdictions: [ 'AUT', 'DEU' ],
            },
        ],
        witnesses: [ witAt1Entry, witDe1Entry ],
    };
    // Signed by pinned holders 0 (napCurA, Ed25519) + 1 (napCurB, ES256) + unpinned rotated key napCurD (passed over).
    const napListV0 = signList(napContentV0, [ napCurA, napCurB, napCurD ]);

    const napContentV1 = {
        ...napContentV0,
        sequence:   1,
        previous:   napListV0.digest,
        signedAt:   T1,
        validUntil: T1_EXP,
        witnesses:  [ witAt1Entry, witDe1Entry, witDe2Entry ].sort((a, b) => ordinal(a.id, b.id)),
    };
    const napListV1 = signList(napContentV1, [ napCurB, napCurC ]);

    const napPreviousState = {
        issuerId: 'DE-NAP',
        sequence: 0,
        digest:   napListV0.digest,
        signedAt: T0,
    };

    const raisedQuorumContent = {
        '@context': TRUST_LIST_CONTEXT,
        issuer: {
            id:           'DE-NAP',
            minConsensus: 2,
            identityKeys: [ napCurA, napCurB ].sort((a, b) => ordinal(a.id, b.id)).map(embeddedKey),
        },
        sequence:   0,
        signedAt:   T0,
        validUntil: T0_EXP,
        networks:   [ { trustAnchor: rnDeEmbedded } ],
    };
    const raisedQuorumList = signList(raisedQuorumContent, [ napCurA, napCurB ]);

    const witnessesOnlyContent = {
        '@context': TRUST_LIST_CONTEXT,
        issuer: {
            id:           'EU-METROLOGY',
            identityKeys: [ embeddedKey(metroCurator) ],
        },
        sequence:   0,
        signedAt:   T0,
        validUntil: T0_EXP,
        witnesses:  [ witAt1Entry ],
    };
    const witnessesOnlyList = signList(witnessesOnlyContent, [ metroCurator ]);

    const metroControl = {
        curator:   metroAnchorText,
        trustList: metroListV0.text,
        at:        T0_EVAL,
    };
    const napV0Control = {
        curator:   napAnchorText,
        trustList: napListV0.text,
        at:        T0_EVAL,
    };
    const napV1Control = {
        curator:   napAnchorText,
        trustList: napListV1.text,
        at:        T1_EVAL,
        previous:  napPreviousState,
    };

    // Negative list payloads
    const oneSigNapList = signList(napContentV0, [ napCurA, napCurD ]); // only 1 pinned holder (napCurD is unpinned!)

    const regrouppedKeys = [
        { ...embeddedKey(napCurA), holder: 'Merged-Authority' },
        { ...embeddedKey(napCurB), holder: 'Merged-Authority' },
        embeddedKey(napCurC),
    ].sort((a, b) => ordinal(a['@id'], b['@id']));
    const regroupedList = signList({
        ...napContentV0,
        issuer: { ...napContentV0.issuer, identityKeys: regrouppedKeys },
    }, [ napCurA, napCurB ]);

    const tamperedSigBytes = Buffer.from(metroListV0.json.signatures[0].value, 'base64');
    tamperedSigBytes[0] ^= 0xff;
    const tamperedMetroText = canonical({
        ...metroListV0.json,
        signatures: [ {
            ...metroListV0.json.signatures[0],
            value: tamperedSigBytes.toString('base64'),
        } ],
    });

    const seqGapList = signList({
        ...napContentV1,
        sequence: 2,
    }, [ napCurA, napCurB ]);

    const wrongPrevList = signList({
        ...napContentV1,
        previous: 'f'.repeat(64),
    }, [ napCurA, napCurB ]);

    const rollbackSignedAtList = signList({
        ...napContentV1,
        signedAt: '2026-10-17T11:00:00.000Z',
    }, [ napCurA, napCurB ]);

    const sybilSharedKeyList = signList({
        ...napContentV0,
        witnesses: [
            witAt1Entry,
            {
                ...witDe1Entry,
                checkpointKeys: [ embeddedKey(witAt1Cp) ], // collides with BEV Metrology Austria's key!
            },
        ],
    }, [ napCurA, napCurB ]);

    const rnoWitnessCollisionList = signList({
        ...metroContentV0,
        witnesses: [ {
            ...witDe1Entry,
            checkpointKeys: [ embeddedKey(rnoDeA) ], // collides with rn-de RNO identity key!
        } ],
    }, [ metroCurator ]);

    const httpEndpointList = signList({
        ...metroContentV0,
        witnesses: [ {
            ...witDe1Entry,
            journalURL: 'http://ptb-witness.example.de/journal',
        } ],
    }, [ metroCurator ]);

    const localhostEndpointList = signList({
        ...metroContentV0,
        networks: [ {
            trustAnchor: {
                ...rnDeEmbedded,
                urls: [ 'https://localhost/poi/RNs/rn-de' ],
            },
        } ],
    }, [ metroCurator ]);

    const embeddedContextList = signList({
        ...metroContentV0,
        networks: [ {
            trustAnchor: {
                '@context': TRUST_ANCHOR_CONTEXT,
                ...rnDeEmbedded,
            },
        } ],
    }, [ metroCurator ]);

    const missingClockErrorList = signList({
        ...metroContentV0,
        witnesses: [ without(witDe1Entry, 'clockErrorMs') ],
    }, [ metroCurator ]);

    const unsortedNetworksText = JSON.stringify({
        '@context': TRUST_LIST_CONTEXT,
        issuer:     napContentV0.issuer,
        sequence:   0,
        signedAt:   T0,
        validUntil: T0_EXP,
        networks: [
            napContentV0.networks[1], // rn-de before rn-at!
            napContentV0.networks[0],
        ],
        signatures: napListV0.json.signatures,
    });

    const curatorKeyWithUsages = keyOf('Ed25519', seedOf('discovery-curator-bad-usage'), {
        holder: 'EU-Metrology',
        usages: [ 'party' ],
    });
    const curatorUsagesAnchor = canonical({
        '@context': TRUST_LIST_CURATOR_ANCHOR_CONTEXT,
        issuerId:   'EU-METROLOGY',
        holders:    [ [ curatorKeyWithUsages.id ] ],
    });
    const curatorUsagesList = signList({
        ...metroContentV0,
        issuer: {
            id:           'EU-METROLOGY',
            identityKeys: [ embeddedKey(curatorKeyWithUsages) ],
        },
    }, [ curatorKeyWithUsages ]);

    const trustLists = [
        {
            id:          'trustlist-accept-1of1-ed25519',
            description: 'Accepts a 1-of-1 Ed25519 curator discovery list (sequence 0) carrying one roaming network and one checkpoint + price-publication witness.',
            basis:       BASIS_LIST,
            expected:    'accepted',
            ...metroControl,
            result: {
                issuerId:              'EU-METROLOGY',
                sequence:              0,
                listDigest:            metroListV0.digest,
                curatorFingerprint:    curatorFingerprintOf(metroAnchorJSON),
                requiredConsensus:     1,
                signedByHolderIndices: [ 0 ],
                networkIds:            [ 'rn-de' ],
                networkPolicyIds:      { 'rn-de': policyIdOf(rnDeEmbedded) },
                witnessIds:            [ 'WITNESS-DE-1' ],
                witnessFingerprints:   { 'WITNESS-DE-1': witnessFingerprintOf(witDe1Entry) },
            },
        },
        {
            id:          'trustlist-accept-2of3-mixed-ed25519-es256',
            description: 'Accepts a 2-of-3 curator quorum (Ed25519 + ES256) while passing over an unpinned rotated curator signature without counting it toward quorum.',
            basis:       BASIS_LIST,
            expected:    'accepted',
            ...napV0Control,
            result: {
                issuerId:              'DE-NAP',
                sequence:              0,
                listDigest:            napListV0.digest,
                curatorFingerprint:    curatorFingerprintOf(napAnchorJSON),
                requiredConsensus:     2,
                signedByHolderIndices: [ 0, 1 ],
                networkIds:            [ 'rn-at', 'rn-de' ],
                networkPolicyIds: {
                    'rn-at': policyIdOf(rnAtEmbedded),
                    'rn-de': policyIdOf(rnDeEmbedded),
                },
                witnessIds:          [ 'WITNESS-AT-1', 'WITNESS-DE-1' ],
                witnessFingerprints: {
                    'WITNESS-AT-1': witnessFingerprintOf(witAt1Entry),
                    'WITNESS-DE-1': witnessFingerprintOf(witDe1Entry),
                },
            },
        },
        {
            id:          'trustlist-accept-sequence-1-succession',
            description: 'Accepts sequence 1 signed by holders 1 and 2 when chained to the verified sequence 0 digest and monotonic signedAt.',
            basis:       BASIS_LIST,
            expected:    'accepted',
            ...napV1Control,
            result: {
                issuerId:              'DE-NAP',
                sequence:              1,
                listDigest:            napListV1.digest,
                curatorFingerprint:    curatorFingerprintOf(napAnchorJSON),
                requiredConsensus:     2,
                signedByHolderIndices: [ 1, 2 ],
                networkIds:            [ 'rn-at', 'rn-de' ],
                networkPolicyIds: {
                    'rn-at': policyIdOf(rnAtEmbedded),
                    'rn-de': policyIdOf(rnDeEmbedded),
                },
                witnessIds:          [ 'WITNESS-AT-1', 'WITNESS-DE-1', 'WITNESS-DE-2' ],
                witnessFingerprints: {
                    'WITNESS-AT-1': witnessFingerprintOf(witAt1Entry),
                    'WITNESS-DE-1': witnessFingerprintOf(witDe1Entry),
                    'WITNESS-DE-2': witnessFingerprintOf(witDe2Entry),
                },
            },
        },
        {
            id:          'trustlist-accept-raised-issuer-quorum',
            description: 'Enforces max(curator.minConsensus, issuer.minConsensus) = 2 when the list issuer raises minConsensus above a 1-of-2 pinned anchor.',
            basis:       BASIS_LIST,
            expected:    'accepted',
            curator:     napLowQuorumAnchorText,
            trustList:   raisedQuorumList.text,
            at:          T0_EVAL,
            result: {
                issuerId:              'DE-NAP',
                sequence:              0,
                listDigest:            raisedQuorumList.digest,
                curatorFingerprint:    curatorFingerprintOf(napLowQuorumAnchorJSON),
                requiredConsensus:     2,
                signedByHolderIndices: [ 0, 1 ],
                networkIds:            [ 'rn-de' ],
                networkPolicyIds:      { 'rn-de': policyIdOf(rnDeEmbedded) },
                witnessIds:            [],
                witnessFingerprints:   {},
            },
        },
        {
            id:          'trustlist-accept-witnesses-only-checkpoint',
            description: 'Accepts a witness-only discovery list (networks omitted) carrying a checkpoint-only witness without clockErrorMs.',
            basis:       BASIS_LIST,
            expected:    'accepted',
            curator:     metroAnchorText,
            trustList:   witnessesOnlyList.text,
            at:          T0_EVAL,
            result: {
                issuerId:              'EU-METROLOGY',
                sequence:              0,
                listDigest:            witnessesOnlyList.digest,
                curatorFingerprint:    curatorFingerprintOf(metroAnchorJSON),
                requiredConsensus:     1,
                signedByHolderIndices: [ 0 ],
                networkIds:            [],
                networkPolicyIds:      {},
                witnessIds:            [ 'WITNESS-AT-1' ],
                witnessFingerprints:   { 'WITNESS-AT-1': witnessFingerprintOf(witAt1Entry) },
            },
        },
        {
            id:          'trustlist-refuse-insufficient-quorum',
            description: 'Refuses a 2-of-3 curator discovery list signed by only 1 pinned curator holder (even when accompanied by an unpinned signature).',
            basis:       BASIS_LIST,
            expected:    'refused',
            reason:      'Trust list is signed by 1 trusted curator holder(s), requiring 2!',
            curator:     napAnchorText,
            trustList:   oneSigNapList.text,
            at:          T0_EVAL,
            control:     napV0Control,
        },
        {
            id:          'trustlist-refuse-issuer-mismatch',
            description: 'Refuses a validly signed discovery list whose issuer.id does not match the locally pinned curator issuerId.',
            basis:       BASIS_LIST,
            expected:    'refused',
            reason:      "Trust list issuer 'EU-METROLOGY' does not match pinned curator 'DE-NAP'!",
            curator:     napAnchorText,
            trustList:   metroListV0.text,
            at:          T0_EVAL,
            control:     metroControl,
        },
        {
            id:          'trustlist-refuse-holder-regrouping',
            description: 'Refuses a discovery list that merges two distinct pinned curator holders under one declared holder name.',
            basis:       BASIS_LIST,
            expected:    'refused',
            reason:      're-groups pinned curator holders',
            curator:     napAnchorText,
            trustList:   regroupedList.text,
            at:          T0_EVAL,
            control:     napV0Control,
        },
        {
            id:          'trustlist-refuse-tampered-signature',
            description: 'Refuses a discovery list when a curator signature is cryptographically invalid.',
            basis:       BASIS_LIST,
            expected:    'refused',
            reason:      'Invalid signature on trust list!',
            curator:     metroAnchorText,
            trustList:   tamperedMetroText,
            at:          T0_EVAL,
            control:     metroControl,
        },
        {
            id:          'trustlist-refuse-expired-at-evaluation',
            description: 'Refuses a discovery list evaluated after its validUntil timestamp.',
            basis:       BASIS_LIST,
            expected:    'refused',
            reason:      'not valid at the evaluation timestamp',
            curator:     metroAnchorText,
            trustList:   metroListV0.text,
            at:          '2026-12-01T00:00:00.000Z',
            control:     metroControl,
        },
        {
            id:          'trustlist-refuse-sequence-gap',
            description: 'Refuses a discovery list that skips from previous sequence 0 directly to sequence 2.',
            basis:       BASIS_LIST,
            expected:    'refused',
            reason:      'does not follow the previous sequence and digest',
            curator:     napAnchorText,
            trustList:   seqGapList.text,
            at:          T1_EVAL,
            previous:    napPreviousState,
            control:     napV1Control,
        },
        {
            id:          'trustlist-refuse-wrong-previous-digest',
            description: 'Refuses sequence 1 when its previous digest does not match the verified sequence 0 digest.',
            basis:       BASIS_LIST,
            expected:    'refused',
            reason:      'does not follow the previous sequence and digest',
            curator:     napAnchorText,
            trustList:   wrongPrevList.text,
            at:          T1_EVAL,
            previous:    napPreviousState,
            control:     napV1Control,
        },
        {
            id:          'trustlist-refuse-rollback-signed-at',
            description: 'Refuses sequence 1 when its signedAt precedes the verified sequence 0 signedAt.',
            basis:       BASIS_LIST,
            expected:    'refused',
            reason:      'precedes the previous trust list',
            curator:     napAnchorText,
            trustList:   rollbackSignedAtList.text,
            at:          T0_EVAL,
            previous:    napPreviousState,
            control:     napV1Control,
        },
        {
            id:          'trustlist-refuse-sybil-shared-witness-key',
            description: 'Refuses a discovery list in which two witnesses claiming distinct organizations share a public key thumbprint (anti-Sybil).',
            basis:       BASIS_LIST,
            expected:    'refused',
            reason:      'The same witness key cannot represent different organizations',
            curator:     napAnchorText,
            trustList:   sybilSharedKeyList.text,
            at:          T0_EVAL,
            control:     napV0Control,
        },
        {
            id:          'trustlist-refuse-rno-witness-key-collision',
            description: 'Refuses a discovery list in which a witness key thumbprint matches a roaming network operator identity key thumbprint.',
            basis:       BASIS_LIST,
            expected:    'refused',
            reason:      'conflicts with a roaming network operator identity key',
            curator:     metroAnchorText,
            trustList:   rnoWitnessCollisionList.text,
            at:          T0_EVAL,
            control:     metroControl,
        },
        {
            id:          'trustlist-refuse-http-endpoint',
            description: 'Refuses a discovery list naming an unencrypted http:// witness journal URL.',
            basis:       BASIS_LIST,
            expected:    'refused',
            reason:      'Public HTTPS URL required!',
            curator:     metroAnchorText,
            trustList:   httpEndpointList.text,
            at:          T0_EVAL,
            control:     metroControl,
        },
        {
            id:          'trustlist-refuse-localhost-endpoint',
            description: 'Refuses a discovery list naming a loopback https://localhost roaming-network URL.',
            basis:       BASIS_LIST,
            expected:    'refused',
            reason:      'Public HTTPS URL required!',
            curator:     metroAnchorText,
            trustList:   localhostEndpointList.text,
            at:          T0_EVAL,
            control:     metroControl,
        },
        {
            id:          'trustlist-refuse-embedded-context',
            description: 'Refuses a discovery list whose embedded trustAnchor carries its own @context.',
            basis:       BASIS_LIST,
            expected:    'refused',
            reason:      "An embedded trust anchor must not carry '@context'",
            curator:     metroAnchorText,
            trustList:   embeddedContextList.text,
            at:          T0_EVAL,
            control:     metroControl,
        },
        {
            id:          'trustlist-refuse-missing-clock-error',
            description: 'Refuses a witness declaring publicationKeys without a bounded clockErrorMs.',
            basis:       BASIS_LIST,
            expected:    'refused',
            reason:      'Witness clockErrorMs is required when publicationKeys are declared',
            curator:     metroAnchorText,
            trustList:   missingClockErrorList.text,
            at:          T0_EVAL,
            control:     metroControl,
        },
        {
            id:          'trustlist-refuse-unsorted-networks',
            description: 'Refuses a discovery list whose networks array is not sorted in strict ordinal order of roamingNetworkId.',
            basis:       BASIS_LIST,
            expected:    'refused',
            reason:      'Trust list networks must be strictly ordered by @id',
            curator:     napAnchorText,
            trustList:   unsortedNetworksText,
            at:          T0_EVAL,
            control:     napV0Control,
        },
        {
            id:          'trustlist-refuse-curator-key-with-usages',
            description: 'Refuses a discovery list whose curator identity key carries signing-key usages.',
            basis:       BASIS_LIST,
            expected:    'refused',
            reason:      'Curator identity keys must not declare usages',
            curator:     curatorUsagesAnchor,
            trustList:   curatorUsagesList.text,
            at:          T0_EVAL,
            control:     metroControl,
        },
    ];

    // ---- 2. Review-before-trust & selection materialization vectors -------------------------------------------------

    // Review list: napListV1 has networks [rn-at (1-of-1), rn-de (2-of-2)] and witnesses [WITNESS-AT-1, WITNESS-DE-1, WITNESS-DE-2].
    const rnAtFullAnchor = canonical({
        '@context': TRUST_ANCHOR_CONTEXT,
        ...rnAtEmbedded,
    });
    const rnDeFullAnchor = canonical({
        '@context': TRUST_ANCHOR_CONTEXT,
        ...rnDeEmbedded,
    });
    // Local anchor with 2-of-2 where candidate rn-de is 2-of-2 + overlapping keys -> candidate is "updated" (not downgrade!)
    const rnDePrev1of2Anchor = canonical({
        '@context':   TRUST_ANCHOR_CONTEXT,
        '@id':        'rn-de',
        urls:         [ 'https://hub.example.de/poi/RNs/rn-de' ],
        keys:         [ rnoDeA.id, rnoDeC.id ].sort(ordinal),
        minConsensus: 2,
    });
    // Local anchor with 3-of-3 where candidate rn-de lowers minConsensus to 2 -> "quorum-downgrade-warning"!
    const rnDeHigherQuorumLocal = canonical({
        '@context':   TRUST_ANCHOR_CONTEXT,
        '@id':        'rn-de',
        urls:         [ 'https://hub.example.de/poi/RNs/rn-de' ],
        keys:         [ rnoDeA.id, rnoDeB.id, rnoDeC.id ].sort(ordinal),
        minConsensus: 3,
    });
    // Local anchor with completely disjoint holder keys -> "quorum-downgrade-warning"!
    const rnDeDisjointLocal = canonical({
        '@context': TRUST_ANCHOR_CONTEXT,
        '@id':      'rn-de',
        urls:       [ 'https://hub.example.de/poi/RNs/rn-de' ],
        keys:       [ rnoDisjoint.id ],
    });

    const baseReviewControl = {
        curator:   napAnchorText,
        trustList: napListV1.text,
        at:        T1_EVAL,
    };

    const reviews = [
        {
            id:          'review-default-empty-selection-imports-nothing',
            description: 'Reviewing a verified discovery list with an empty selection classifies all entries as new and imports zero anchors or witnesses.',
            basis:       BASIS_REVIEW,
            expected:    'accepted',
            ...baseReviewControl,
            selection:   {},
            result: {
                listDigest:               napListV1.digest,
                curatorFingerprint:       curatorFingerprintOf(napAnchorJSON),
                networkDiffs:             { 'rn-at': 'new', 'rn-de': 'new' },
                witnessDiffs:             { 'WITNESS-AT-1': 'new', 'WITNESS-DE-1': 'new', 'WITNESS-DE-2': 'new' },
                importedNetworkIds:       [],
                importedWitnessIds:       [],
                checkpointWitnessCountRnDe: 0,
            },
        },
        {
            id:          'review-selective-import-materializes-anchor-and-policies',
            description: 'Explicitly selecting rn-de and its two German witnesses materializes only rn-de, its 2 checkpoint witnesses, and a 2-organization publication policy.',
            basis:       BASIS_REVIEW,
            expected:    'accepted',
            ...baseReviewControl,
            selection: {
                approvedNetworkIds: [ 'rn-de' ],
                approvedWitnessIds: [ 'WITNESS-DE-1', 'WITNESS-DE-2' ],
            },
            result: {
                listDigest:                 napListV1.digest,
                curatorFingerprint:         curatorFingerprintOf(napAnchorJSON),
                networkDiffs:               { 'rn-at': 'new', 'rn-de': 'new' },
                witnessDiffs:               { 'WITNESS-AT-1': 'new', 'WITNESS-DE-1': 'new', 'WITNESS-DE-2': 'new' },
                importedNetworkIds:         [ 'rn-de' ],
                importedWitnessIds:         [ 'WITNESS-DE-1', 'WITNESS-DE-2' ],
                checkpointWitnessCountRnDe: 2,
                publicationPolicyRnDe: {
                    requiredOrganizations: 2,
                    witnessIds:            [ 'WITNESS-DE-1', 'WITNESS-DE-2' ],
                },
            },
        },
        {
            id:          'review-diff-unchanged-and-updated',
            description: 'Classifies matching local policyId/witnessFingerprint as unchanged and overlapping key rotations as updated.',
            basis:       BASIS_REVIEW,
            expected:    'accepted',
            ...baseReviewControl,
            localAnchors: [ rnAtFullAnchor, rnDePrev1of2Anchor ],
            localWitnesses: [
                {
                    id:           'WITNESS-DE-1',
                    organization: 'PTB Metrology Witness',
                    keyIds:       [ witDe1Cp.id, witDe1Pub.id ].sort(ordinal),
                    fingerprint:  witnessFingerprintOf(witDe1Entry),
                },
                {
                    id:           'WITNESS-DE-2',
                    organization: 'ADAC Consumer Witness',
                    keyIds:       [ witDe2Cp.id, witDe2Rot.id ].sort(ordinal),
                },
            ],
            selection: {
                approvedNetworkIds: [ 'rn-de' ],
                approvedWitnessIds: [ 'WITNESS-DE-2' ],
            },
            result: {
                listDigest:                 napListV1.digest,
                curatorFingerprint:         curatorFingerprintOf(napAnchorJSON),
                networkDiffs:               { 'rn-at': 'unchanged', 'rn-de': 'updated' },
                witnessDiffs:               { 'WITNESS-AT-1': 'new', 'WITNESS-DE-1': 'unchanged', 'WITNESS-DE-2': 'updated' },
                importedNetworkIds:         [ 'rn-de' ],
                importedWitnessIds:         [ 'WITNESS-DE-2' ],
                checkpointWitnessCountRnDe: 1,
            },
        },
        {
            id:          'review-quorum-downgrade-warning-explicit-override',
            description: 'Flags a candidate network lowering minConsensus below local trust as quorum-downgrade-warning and allows import only when allowWarnings is true.',
            basis:       BASIS_REVIEW,
            expected:    'accepted',
            ...baseReviewControl,
            localAnchors: [ rnDeHigherQuorumLocal ],
            selection: {
                approvedNetworkIds: [ 'rn-de' ],
                allowWarnings:      true,
            },
            result: {
                listDigest:                 napListV1.digest,
                curatorFingerprint:         curatorFingerprintOf(napAnchorJSON),
                networkDiffs:               { 'rn-at': 'new', 'rn-de': 'quorum-downgrade-warning' },
                witnessDiffs:               { 'WITNESS-AT-1': 'new', 'WITNESS-DE-1': 'new', 'WITNESS-DE-2': 'new' },
                importedNetworkIds:         [ 'rn-de' ],
                importedWitnessIds:         [],
                checkpointWitnessCountRnDe: 0,
            },
        },
        {
            id:          'review-disjoint-holders-warning-explicit-override',
            description: 'Flags a candidate network with zero identity-key overlap against local trust as quorum-downgrade-warning and allows explicit override.',
            basis:       BASIS_REVIEW,
            expected:    'accepted',
            ...baseReviewControl,
            localAnchors: [ rnDeDisjointLocal ],
            selection: {
                approvedNetworkIds: [ 'rn-de' ],
                allowWarnings:      true,
            },
            result: {
                listDigest:                 napListV1.digest,
                curatorFingerprint:         curatorFingerprintOf(napAnchorJSON),
                networkDiffs:               { 'rn-at': 'new', 'rn-de': 'quorum-downgrade-warning' },
                witnessDiffs:               { 'WITNESS-AT-1': 'new', 'WITNESS-DE-1': 'new', 'WITNESS-DE-2': 'new' },
                importedNetworkIds:         [ 'rn-de' ],
                importedWitnessIds:         [],
                checkpointWitnessCountRnDe: 0,
            },
        },
        {
            id:          'review-organization-conflict-same-id-explicit-override',
            description: 'Flags a witness whose organization changed relative to local trust as organization-conflict-warning and allows explicit override.',
            basis:       BASIS_REVIEW,
            expected:    'accepted',
            ...baseReviewControl,
            localWitnesses: [ {
                id:           'WITNESS-DE-1',
                organization: 'Different Organization GmbH',
                keyIds:       [ witDe1Cp.id ],
            } ],
            selection: {
                approvedWitnessIds: [ 'WITNESS-DE-1' ],
                allowWarnings:      true,
            },
            result: {
                listDigest:                 napListV1.digest,
                curatorFingerprint:         curatorFingerprintOf(napAnchorJSON),
                networkDiffs:               { 'rn-at': 'new', 'rn-de': 'new' },
                witnessDiffs:               { 'WITNESS-AT-1': 'new', 'WITNESS-DE-1': 'organization-conflict-warning', 'WITNESS-DE-2': 'new' },
                importedNetworkIds:         [],
                importedWitnessIds:         [ 'WITNESS-DE-1' ],
                checkpointWitnessCountRnDe: 1,
            },
        },
        {
            id:          'review-organization-conflict-shared-key-explicit-override',
            description: 'Flags a witness sharing a public key thumbprint with a different locally trusted witness organization as organization-conflict-warning.',
            basis:       BASIS_REVIEW,
            expected:    'accepted',
            ...baseReviewControl,
            localWitnesses: [ {
                id:           'LOCAL-WITNESS-99',
                organization: 'Separate Local Auditor',
                keyIds:       [ witDe1Pub.id ],
            } ],
            selection: {
                approvedWitnessIds: [ 'WITNESS-DE-1' ],
                allowWarnings:      true,
            },
            result: {
                listDigest:                 napListV1.digest,
                curatorFingerprint:         curatorFingerprintOf(napAnchorJSON),
                networkDiffs:               { 'rn-at': 'new', 'rn-de': 'new' },
                witnessDiffs:               { 'WITNESS-AT-1': 'new', 'WITNESS-DE-1': 'organization-conflict-warning', 'WITNESS-DE-2': 'new' },
                importedNetworkIds:         [],
                importedWitnessIds:         [ 'WITNESS-DE-1' ],
                checkpointWitnessCountRnDe: 1,
            },
        },
        {
            id:           'review-refuse-quorum-downgrade-without-allow-warnings',
            description:  'Refuses to materialize a network with quorum-downgrade-warning unless allowWarnings is explicitly true.',
            basis:        BASIS_REVIEW,
            expected:     'refused',
            reason:       'Refusing to import network with quorum-downgrade-warning without allowWarnings!',
            ...baseReviewControl,
            localAnchors: [ rnDeHigherQuorumLocal ],
            selection: {
                approvedNetworkIds: [ 'rn-de' ],
            },
            control: {
                ...baseReviewControl,
                localAnchors: [ rnDeHigherQuorumLocal ],
                selection: {
                    approvedNetworkIds: [ 'rn-de' ],
                    allowWarnings:      true,
                },
            },
        },
        {
            id:          'review-refuse-org-conflict-without-allow-warnings',
            description: 'Refuses to materialize a witness with organization-conflict-warning unless allowWarnings is explicitly true.',
            basis:       BASIS_REVIEW,
            expected:    'refused',
            reason:      'Refusing to import witness with organization-conflict-warning without allowWarnings!',
            ...baseReviewControl,
            localWitnesses: [ {
                id:           'LOCAL-WITNESS-99',
                organization: 'Separate Local Auditor',
                keyIds:       [ witDe1Pub.id ],
            } ],
            selection: {
                approvedWitnessIds: [ 'WITNESS-DE-1' ],
            },
            control: {
                ...baseReviewControl,
                localWitnesses: [ {
                    id:           'LOCAL-WITNESS-99',
                    organization: 'Separate Local Auditor',
                    keyIds:       [ witDe1Pub.id ],
                } ],
                selection: {
                    approvedWitnessIds: [ 'WITNESS-DE-1' ],
                    allowWarnings:      true,
                },
            },
        },
        {
            id:          'review-refuse-unknown-network-selection',
            description: 'Refuses selection naming a roamingNetworkId not present in the reviewed discovery list.',
            basis:       BASIS_REVIEW,
            expected:    'refused',
            reason:      'Unknown or duplicate approved network id',
            ...baseReviewControl,
            selection: {
                approvedNetworkIds: [ 'rn-nonexistent' ],
            },
            control: {
                ...baseReviewControl,
                selection: {
                    approvedNetworkIds: [ 'rn-de' ],
                },
            },
        },
        {
            id:          'review-refuse-unknown-witness-selection',
            description: 'Refuses selection naming a witness id not present in the reviewed discovery list.',
            basis:       BASIS_REVIEW,
            expected:    'refused',
            reason:      'Unknown or duplicate approved witness id',
            ...baseReviewControl,
            selection: {
                approvedWitnessIds: [ 'WITNESS-NONEXISTENT' ],
            },
            control: {
                ...baseReviewControl,
                selection: {
                    approvedWitnessIds: [ 'WITNESS-DE-1' ],
                },
            },
        },
    ];

    void rnDeFullAnchor;

    // Each trust list verified a second time, of the texts of its vector alone; the list of each review as well.
    checkAgainstControl('the trust list', trustLists, trustListControl);
    checkReviewLists(reviews);

    return vectorFile(
        `${SPEC}, sections 8.8, 10.7, 13.4 and 14.12`,
        'Curator-signed roaming-network trust-anchor and witness discovery lists (trustList/v1, trustListCuratorAnchor/v1), M-of-N curator quorum verification, sequence anti-rollback, anti-Sybil independence checks, and review-before-trust selection materialization.',
        {
            trustLists: ids(trustLists, 'poi-discovery.json/trustLists'),
            reviews:    ids(reviews,    'poi-discovery.json/reviews'),
        }
    );

}
