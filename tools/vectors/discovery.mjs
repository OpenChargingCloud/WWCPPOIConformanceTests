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

import { CSHARP, SPEC, TYPESCRIPT, deviation, fail, without } from '../lib/config.mjs';
import { sha256, utf8 } from '../lib/crypto.mjs';
import { canonical, parseRaw } from '../lib/encoding.mjs';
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
const PUBLIC_KEY_CONTEXT                = 'https://open.charging.cloud/contexts/wwcp/roamingNetwork/publicKey/v1';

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

    // What 13.4 has a curator anchor and a trust list hold, one rule after the other: the anchor of the 1-of-1 curator or its
    // list changed in one place, the list signed again as changed, so that nothing but the change is wrong with it.

    const S = (text, what) => quoted(SPEC, text, what);

    const CURATOR_RULES = `${SPEC}, 13.4, "Curator anchor"; WWCP_POI3 TrustListCuratorAnchor.TryParse; WWCP_POI.TS TrustListCuratorAnchor.parse`;
    const LIST_RULES    = `${SPEC}, 13.4, "Representation"; WWCP_POI3 TrustList.TryParse; WWCP_POI.TS TrustList.parse`;

    S('`holders` holds `1..32` holder entries of `1..8` distinct 64-digit lowercase hexadecimal identity-key `@id`s (no `@id`\n  twice across holders)', 'the holders of a curator anchor');
    S('- A reader MUST refuse any unknown property at the top level', 'that unknown properties are refused');
    S('(an empty array on\n  either property is refused)', 'that no networks and no witnesses are given as empty arrays');
    S('`signatures` holds `1..32` signatures with distinct `keyId`s', 'the signatures of a trust list');
    S('that key MUST be\n    valid at `list.signedAt`', 'that a curator key is valid at signedAt');

    const refusedFor = (reason) => typeof reason === 'string' ? { reason } : { reasons: { [CSHARP]: reason.csharp, [TYPESCRIPT]: reason.typescript } };

    const deviating = (deviates) => deviates === undefined ? {} : deviation(deviates);

    const curatorRefused = (id, description, change, reason, deviates) =>
        trustLists.push({ id: `trustlist-refuse-curator-${id}`, description: `Refuses a curator anchor ${description}`, basis: CURATOR_RULES, expected: 'refused', ...refusedFor(reason),
                          ...metroControl, curator: canonical(change(JSON.parse(metroAnchorText))), control: metroControl, ...deviating(deviates) });

    /** The list of the 1-of-1 curator changed and signed again; `signatures`, the signatures changed once signed. */
    const listRefused = (id, description, change, reason, { signatures = (given) => given, basis = LIST_RULES, deviates, ...more } = {}) => {
        const { json } = signList(change(JSON.parse(canonical(metroContentV0))), [ metroCurator ]);
        const given    = signatures(json.signatures);
        const text     = canonical({ ...without(json, 'signatures'), ...(given === undefined ? {} : { signatures: given }) });
        if (text === metroListV0.text)
            fail(`trustlist-refuse-${id}: the list is not changed`);
        trustLists.push({ id: `trustlist-refuse-${id}`, description: `Refuses a discovery list ${description}`, basis, expected: 'refused', ...refusedFor(reason),
                          ...metroControl, ...more, trustList: text, control: metroControl, ...deviating(deviates) });
    };
    const issuerRefused  = (id, description, change, reason, more) => listRefused(`issuer-${id}`,  description, list => ({ ...list, issuer:    change(list.issuer) }), reason, more);
    const networkRefused = (id, description, change, reason, more) => listRefused(`network-${id}`, description, list => ({ ...list, networks:  [ change(list.networks[0]) ] }), reason, more);
    const anchorRefused  = (id, description, change, reason, more) => networkRefused(`anchor-${id}`, description, entry => ({ ...entry, trustAnchor: change(entry.trustAnchor) }), reason, more);
    const witnessRefused = (id, description, change, reason, more) => listRefused(`witness-${id}`, description, list => ({ ...list, witnesses: [ change(list.witnesses[0]) ] }), reason, more);
    const signsRefused   = (id, description, change, reason, more = {}) => listRefused(`signature-${id}`, description, list => list, reason, { signatures: change, ...more });

    const numbered   = (count, of) => Array.from({ length: count }, (_, index) => of(String(index).padStart(3, '0')));
    const someId     = (name) => sha256(utf8(`trustlist ${name}`));
    const someKeys   = (count, more) => numbered(count, name => embeddedKey(keyOf('Ed25519', seedOf(`discovery-key-${name}`), more))).sort((a, b) => ordinal(a['@id'], b['@id']));
    const TOO_LONG   = (max) => 'x'.repeat(max + 1);
    const NAME       = 'Invalid localized name!';
    const NOT_PUBLIC = 'Public HTTPS URL required!';
    const mustNotName = (what) => `${what} must not name the property 'comment'!`;

    // ---- The curator anchor
    curatorRefused('property-unknown',       "naming a property 'comment', which no curator anchor has.",                 anchor => ({ ...anchor, comment: 'more' }),                                  mustNotName('A curator anchor'));
    curatorRefused('context-other',          'of another JSON-LD context, the one of a trust list.',                      anchor => ({ ...anchor, '@context': TRUST_LIST_CONTEXT }),                   `The JSON-LD context of a curator anchor must be '${TRUST_LIST_CURATOR_ANCHOR_CONTEXT}'!`);
    curatorRefused('issuer-missing',         'without the issuerId of its curator.',                                      anchor => without(anchor, 'issuerId'),                                       'Invalid curator issuerId!');
    curatorRefused('issuer-empty',           'whose issuerId is an empty text.',                                          anchor => ({ ...anchor, issuerId: '' }),                                     'Invalid curator issuerId!');
    curatorRefused('issuer-untrimmed',       'whose issuerId ends with a space.',                                         anchor => ({ ...anchor, issuerId: 'EU-METROLOGY ' }),                        'Invalid curator issuerId!');
    curatorRefused('issuer-control',         'whose issuerId holds a control character, a tab.',                          anchor => ({ ...anchor, issuerId: 'EU\tMETROLOGY' }),                        'Invalid curator issuerId!');
    curatorRefused('issuer-513',             'whose issuerId has 513 characters: it has at most 512.',                    anchor => ({ ...anchor, issuerId: TOO_LONG(512) }),                          'Invalid curator issuerId!');
    curatorRefused('urls-empty',             'whose urls are an empty array: they are left out, or 1 to 8.',              anchor => ({ ...anchor, urls: [] }),                                         'Invalid curator URLs!');
    curatorRefused('urls-9',                 'with 9 urls: it has at most 8.',                                            anchor => ({ ...anchor, urls: numbered(9, n => `https://metrology.example.eu/${n}`) }), 'Invalid curator URLs!');
    curatorRefused('urls-twice',             'naming one of its urls twice, the second time with an upper case host.',    anchor => ({ ...anchor, urls: [ 'https://metrology.example.eu/poi', 'https://METROLOGY.example.eu/poi' ] }), 'Invalid curator URLs!');
    curatorRefused('urls-http',              'whose url is no HTTPS URL.',                                                anchor => ({ ...anchor, urls: [ 'http://metrology.example.eu/poi' ] }),      'Invalid curator URLs!');
    curatorRefused('holders-missing',        'without holders.',                                                          anchor => without(anchor, 'holders'),                                        'Invalid curator holders!');
    curatorRefused('holders-empty',          'whose holders are an empty array.',                                         anchor => ({ ...anchor, holders: [] }),                                      'Invalid curator holders!');
    curatorRefused('holders-33',             'of 33 holders: it has at most 32.',                                         anchor => ({ ...anchor, holders: [ ...anchor.holders, ...numbered(32, n => [ someId(n) ]) ] }), 'Invalid curator holders!');
    curatorRefused('holder-empty',           'with a holder of no key.',                                                  anchor => ({ ...anchor, holders: [ ...anchor.holders, [] ] }),               'Invalid curator holders!');
    curatorRefused('holder-9-keys',          'with a holder of 9 keys: a holder has at most 8.',                          anchor => ({ ...anchor, holders: [ [ ...anchor.holders[0], ...numbered(8, someId) ] ] }), 'Invalid curator holders!');
    curatorRefused('holder-key-uppercase',   'with a second holder whose key is given in upper case digits.',             anchor => ({ ...anchor, holders: [ ...anchor.holders, [ someId('second').toUpperCase() ] ] }), 'Invalid curator holders!');
    curatorRefused('holder-key-twice',       'naming one key for two holders: a quorum of both would be one signature.',  anchor => ({ ...anchor, holders: [ ...anchor.holders, anchor.holders[0] ] }), 'Invalid curator holders!');
    curatorRefused('min-consensus-0',        'of a minConsensus of 0, which a list signed by nobody would reach.',        anchor => ({ ...anchor, minConsensus: 0 }),                                  'Invalid curator minConsensus!');
    curatorRefused('min-consensus-above',    'of one holder and a minConsensus of 2, which no list can reach.',           anchor => ({ ...anchor, minConsensus: 2 }),                                  'Invalid curator minConsensus!');
    curatorRefused('name-empty',             'whose name is an empty object.',                                            anchor => ({ ...anchor, name: {} }),                                         NAME);
    curatorRefused('name-blank',             'whose name is blank.',                                                      anchor => ({ ...anchor, name: { en: ' ' } }),                                NAME);

    // ---- The list and its issuer
    listRefused('property-unknown',          "naming a property 'comment', which no trust list has.",                     list => ({ ...list, comment: 'more' }),                                      mustNotName('A trust list'));
    listRefused('context-other',             'of another JSON-LD context, the one of a curator anchor.',                  list => ({ ...list, '@context': TRUST_LIST_CURATOR_ANCHOR_CONTEXT }),        `The JSON-LD context of a trust list must be '${TRUST_LIST_CONTEXT}'!`);
    listRefused('context-missing',           'without its JSON-LD context, which is part of what is signed.',             list => without(list, '@context'),                                           `The JSON-LD context of a trust list must be '${TRUST_LIST_CONTEXT}'!`);
    listRefused('issuer-missing',            'without its issuer.',                                                       list => without(list, 'issuer'),                                             { csharp: 'A trust list requires an issuer object!', typescript: 'A trust list issuer must be a JSON object!' });
    issuerRefused('property-unknown',        "whose issuer names a property 'comment', which no issuer has.",             issuer => ({ ...issuer, comment: 'more' }),                                  mustNotName('A trust list issuer'));
    issuerRefused('id-untrimmed',            'whose issuer id starts with a space.',                                      issuer => ({ ...issuer, id: ' EU-METROLOGY' }),                              'Invalid trust list issuer id!');
    issuerRefused('name-no-text',            'whose issuer has a name that is no text.',                                  issuer => ({ ...issuer, name: { en: 1 } }),                                  NAME);
    issuerRefused('url-fragment',            'whose issuer has a url with a fragment.',                                   issuer => ({ ...issuer, url: `${issuer.url}#latest` }),                      NOT_PUBLIC);
    issuerRefused('url-user',                'whose issuer has a url with a user.',                                       issuer => ({ ...issuer, url: 'https://user@metrology.example.eu/poi' }),     NOT_PUBLIC);
    issuerRefused('url-ipv4',                'whose issuer has a url of an IPv4 address.',                                issuer => ({ ...issuer, url: 'https://192.0.2.1/poi' }),                     NOT_PUBLIC);
    issuerRefused('url-ipv6',                'whose issuer has a url of an IPv6 address.',                                issuer => ({ ...issuer, url: 'https://[2001:db8::1]/poi' }),                 NOT_PUBLIC);
    issuerRefused('url-local',               'whose issuer has a url of a host of the local network.',                    issuer => ({ ...issuer, url: 'https://curator.local/poi' }),                 NOT_PUBLIC);
    issuerRefused('url-host-without-dot',    'whose issuer has a url of a host without a domain.',                        issuer => ({ ...issuer, url: 'https://curator/poi' }),                       NOT_PUBLIC);
    issuerRefused('url-2049',                'whose issuer has a url of 2049 characters: a public one has at most 2048.', issuer => ({ ...issuer, url: 'https://metrology.example.eu/'.padEnd(2049, 'x') }), NOT_PUBLIC);
    issuerRefused('keys-empty',              'whose issuer has no identity key.',                                         issuer => ({ ...issuer, identityKeys: [] }),                                 'Expected 1 to 32 public keys!');
    issuerRefused('key-context',             'whose identity key carries its own @context.',                              issuer => ({ ...issuer, identityKeys: [ { '@context': PUBLIC_KEY_CONTEXT, ...issuer.identityKeys[0] } ] }), "Embedded keys in a trust list must not carry '@context'!");
    issuerRefused('key-property-unknown',    "whose identity key names a property 'comment': it is not written as 4.1 writes a key.", issuer => ({ ...issuer, identityKeys: [ { ...issuer.identityKeys[0], comment: 'more' } ] }), 'A key in a trust list is not in canonical POI written form!');
    issuerRefused('keys-unordered',          'whose identity keys are not in the order of their @ids.',                   issuer => ({ ...issuer, identityKeys: [ issuer.identityKeys[0], embeddedKey(napCurA) ].sort((a, b) => ordinal(b['@id'], a['@id'])) }), 'Keys in a trust list must be strictly ordered by @id!');
    issuerRefused('key-twice',               'naming its identity key twice.',                                            issuer => ({ ...issuer, identityKeys: [ issuer.identityKeys[0], issuer.identityKeys[0] ] }), 'Keys in a trust list must be strictly ordered by @id!');
    issuerRefused('min-consensus-0',         'whose issuer has a minConsensus of 0.',                                     issuer => ({ ...issuer, minConsensus: 0 }),                                  'Invalid curator minConsensus!');
    issuerRefused('min-consensus-of-one-holder', 'whose issuer has a minConsensus of 2 and two identity keys of one holder: holders count, not keys.', issuer => ({ ...issuer, minConsensus: 2, identityKeys: [ issuer.identityKeys[0], { ...embeddedKey(napCurA), holder: issuer.identityKeys[0].holder } ].sort((a, b) => ordinal(a['@id'], b['@id'])) }), 'Invalid curator minConsensus!');

    // ---- Its sequence and its times
    listRefused('sequence-missing',          'without its sequence.',                                                     list => without(list, 'sequence'),                                           'Invalid trust list sequence!');
    listRefused('sequence-negative',         'of the sequence -1.',                                                       list => ({ ...list, sequence: -1 }),                                         'Invalid trust list sequence!');
    listRefused('sequence-text',             'giving its sequence as a text.',                                            list => ({ ...list, sequence: '0' }),                                        'Invalid trust list sequence!');
    listRefused('previous-of-the-first',     'of the sequence 0 naming a list before.',                                   list => ({ ...list, previous: someId('previous') }),                         'Invalid trust list previous digest!');
    listRefused('previous-missing',          'of the sequence 1 naming no list before.',                                  list => ({ ...list, sequence: 1 }),                                          'Invalid trust list previous digest!');
    listRefused('previous-short',            'of the sequence 1 naming the list before by 62 digits.',                    list => ({ ...list, sequence: 1, previous: someId('previous').slice(2) }),   'Invalid trust list previous digest!');
    listRefused('signed-at-seconds',         'whose signedAt is written without milliseconds.',                           list => ({ ...list, signedAt: '2026-10-17T12:00:00Z' }),                     'must be written as yyyy-MM-ddTHH:mm:ss.fffZ');
    listRefused('valid-until-offset',        'whose validUntil is written with an offset.',                               list => ({ ...list, validUntil: '2026-11-17T13:00:00.000+01:00' }),          'must be written as yyyy-MM-ddTHH:mm:ss.fffZ');
    listRefused('valid-until-no-day',        'whose validUntil is the 31st of November, no day.',                         list => ({ ...list, validUntil: '2026-11-31T12:00:00.000Z' }),               { csharp: 'The validUntil must be written as yyyy-MM-ddTHH:mm:ss.fffZ!', typescript: "The validUntil of a trust list '2026-11-31T12:00:00.000Z' is no point in time!" });
    listRefused('valid-until-signed-at',     'whose validUntil is its signedAt: it is after it.',                         list => ({ ...list, validUntil: list.signedAt }),                            'Trust list validUntil must be strictly after signedAt!');
    listRefused('without-entries',           'of neither networks nor witnesses.',                                        list => without(without(list, 'networks'), 'witnesses'),                     'A trust list must contain at least one network or witness entry!');

    // ---- Its networks
    listRefused('networks-empty',            'whose networks are an empty array, besides a witness.',                     list => ({ ...list, networks: [] }),                                         'Trust list networks must hold 1 to 256 entries!');
    listRefused('networks-257',              'of 257 networks: it has at most 256.',                                      list => ({ ...without(list, 'witnesses'), networks: numbered(257, n => ({ trustAnchor: { '@id': `n${n}`, urls: [ `https://hub.example.de/RNs/n${n}` ], keys: [ rnoDeA.id ] } })) }), 'Trust list networks must hold 1 to 256 entries!');
    networkRefused('no-object',              'whose network is a text, not an entry.',                                    () => 'rn-de',                                                               { csharp: 'Each network entry in a trust list must be a JSON object!', typescript: 'A trust list network entry must be a JSON object!' });
    networkRefused('property-unknown',       "whose network entry names a property 'comment', which no network entry has.", entry => ({ ...entry, comment: 'more' }),                                 mustNotName('A trust list network entry'));
    networkRefused('anchor-missing',         'whose network entry has no trust anchor.',                                  entry => without(entry, 'trustAnchor'),                                      { csharp: 'Each network entry requires an embedded trustAnchor object!', typescript: 'An embedded trustAnchor must be a JSON object!' });
    anchorRefused('min-consensus-1',         'whose trust anchor names a minConsensus of 1, which is left out: it is not written as 8.6 writes it.', anchor => ({ ...anchor, minConsensus: 1 }),        'Embedded trust anchor is not in canonical written form!');
    anchorRefused('keys-in-arrays',          'whose trust anchor gives holders of one key as arrays: it is not written as 8.6 writes it.', anchor => ({ ...anchor, keys: anchor.keys.map(key => [ key ]) }), 'Embedded trust anchor is not in canonical written form!');
    listRefused('networks-twice',            'naming one network twice.',                                                 list => ({ ...list, networks: [ list.networks[0], list.networks[0] ] }),     'Trust list networks must be strictly ordered by @id without duplicates!');
    networkRefused('operator-empty',         'whose network entry has an empty operatorId.',                              entry => ({ ...entry, operatorId: '' }),                                     'Invalid network operatorId!');
    networkRefused('operator-129',           'whose network entry has an operatorId of 129 characters: it has at most 128.', entry => ({ ...entry, operatorId: TOO_LONG(128) }),                       'Invalid network operatorId!');
    const JURISDICTIONS = 'Jurisdictions must be strictly ordered 3-letter uppercase ISO codes!';
    networkRefused('jurisdictions-empty',    'whose network entry has no jurisdictions, given as an empty array.',        entry => ({ ...entry, jurisdictions: [] }),                                  JURISDICTIONS);
    networkRefused('jurisdictions-65',       'whose network entry has 65 jurisdictions: it has at most 64.',              entry => ({ ...entry, jurisdictions: numbered(65, n => `A${String.fromCharCode(65 + Math.floor(n / 26))}${String.fromCharCode(65 + n % 26)}`) }), JURISDICTIONS);
    networkRefused('jurisdiction-alpha-2',   'whose jurisdiction is a code of two letters.',                              entry => ({ ...entry, jurisdictions: [ 'DE' ] }),                            JURISDICTIONS);
    networkRefused('jurisdiction-lowercase', 'whose jurisdiction is written in lower case.',                              entry => ({ ...entry, jurisdictions: [ 'deu' ] }),                           JURISDICTIONS);
    networkRefused('jurisdictions-unordered', 'whose jurisdictions are not in their ordinal order.',                      entry => ({ ...entry, jurisdictions: [ 'DEU', 'AUT' ] }),                    JURISDICTIONS);
    networkRefused('jurisdiction-twice',     'naming one jurisdiction twice.',                                            entry => ({ ...entry, jurisdictions: [ 'DEU', 'DEU' ] }),                    JURISDICTIONS);

    // ---- Its witnesses
    listRefused('witnesses-empty',           'whose witnesses are an empty array, besides a network.',                    list => ({ ...list, witnesses: [] }),                                        'Trust list witnesses must hold 1 to 256 entries!');
    listRefused('witnesses-257',             'of 257 witnesses: it has at most 256.',                                     list => ({ ...without(list, 'networks'), witnesses: numbered(257, n => ({ id: `W${n}`, organization: 'W', networks: [ 'rn' ], checkpointKeys: [ embeddedKey(witAt1Cp) ], notBefore: WIT_START, notAfter: WIT_END })) }), 'Trust list witnesses must hold 1 to 256 entries!');
    listRefused('witnesses-unordered',       'whose witnesses are not in the order of their ids.',                        list => ({ ...list, witnesses: [ list.witnesses[0], witAt1Entry ] }),        'Trust list witnesses must be strictly ordered by id without duplicates!');
    witnessRefused('no-object',              'whose witness is a text, not an entry.',                                    () => 'WITNESS-DE-1',                                                        { csharp: 'Each witness entry in a trust list must be a JSON object!', typescript: 'A trust list witness entry must be a JSON object!' });
    witnessRefused('property-unknown',       "whose witness names a property 'comment', which no witness has.",           witness => ({ ...witness, comment: 'more' }),                                mustNotName('A trust list witness entry'));
    witnessRefused('id-513',                 'whose witness has an id of 513 characters: it has at most 512.',            witness => ({ ...witness, id: TOO_LONG(512) }),                              'Invalid witness identifier or organization!');
    witnessRefused('id-c1-control',          'whose witness has an id holding a control character, U+0080.',               witness => ({ ...witness, id: 'WITNESS\u0080DE-1' }),                        'Invalid witness identifier or organization!', { deviates: 'publication-id-control' });
    witnessRefused('organization-byte-order-mark', 'whose witness names an organization beginning with a byte order mark, U+FEFF.', witness => ({ ...witness, organization: `\ufeff${witness.organization}` }), 'Invalid witness identifier or organization!');
    witnessRefused('organization-missing',   'whose witness names no organization, so that nobody could tell independent ones.', witness => without(witness, 'organization'),                           'Invalid witness identifier or organization!');
    witnessRefused('name-untrimmed-language', "whose witness has a name of the language 'en ', with a space.",            witness => ({ ...witness, name: { 'en ': 'Witness' } }),                     NAME);
    const SCOPES = 'Witness networks must be strictly ordered explicit network identifications!';
    witnessRefused('networks-missing',       'whose witness names no networks.',                                          witness => without(witness, 'networks'),                                     SCOPES);
    witnessRefused('networks-65',            'whose witness names 65 networks: it names at most 64.',                     witness => ({ ...witness, networks: numbered(65, n => `rn-${n}`) }),         SCOPES);
    witnessRefused('networks-any',           "whose witness is one of the network '*': a witness names its networks.",    witness => ({ ...witness, networks: [ '*' ] }),                              SCOPES);
    witnessRefused('networks-unordered',     'whose witness does not name its networks in their ordinal order.',          witness => ({ ...witness, networks: [ 'rn-de', 'rn-at' ] }),                 SCOPES);
    witnessRefused('network-129',            'whose witness names a network of 129 characters: it has at most 128.',      witness => ({ ...witness, networks: [ TOO_LONG(128) ] }),                    SCOPES);
    witnessRefused('checkpoint-key-of-another-usage', "whose checkpoint key may sign publications alone, not as a 'party'.", witness => ({ ...witness, checkpointKeys: [ embeddedKey(witDe2Rot) ] }),  "Checkpoint witness key usage must allow 'party'!");
    witnessRefused('publication-key-of-another-usage', "whose publication key may sign as a 'party' alone, no publication.", witness => ({ ...witness, publicationKeys: [ embeddedKey(keyOf('Ed25519', seedOf('discovery-wit-party'), { usages: [ 'party' ] })) ] }), "Publication witness key usage must allow 'witnessPublications'!");
    witnessRefused('checkpoint-keys-empty',  'whose witness has checkpointKeys as an empty array, besides a publication key.', witness => ({ ...witness, checkpointKeys: [] }),                        'Expected 1 to 8 public keys!');
    witnessRefused('checkpoint-keys-9',      'whose witness has 9 checkpoint keys: it has at most 8.',                    witness => ({ ...witness, checkpointKeys: someKeys(9) }),                    'Expected 1 to 8 public keys!');
    witnessRefused('without-keys',           'whose witness has no key at all.',                                          witness => without(without(without(witness, 'checkpointKeys'), 'publicationKeys'), 'clockErrorMs'), 'A witness entry must declare checkpointKeys or publicationKeys!');
    const CLOCK = 'Witness clockErrorMs must be an integer from 0 to 300000!';
    witnessRefused('clock-error-negative',   'whose witness has a clockErrorMs of -1.',                                   witness => ({ ...witness, clockErrorMs: -1 }),                               CLOCK);
    witnessRefused('clock-error-300001',     'whose witness has a clockErrorMs above five minutes.',                      witness => ({ ...witness, clockErrorMs: 300001 }),                           CLOCK);
    witnessRefused('clock-error-fraction',   'whose witness has a clockErrorMs of half a millisecond.',                   witness => ({ ...witness, clockErrorMs: parseRaw('0.5') }),                              CLOCK);
    witnessRefused('not-after-not-before',   'whose witness is valid until the time it is valid from.',                   witness => ({ ...witness, notAfter: witness.notBefore }),                    'Witness notAfter must be strictly after notBefore!');
    const ENDPOINTS = 'Witness receiptEndpoints must hold 1 to 4 distinct public HTTPS URLs!';
    witnessRefused('endpoints-empty',        'whose witness has receiptEndpoints as an empty array.',                     witness => ({ ...witness, receiptEndpoints: [] }),                           ENDPOINTS);
    witnessRefused('endpoints-5',            'whose witness has 5 receiptEndpoints: it has at most 4.',                   witness => ({ ...witness, receiptEndpoints: numbered(5, n => `https://ptb-witness.example.de/${n}`) }), ENDPOINTS);
    witnessRefused('endpoint-http',          'whose witness has a receipt endpoint without TLS.',                         witness => ({ ...witness, receiptEndpoints: [ 'http://ptb-witness.example.de/poi/receipts' ] }), ENDPOINTS);
    witnessRefused('endpoint-twice',         'naming one receipt endpoint twice, the second time with the port 443.',     witness => ({ ...witness, receiptEndpoints: [ 'https://ptb-witness.example.de/poi/receipts', 'https://ptb-witness.example.de:443/poi/receipts' ] }), ENDPOINTS);

    // ---- Its signatures
    const ofNobody = (name) => ({ algorithm: 'Ed25519', keyId: someId(name), value: Buffer.alloc(64, 1).toString('base64') });
    signsRefused('none',                     'signed by nobody, its signatures an empty array.',                          () => [],                                                                    'A trust list requires 1 to 32 signatures!');
    signsRefused('missing',                  'without signatures.',                                                       () => undefined,                                                             { csharp: 'A trust list requires 1 to 32 signatures!', typescript: 'The signatures of a trust list must be a JSON array!' });
    signsRefused('33',                       'of 33 signatures, 32 of them of keys it does not name: it has at most 32.', given => [ ...given, ...numbered(32, ofNobody) ],                            'A trust list requires 1 to 32 signatures!');
    signsRefused('property-unknown',         "whose signature names a property 'comment', which no signature has.",       ([ signature ]) => [ { ...signature, comment: 'more' } ],                    "must not name the property 'comment'!");
    signsRefused('value-missing',            'whose signature has no value.',                                             ([ signature ]) => [ without(signature, 'value') ],                          { csharp: 'Each signature of a trust list requires algorithm, keyId and value!', typescript: 'The value of a trust list signature must be a text!' });
    signsRefused('value-empty',              'whose signature has an empty value.',                                       ([ signature ]) => [ { ...signature, value: '' } ],                          'Invalid signature fields on trust list!');
    signsRefused('key-uppercase',            'of a further signature naming its key, which it does not know, in upper case digits.', given => [ ...given, { ...ofNobody('upper'), keyId: someId('upper').toUpperCase() } ], 'Invalid signature fields on trust list!');
    signsRefused('twice',                    'giving the signature of its curator twice: distinct keys sign it.',         ([ signature ]) => [ signature, signature ],                                 'Duplicate signature keyId on trust list!');
    signsRefused('algorithm-of-another-key', 'whose signature of an Ed25519 key names ES256.',                            ([ signature ]) => [ { ...signature, algorithm: 'ES256' } ],                 'Invalid signature on trust list!');
    signsRefused('by-nobody-pinned',         'signed by a key it does not name alone: such a signature is passed over, and nobody is left.', () => [ ofNobody('alone') ],                              'Trust list is signed by 0 trusted curator holder(s), requiring 1!');

    // ---- A digest, a key identification and a code are what they are to their last character: a line feed after them, which
    //      a regular expression ending with $ passes over in .NET.
    curatorRefused('holder-key-line-feed',   'with a second holder whose key ends with a line feed.',                     anchor => ({ ...anchor, holders: [ ...anchor.holders, [ `${someId('second')}\n` ] ] }), 'Invalid curator holders!');
    listRefused('previous-line-feed',        'of the sequence 1 naming the list before by a digest ending with a line feed.', list => ({ ...list, sequence: 1, previous: `${someId('previous')}\n` }), 'Invalid trust list previous digest!');
    networkRefused('jurisdiction-line-feed', 'whose jurisdiction ends with a line feed.',                                 entry => ({ ...entry, jurisdictions: [ 'DEU\n' ] }),                         JURISDICTIONS);
    signsRefused('key-line-feed',            'of a further signature naming its key, which it does not know, with a line feed after it.', given => [ ...given, { ...ofNobody('line feed'), keyId: `${someId('line feed')}\n` } ], 'Invalid signature fields on trust list!');

    // ---- A public URL is an absolute https URL as RFC 3986 writes it, without a fragment, its host no address (14.6): what a
    //      parser repairs is none, and an address with a dot after it is still one.
    S('(13.3) contains a `.` and is neither `localhost`, `*.localhost`, `*.local`, an IPv6 literal nor an IPv4\n  address in any spelling', 'what the host of a public URL is, 14.6');
    S('A host whose last label is a number, decimal or hexadecimal after `0x`, is an IPv4\n  address or none, and refused', 'hosts ending with a number, 14.6');
    S('A dot at the end of the host is left out of these checks', 'a dot at the end of a host, 14.6');
    issuerRefused('url-fragment-empty',      'whose issuer has a url with an empty fragment.',                            issuer => ({ ...issuer, url: `${issuer.url}#` }),                            NOT_PUBLIC);
    issuerRefused('url-one-slash',           'whose issuer has a url with one slash before its host.',                    issuer => ({ ...issuer, url: issuer.url.replace('//', '/') }),               NOT_PUBLIC);
    issuerRefused('url-backslashes',         'whose issuer has a url with backslashes in place of slashes.',              issuer => ({ ...issuer, url: issuer.url.replaceAll('/', '\\') }),            NOT_PUBLIC);
    issuerRefused('url-tab',                 'whose issuer has a url with a tab within its host.',                        issuer => ({ ...issuer, url: issuer.url.replace('metrology', 'metro\tlogy') }), NOT_PUBLIC);
    issuerRefused('url-ipv4-dot',            'whose issuer has a url of the loopback address 127.0.0.1 with a dot after it.', issuer => ({ ...issuer, url: 'https://127.0.0.1./poi' }),                NOT_PUBLIC);
    issuerRefused('url-ipv4-hexadecimal',    'whose issuer has a url of the loopback address written as 0x7f000001.',     issuer => ({ ...issuer, url: 'https://0x7f000001/poi' }),                    NOT_PUBLIC);
    issuerRefused('url-backslashes-host',           'whose issuer has a url with backslashes in place of the slashes before its host alone.', issuer => ({ ...issuer, url: issuer.url.replace('//', '\\\\') }), NOT_PUBLIC);
    issuerRefused('url-slash-backslash',            'whose issuer has a url with a slash and a backslash before its host.', issuer => ({ ...issuer, url: issuer.url.replace('//', '/\\') }), NOT_PUBLIC);
    issuerRefused('url-backslash-path',             'whose issuer has a url with a backslash in its path.', issuer => ({ ...issuer, url: `${issuer.url}\\eu` }), NOT_PUBLIC);
    issuerRefused('url-host-escaped',               'whose issuer has a url with a letter of its host percent-encoded.', issuer => ({ ...issuer, url: issuer.url.replace('metrology', 'metrolog%79') }), NOT_PUBLIC);
    issuerRefused('url-localhost-dot',              'whose issuer has a url with the host localhost with a dot after it.', issuer => ({ ...issuer, url: 'https://localhost./poi' }), NOT_PUBLIC);
    issuerRefused('url-of-localhost-dot',           'whose issuer has a url with a host of *.localhost with a dot after it.', issuer => ({ ...issuer, url: 'https://curator.localhost./poi' }), NOT_PUBLIC);
    issuerRefused('url-local-dot',                  'whose issuer has a url with a host of the local network with a dot after it.', issuer => ({ ...issuer, url: 'https://curator.local./poi' }), NOT_PUBLIC);
    issuerRefused('url-host-without-dot-dot',       'whose issuer has a url with a host without a domain, with a dot after it.', issuer => ({ ...issuer, url: 'https://curator./poi' }), NOT_PUBLIC);
    issuerRefused('url-five-numbers',               'whose issuer has a url with a host of five numbers.', issuer => ({ ...issuer, url: 'https://1.2.3.4.5/poi' }), NOT_PUBLIC);
    issuerRefused('url-last-label-number',          'whose issuer has a url with a host whose last label is the number 1.', issuer => ({ ...issuer, url: 'https://curator.1/poi' }), NOT_PUBLIC);
    issuerRefused('url-last-label-hexadecimal',     'whose issuer has a url with a host whose last label is the number 0x1.', issuer => ({ ...issuer, url: 'https://curator.0x1/poi' }), NOT_PUBLIC);

    // ---- A number is an integer only if written as one.
    listRefused('sequence-decimal',          'of the sequence 0.0: an integer is written without decimal places.',        list => ({ ...list, sequence: parseRaw('0.0') }),                            'Invalid trust list sequence!');
    listRefused('sequence-above-max',        'of the sequence 9007199254740992, one above the largest one.',              list => ({ ...list, sequence: parseRaw('9007199254740992'), previous: someId('previous') }), 'Invalid trust list sequence!');

    // ---- What it is verified against
    for (const [ id, description, more ] of [ [ 'expired', 'expired the day before', { notAfter: '2026-10-16T12:00:00.000Z' } ], [ 'not-yet-valid', 'valid from the day after on', { notBefore: '2026-10-18T12:00:00.000Z' } ] ])
        listRefused(`issuer-key-${id}`, `whose curator key was not valid when it signed, ${description}.`, list => ({ ...list, issuer: { ...list.issuer, identityKeys: [ { ...list.issuer.identityKeys[0], ...more } ] } }),
                    `Curator identity key '${metroCurator.id}' was not valid at signedAt!`, { basis: BASIS_LIST });
    trustLists.push({ id: 'trustlist-refuse-not-yet-signed-at-evaluation', description: 'Refuses a discovery list evaluated one millisecond before its signedAt.', basis: BASIS_LIST, expected: 'refused',
                      reason: 'Trust list is not valid at the evaluation timestamp!', ...metroControl, at: '2026-10-17T11:59:59.999Z', control: metroControl },
                    { id: 'trustlist-refuse-previous-of-another-curator', description: 'Refuses sequence 1 when the state of the list accepted before is the one of another curator.', basis: BASIS_LIST, expected: 'refused',
                      reason: 'Previous trust list state belongs to a different curator!', ...napV1Control, previous: { ...napPreviousState, issuerId: 'EU-METROLOGY' }, control: napV1Control },
                    { id: 'trustlist-refuse-previous-given-again', description: 'Refuses the list accepted before given again, as the next one.', basis: BASIS_LIST, expected: 'refused',
                      reason: 'Trust list does not follow the previous sequence and digest!', ...napV0Control, previous: napPreviousState, control: napV0Control });

    // ---- At the edges, taken: a list at its signedAt and at its validUntil, the largest sequence, the clock errors 0 and
    //      300000, and the state before signed at the same time.
    const accepted = (id, description, inputs) => trustLists.push({ id: `trustlist-accept-${id}`, description: `Accepts ${description}`, basis: BASIS_LIST, expected: 'accepted', ...inputs, result: trustListControl(inputs) });
    const metroWith = (change) => ({ ...metroControl, trustList: signList(change(JSON.parse(canonical(metroContentV0))), [ metroCurator ]).text });
    accepted('at-signed-at',         'a discovery list evaluated at its signedAt.',   { ...metroControl, at: T0 });
    accepted('at-valid-until',       'a discovery list evaluated at its validUntil.', { ...metroControl, at: T0_EXP });
    accepted('sequence-max',         'a discovery list of the sequence 9007199254740991, the largest one.', metroWith(list => ({ ...list, sequence: Number.MAX_SAFE_INTEGER, previous: someId('previous') })));
    accepted('clock-errors',         'a discovery list of two witnesses of one organization sharing a key, with a clockErrorMs of 0 and of 300000.', metroWith(list => ({ ...list, witnesses: [ { ...list.witnesses[0], clockErrorMs: 0 }, { ...list.witnesses[0], id: 'WITNESS-DE-2', clockErrorMs: 300000 } ] })));
    const issuedBy = (issuerId) => ({ ...metroWith(list => ({ ...list, issuer: { ...list.issuer, id: issuerId } })), curator: canonical({ ...JSON.parse(metroAnchorText), issuerId }) });
    // An identifier of a publication (14.6): counted in UTF-16, no control character, also none of U+007F to U+009F, no White_Space nor U+FEFF at its edges.
    S('- **Publication identifier:** a string of `1` to `512` characters, counted in UTF-16 code units. It MUST NOT contain', 'how a publication identifier is counted');
    S('control characters, `U+0000` to `U+001F` and `U+007F` to `U+009F`, and MUST NOT begin or end with white space: a', 'what a publication identifier must not hold');
    S('- `issuerId` is a publication identifier (14.6);', 'that an issuerId is a publication identifier');
    const ISSUERS = [ [ 'delete',                 'holds a control character, U+007F',                             'EU\u007fMETROLOGY',        'publication-id-control' ],
                      [ 'c1-control',             'holds a control character, U+0080',                             'EU\u0080METROLOGY',        'publication-id-control' ],
                      [ 'last-c1-control',        'holds a control character, U+009F',                             'EU\u009fMETROLOGY',        'publication-id-control' ],
                      [ 'next-line-before',       'begins with U+0085, a control character and white space',       '\u0085EU-METROLOGY',       'publication-id-control' ],
                      [ 'no-break-space-after',   'ends with a no-break space',                                    'EU-METROLOGY\u00a0' ],
                      [ 'ideographic-space-before', 'begins with an ideographic space',                            '\u3000EU-METROLOGY' ],
                      [ 'line-separator-after',   'ends with a line separator, U+2028',                            'EU-METROLOGY\u2028' ],
                      [ 'byte-order-mark-after',  'ends with a byte order mark, U+FEFF, which is no white space',  'EU-METROLOGY\ufeff' ],
                      [ '514-in-utf-16',          'has 257 characters beyond the BMP: they are counted as UTF-16 has them, 514', '\u{1f50c}'.repeat(257) ] ];
    // The list is of the same issuer, so that nothing else is wrong of it.
    for (const [ id, what, issuerId, deviates ] of ISSUERS)
        trustLists.push({ id: `trustlist-refuse-curator-issuer-${id}`, description: `Refuses a curator anchor whose issuerId ${what}.`, basis: `${CURATOR_RULES}; 14.6, "Publication identifier"`, expected: 'refused',
                          reason: 'Invalid curator issuerId!', ...issuedBy(issuerId), control: metroControl, ...deviating(deviates) });
    accepted('issuer-512-in-utf-16',  'a discovery list of an issuer whose id has 256 characters beyond the BMP: 512, as UTF-16 has them.', issuedBy('\u{1f50c}'.repeat(256)));
    accepted('issuer-spaces-within',  'a discovery list of an issuer whose id has a no-break space and a byte order mark within: at its edges alone they are refused.', issuedBy('EU\u00a0METRO\ufeffLOGY'));
    accepted('issuer-zero-width-space', 'a discovery list of an issuer whose id ends with a zero width space, U+200B, which is no white space.', issuedBy('EU-METROLOGY\u200b'));
    accepted('previous-same-signed-at', 'sequence 1 signed at the time the list before was.', { ...napV1Control, previous: { ...napPreviousState, signedAt: T1 } });

    // ---- A URL is normalized as the URL standard of the WHATWG serializes it, as every browser does: scheme and host in lower
    //      case, the host in Punycode, no default port, dot segments resolved, what is percent-encoded left as it is written.
    //      Then without its trailing slashes, in ordinal order: the fingerprint of a curator (13.4), the policy of a network (13.3).
    //      What the standard changed over the years (a ^ in a path) is in none of them: two runtimes may differ on it.
    S('(`urls` normalized as in 13.3,\n  without trailing `/` and sorted in ordinal order, `[]` when absent)', 'the URLs of a curator fingerprint');
    S('`urls` normalized without trailing `/`\nand sorted in ordinal order', 'the URLs of a policy identity');
    S('**Normalized URL:** a URL is normalized as the [WHATWG URL standard](https://url.spec.whatwg.org/) serializes it', 'what a normalized URL is, 13.3');
    S('and `/~poi`, or `%c3` and `%C3`, are different URLs', 'that what is percent-encoded stays as it is written');
    const WHATWG      = `${SPEC}, 13.3, "Normalized URL"; WHATWG URL Standard, URL serializing`;
    const curatorURLs = (id, description, urls, href) => {
        const calculated = urls.map(url => new URL(url).href.replace(/\/+$/u, '')).sort(ordinal);
        if (canonical(calculated) !== canonical(href))
            fail(`trustlist-accept-curator-urls-${id}: normalized as ${calculated.join(', ')}`);
        const inputs = { ...metroControl, curator: canonical({ ...JSON.parse(metroAnchorText), urls }) };
        trustLists.push({ id: `trustlist-accept-curator-urls-${id}`, description: `Accepts a curator anchor ${description}`, basis: `${CURATOR_RULES}; ${WHATWG}`, expected: 'accepted', ...inputs, result: trustListControl(inputs) });
    };
    const METRO = 'https://metrology.example.eu';
    curatorURLs('port-and-case',      'whose url has an upper case scheme and host, the port 443 and two slashes at its end: its fingerprint is of the url without them.', [ 'HTTPS://METROLOGY.example.eu:443/Poi//' ], [ `${METRO}/Poi` ]);
    curatorURLs('port-other',         'whose url has the port 8443, which its fingerprint keeps.',                            [ `${METRO}:8443/poi` ],              [ `${METRO}:8443/poi` ]);
    curatorURLs('host-alone',         'whose url is a host alone, without a slash after it.',                                 [ METRO ],                            [ METRO ]);
    curatorURLs('dot-segments',       'whose url has dot segments, one of them percent-encoded: they are resolved.',          [ `${METRO}/a/../b/%2e%2e/./poi` ],   [ `${METRO}/poi` ]);
    curatorURLs('path-umlaut',        'whose url has an umlaut in its path: it is percent-encoded in UTF-8.',                 [ `${METRO}/pr\u00fcfung` ],           [ `${METRO}/pr%C3%BCfung` ]);
    curatorURLs('escaped-unreserved', 'whose url has a tilde and a letter percent-encoded: they stay as written.',            [ `${METRO}/%7Epoi/%41` ],            [ `${METRO}/%7Epoi/%41` ]);
    curatorURLs('escaped-lower-case', 'whose url is percent-encoded in lower case digits: they stay as written.',             [ `${METRO}/pr%c3%bcfung` ],          [ `${METRO}/pr%c3%bcfung` ]);
    curatorURLs('vertical-bar',       'whose url has a vertical bar in its path: it stays as written.',                       [ `${METRO}/poi|eu` ],                [ `${METRO}/poi|eu` ]);
    curatorURLs('query-apostrophe',   'whose url has an apostrophe in its path, which stays, and one in its query, which is percent-encoded.', [ `${METRO}/l'eu?of='eu` ], [ `${METRO}/l'eu?of=%27eu` ]);
    curatorURLs('host-umlaut',        'whose url has an umlaut in its host: the host is written in Punycode.',                [ 'https://b\u00fccher.example.eu/poi' ], [ 'https://xn--bcher-kva.example.eu/poi' ]);
    curatorURLs('host-sharp-s',       'whose url has a sharp s in its host: it is no ss (UTS #46, nontransitional).',         [ 'https://stra\u00dfe.example.eu/poi' ], [ 'https://xn--strae-oqa.example.eu/poi' ]);
    curatorURLs('host-dot',           'whose url has a dot after its host, which its fingerprint keeps.',                     [ 'https://metrology.example.eu./poi' ], [ 'https://metrology.example.eu./poi' ]);
    curatorURLs('order-normalized',   'whose urls are in another order once normalized: the order is the one of the normalized ones.', [ 'https://Z.example.eu/poi', 'https://a.example.eu/poi' ], [ 'https://a.example.eu/poi', 'https://z.example.eu/poi' ]);
    curatorURLs('escaped-and-not',    'of two urls, one of them with its tilde percent-encoded: they are two.',               [ `${METRO}/~poi`, `${METRO}/%7Epoi` ], [ `${METRO}/%7Epoi`, `${METRO}/~poi` ]);
    curatorRefused('urls-twice-punycode', 'naming one of its urls twice, the second time with its host in Punycode.',         anchor => ({ ...anchor, urls: [ 'https://b\u00fccher.example.eu/poi', 'https://xn--bcher-kva.example.eu/poi' ] }), 'Invalid curator URLs!');

    /** The network of the list served at other URLs: the policy its trust anchor is of. */
    const networkURLs = (id, description, urls) => {
        const inputs = metroWith(list => ({ ...list, networks: [ { ...list.networks[0], trustAnchor: { ...list.networks[0].trustAnchor, urls } } ] }));
        trustLists.push({ id: `trustlist-accept-network-urls-${id}`, description: `Accepts a discovery list of a network ${description}`, basis: `${LIST_RULES}; ${SPEC}, 13.3, "Policy identity"; TrustTransition.PolicyIdOf; trustPolicyId; ${WHATWG}`,
                          expected: 'accepted', ...inputs, result: trustListControl(inputs) });
    };
    networkURLs('port-and-order', 'served at two urls, the first one with the port 443: its policy names both without it, in their order.', [ 'https://hub.example.de:443/poi/RNs/rn-de', 'https://backup.hub.example.de/poi/RNs/rn-de' ]);
    networkURLs('host-punycode',  'whose url has its host in Punycode: its policy names it as written.',                 [ 'https://xn--bcher-kva.example.de/poi/RNs/rn-de' ]);
    networkURLs('escaped',        'whose url has a tilde percent-encoded: its policy names it as written.',              [ 'https://hub.example.de/%7Epoi/RNs/rn-de' ]);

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
