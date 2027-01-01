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

import { createHash, createPrivateKey, createPublicKey, sign, verify, X509Certificate } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { join, relative, sep } from 'node:path';
import { CHARGY, CHARGY_DIR, CONTEXT, CONTEXTS, CSHARP, OWN_CHARGY, OWN_CHARGY_DIR, ROOT, SPEC, TYPESCRIPT, anchor, deviation, fail, without } from '../lib/config.mjs';
import { bigintOf, bytesOf, coseKeyOf, decodeCbor, ed25519, es256, fromBase45, inverse, ML_DSA_SPKI, modulo, sha256, utf8, verifiesWith } from '../lib/crypto.mjs';
import { CHILD_PARENTS, RAW, canonical, cborOf, childArrays, copyOf, eTagsOf, effectiveTreeOf, etagText, hashOf, mth, numberOf, parseRaw } from '../lib/encoding.mjs';
import { ids, quoted, serialize, source, vectorFile, walk } from '../lib/io.mjs';
import { buildCertificateChains } from './certificate-chains.mjs';
import { REFUSED_METER_KEYS_FILE, refusedMeterKeyDocument, refusedMeterKeyVectors } from './meter-keys.mjs';
import { CUSTOMER_CONSENT_FILE, customerConsentDocument, customerConsentVectors } from './customer-consents.mjs';
import { PRICE_PUBLICATION_FILE, pricePublicationDocument, pricePublicationVectors } from './price-publications.mjs';
import { SHARED_TRANSITION_FILE, TRUST_TRANSITION_FILE, sharedTransitions, trustTransitionDocument, trustTransitionVectors } from './trust-transitions.mjs';
import { SESSION_PRICE_FILE, furtherKeys, sessionPriceDocument, sessionPriceVectors } from './session-prices.mjs';
import { HISTORICAL_EVIDENCE_FILE, historicalEvidenceDocuments, historicalEvidenceVectors } from './historical-evidence.mjs';
import {
    attestationSignatureInput, certificateSignatureInput, checkpointAsSigned, checkpointIdOf,
    commitAsSigned, commitIdOf, commitLeafOf, identificationHashOf, keyStatementSignatureInput, roleSignatureInput, seedOf, trustAnchorOfQRCode,
} from '../lib/poi.mjs';


// =====================================================================================================================
//  9. Trust transitions and session, meter and price publication verification (SPECIFICATION.md, sections 13 and 14)
// =====================================================================================================================
//
// What SPECIFICATION.md specifies in sections 13 and 14 (introduced in WWCP_POI.TS 0.2.0 and WWCP_POI3/Verifier since
// WWCP_POI 89d2e02):
// the key of the meter of an EVSE, historical meter evidence, prices bound to a session, receipts of witnesses that a
// price was public before it, trust transitions and the keys a CPO signs its documents with. The documents
// are the fixtures of ChargyWebApp fc513cd (tests/fixtures), which its generators made with WWCP_POI.TS itself and keys
// of public seeds - Ed25519 41 to 44 and others, ML-DSA-65, the published P-256 test key of a meter -, frozen in
// runs/chargy-fc513cd: their ECDSA signatures are not deterministic. Before a vector takes anything of them, this script
// checks what they claim with node:crypto alone: the hashes of their provenance, every signature over its input, the
// roots of the proofs of a station and of the inclusion proofs of a checkpoint, the digests the evidence binds.

const CHARGY_SETS     = [ 'POISession', 'POIHistory', 'POIPrices', 'POIPublication', 'POITrustTransitions' ];
const VERIFIER        = 'libs/WWCP_POI/WWCP_POI3/Verifier';

/** The vector file of trust transitions both share, made here (SHARED_TRANSITION_FILE): WWCP_POI.TS has the one of the run until it refuses it (D112). */
const SHARED_TRANSITIONS = { [CSHARP]: 'libs/WWCP_POI/WWCP_POI3_Tests/Vectors/TS/trust-transitions.json', [TYPESCRIPT]: 'libs/WWCP_POI.TS/tests/vectors/trust-transitions.json' };

/** The vector files WWCP_POI.TS 0.2.0 (tests/vectors) and WWCP_POI3 (WWCP_POI3_Tests/Vectors/TS) share, by their fixture. */
const SHARED_FIXTURES = {
    'history-session.json':        'POIHistory/archived-session.chargy',
    'history-witnesses.json':      'POIHistory/trusted-witnesses.json',
    'session-price-ed.json':       'POIPrices/session-with-price.chargy',
    'session-price-pqc.json':      'POIPrices/pqc-price.chargy',
    'session-price-decimal.json':  'POIPrices/decimal-price.chargy',
    'price-publication.json':      'POIPublication/vectors.json',
};

const chargyFiles = () => walk(CHARGY_DIR).map(path => relative(CHARGY_DIR, path).split(sep).join('/'));
const readChargy  = (file) => readFileSync(join(CHARGY_DIR, file), 'utf8');

/** The JSON-LD context of a verifier document, as SPECIFICATION.md and WWCP_POI3 name it. */
const verifierContext = (file, context) => quoted(SPEC, `"${context}"`, `the JSON-LD context ${context} in SPECIFICATION.md`) &&
                                           quoted(`${VERIFIER}/${file}`, `"${context}"`, `the JSON-LD context ${context}`) && context;

const EXTENSION_CONTEXTS = {
    trustTransition:           verifierContext('TrustTransition.cs',       'https://open.charging.cloud/contexts/wwcp/trustTransition/v1'),
    sessionPriceAgreement:     verifierContext('SessionPriceAgreement.cs', 'https://open.charging.cloud/contexts/wwcp/sessionPriceAgreement/v1'),
    pricePublicationReceipt:   verifierContext('PricePublication.cs',      'https://open.charging.cloud/contexts/wwcp/pricePublicationReceipt/v1'),
    witnessPublicationPolicy:  verifierContext('PricePublication.cs',      'https://open.charging.cloud/contexts/wwcp/witnessPublicationPolicy/v1'),
    sessionPriceEvidence:      verifierContext('SessionPriceEvidence.cs',   'https://open.charging.cloud/contexts/wwcp/sessionPriceEvidence/v1'),
    historicalMeterEvidence:   verifierContext('HistoricalMeterEvidence.cs', 'https://open.charging.cloud/contexts/wwcp/historicalMeterEvidence/v1'),
    customerConsent:           verifierContext('CustomerConsentReceipt.cs', 'https://open.charging.cloud/contexts/wwcp/customerConsent/v1'),
    customerConsentReceipt:    verifierContext('CustomerConsentReceipt.cs', 'https://open.charging.cloud/contexts/wwcp/customerConsentReceipt/v1'),
};

/** A document of the run, read with its numbers as written, and every JSON document it holds as a string, read so too. */
function chargyDocument(file) {
    const embedded = (value) => {
        if (typeof value === 'string' && value.startsWith('{') && value.endsWith('}')) {
            try { return embedded(parseRaw(value)); } catch { return value; }
        }
        if (Array.isArray(value))
            return value.map(embedded);
        if (value !== null && typeof value === 'object' && value[RAW] === undefined)
            return Object.fromEntries(Object.entries(value).map(([ key, item ]) => [ key, embedded(item) ]));
        return value;
    };
    return embedded(parseRaw(readChargy(file)));
}

/** The root of a tree of RFC 9162 of a leaf, its index, the size of the tree and the audit path (2.1.3.2), or undefined. */
function rootOfInclusion(hash, leaf, index, size, path) {
    let fn = index, sn = size - 1, r = hash(Buffer.concat([ Buffer.of(0), leaf ]));
    for (const p of path.map(hex => Buffer.from(hex, 'hex'))) {
        if (sn === 0)
            return undefined;
        if ((fn & 1) === 1 || fn === sn) {
            r = hash(Buffer.concat([ Buffer.of(1), p, r ]));
            while ((fn & 1) === 0 && fn !== 0) { fn >>= 1; sn >>= 1; }
        }
        else
            r = hash(Buffer.concat([ Buffer.of(1), r, p ]));
        fn >>= 1; sn >>= 1;
    }
    return sn === 0 ? r.toString('hex') : undefined;
}

/**
 * The root of the effective tree a proof of a station gives (8.2, 8.4): every child array as the proof gives it -
 * completely, as the root and size of its tree, or as the leaves it reveals with their audit paths, which must lead
 * to one root -, bottom-up.
 */
function rootOfProof(roamingNetwork) {
    const hash     = hashOf('sha256');
    const skeleton = (entity, parent) => {
        const result = { ...entity };
        for (const array of childArrays()[parent] ?? []) {
            const children = entity[array];
            if (children === undefined || (!Array.isArray(children) && children['@leaves'] === undefined))
                continue;
            if (Array.isArray(children)) {
                result[array] = { '@merkleRoot': mth(hash, children.map(child => utf8(canonical(skeleton(child, CHILD_PARENTS[array]))))).toString('hex'), '@size': children.length };
                continue;
            }
            const size  = numberOf(children['@size']);
            const roots = new Set(children['@leaves'].map(leaf => rootOfInclusion(hash, utf8(canonical(skeleton(leaf['@entity'], CHILD_PARENTS[array]))), numberOf(leaf['@index']), size, leaf['@auditPath'])));
            if (roots.size !== 1 || roots.has(undefined))
                return undefined;
            result[array] = { '@merkleRoot': [ ...roots ][0], '@size': size };
        }
        return result;
    };
    return mth(hash, [ utf8(canonical(skeleton(roamingNetwork, 'roaming network'))) ]).toString('hex');
}

/** The holders of a trust anchor of its QR code: one array of key @ids each, in their order (TrustTransition.PolicyIdOf). */
function policyOfQRCode(text) {
    const map  = decodeCbor(fromBase45(text.slice('WWCP/TA-2:'.length)));
    const hex  = (key) => Buffer.from(key).toString('hex');
    return { network: map['@id'], holders: map.keys.map(key => Array.isArray(key) ? key.map(hex) : [ hex(key) ]), minConsensus: map.minConsensus, urls: map.urls };
}

/**
 * What of the run does not hold, by design: the counterexamples its READMEs name, whose signature, inclusion or digest
 * is broken - and nothing else. Changed and signed again, the others are broken only where a verifier must find it.
 */
const CHARGY_BROKEN = [
    // POISession: "Container key differs", "End reading changed without signing again".
    'POISession/container-key-conflict.chargy: the ocmfBegin signed with the key of the container',
    'POISession/container-key-conflict.chargy: the ocmfEnd signed with the key of the container',
    'POISession/tampered-end-reading.chargy: the ocmfEnd signed with the key of the container',
    // POIHistory: "the container's single key conflicts with the second key", "Modified commit leaf".
    'POIHistory/key-rotation.chargy: the ocmfEnd signed with the key of the container',
    'POIHistory/tampered-checkpoint.chargy: commit inclusion',
    // POIPrices: "Invalid CPO price signature", "Inclusion's embedded price signature is invalid", "a different
    // original-start digest".
    'POIPrices/invalid-signature.chargy: the signature of a priceStatement',
    'POIPrices/tampered-publication.chargy: the signature of a priceStatement',
    'POIPrices/wrong-session.chargy: start document digest',
    // POIPublication, and its variants in vectors.json: a receipt of another statement, of another signed statement, of
    // another tariff; its source URL changed and not signed again - also of private-source, which therefore is refused
    // for its signature as well.
    'POIPublication/wrong-price.chargy: receipt names a statement',
    'POIPublication/wrong-signed-price.chargy: receipt statement SHA-256',
    'POIPublication/wrong-tariff.chargy: receipt tariff SHA-256',
    'POIPublication/tampered-receipt.chargy: the signature of a pricePublicationReceipt',
    'POIPublication/private-source.chargy: the signature of a pricePublicationReceipt',
    'POIPublication/vectors.json: receipt names a statement',
    'POIPublication/vectors.json: receipt statement SHA-256',
    'POIPublication/vectors.json: receipt tariff SHA-256',
    'POIPublication/vectors.json: the signature of a pricePublicationReceipt',
    'POIPublication/vectors.json: the signature of a pricePublicationReceipt',
    // POITrustTransitions: "an invalid target operational certificate", also in vectors.json; the target URL tampered
    // after both quorums signed.
    'POITrustTransitions/invalid-target-certificate.json: the signature of a certificate',
    'POITrustTransitions/vectors.json: the signature of a certificate',
    'POITrustTransitions/tampered-target-url.json: the signature of a trust transition (old)',
    'POITrustTransitions/tampered-target-url.json: the signature of a trust transition (old)',
    'POITrustTransitions/tampered-target-url.json: the signature of a trust transition (new)',
    'POITrustTransitions/tampered-target-url.json: the signature of a trust transition (new)',
];

/** What the run must hold at least once each, so that an anchor that checks nothing is noticed. */
const CHARGY_HOLDS = [
    ...[ 'key statement', 'certificate', 'attestation', 'checkpoint (roamingNetworkOperator)', 'checkpoint (witness)', 'priceStatement',
         'sessionPriceAgreement', 'pricePublicationReceipt', 'trust transition (old)', 'trust transition (new)' ].map(what => `the signature of a ${what}`),
    'checkpoint id', 'commit id', 'proof root', 'commit inclusion', 'price statement inclusion', 'meter key id', 'the ocmfBegin signed with the key of the container',
    'the ocmfEnd signed with the key of the container', 'start document digest', 'agreement names a statement', 'receipt names a statement',
    'receipt statement SHA-256', 'receipt tariff SHA-256', 'policy id', 'key statement digest', 'provenance', 'shared copy',
];

function anchorTheChargyRun() {

    // The inputs and digests of the extensions, as WWCP_POI3 calculates them: an agreement and a receipt sign what they
    // name but their value, a transition its content with the side, the algorithm and the key of a signature; a receipt
    // binds the canonical JSON of the statement as signed and of the tariff; a policy its URLs as absolute URIs, without
    // trailing slashes, in their ordinal order.
    quoted(`${VERIFIER}/SessionPriceAgreement.cs`, 'The signature input: the canonical JSON of what it names, but its value.', 'the signature input of an agreement');
    quoted(`${VERIFIER}/PricePublication.cs`,      'The signature input: the canonical JSON of what it names, but its value.', 'the signature input of a receipt');
    quoted(`${VERIFIER}/PricePublication.cs`,      'JSON of the complete original price statement, its signature included, and of the complete tariff selected, its', 'what a receipt binds');
    quoted(`${VERIFIER}/TrustTransition.cs`,       'signed["side"]       = Side;', 'that a signature of a transition signs its side');
    quoted(`${VERIFIER}/TrustTransition.cs`,       'WHATWGURL.ForHashing(url.ToString())', 'the URLs of the policy identity');
    quoted(`${VERIFIER}/TrustTransition.cs`,       'Order(StringComparer.Ordinal)', 'the order of the URLs of the policy identity');

    // What holds, by kind; what does not, as `file: what`.
    const verified = {}, broken = [];
    const holds    = (what) => verified[what] = (verified[what] ?? 0) + 1;

    const files = chargyFiles().filter(file => file.endsWith('.json') || file.endsWith('.chargy'));
    const documents = files.map(file => ({ file, json: chargyDocument(file) }));

    // Keys: every COSE key the run names, by its @id; a key that is no COSE key (a meter's SubjectPublicKeyInfo) apart.
    const keys = new Map(), spkis = new Map();
    const collect = (value) => {
        if (Array.isArray(value))
            value.forEach(collect);
        else if (value !== null && typeof value === 'object' && value[RAW] === undefined) {
            if (typeof value['@id'] === 'string' && typeof value.key === 'string') {
                const first = Buffer.from(value.key, 'base64')[0];
                if (first >> 5 === 5) keys.set(value['@id'], value.key);
                else                  spkis.set(value['@id'], value.key);
            }
            Object.values(value).forEach(collect);
        }
    };
    documents.forEach(({ json }) => collect(json));

    const check = (file, what, { algorithm, keyId, value }, input) => {
        const result = verifiesWith(algorithm, keys.get(keyId) ?? fail(`anchor: ${file}: no key ${keyId} of a ${what}`), input, value);
        if      (result === true)  holds(`the signature of a ${what}`);
        else if (result === false) broken.push(`${file}: the signature of a ${what}`);
        else                       fail(`anchor: ${file}: node:crypto does not verify ${algorithm}, the signature of a ${what}`);
    };

    const visit = (file, value, parentKey) => {
        if (Array.isArray(value)) {
            value.forEach(item => visit(file, item, parentKey));
            return;
        }
        if (value === null || typeof value !== 'object' || value[RAW] !== undefined)
            return;
        const context = value['@context'];
        if (context === CONTEXTS.checkpoint) {
            for (const signature of value.signatures ?? [])
                check(file, `checkpoint (${signature.role})`, signature, roleSignatureInput(CONTEXTS.checkpointSignature, signature, 'checkpoint', checkpointAsSigned(value)));
        }
        else if (context === CONTEXTS.commit) {
            for (const signature of value.signatures ?? [])
                check(file, 'commit', signature, roleSignatureInput(CONTEXTS.commitSignature, signature, 'commit', commitAsSigned(value)));
        }
        else if (context === CONTEXTS.priceStatement || context === EXTENSION_CONTEXTS.sessionPriceAgreement || context === EXTENSION_CONTEXTS.pricePublicationReceipt)
            check(file, context.split('/').slice(-2)[0], value, canonical(without(value, 'value')));
        else if (context === EXTENSION_CONTEXTS.trustTransition) {
            for (const signature of value.signatures ?? [])
                check(file, `trust transition (${signature.side})`, signature, canonical({ ...without(value, 'signatures'), side: signature.side, algorithm: signature.algorithm, keyId: signature.keyId }));
        }
        if (value.signingKey !== undefined && value.roamingNetworkOperatorId !== undefined && typeof value.value === 'string')
            check(file, 'certificate', value, certificateSignatureInput(value));
        if (Array.isArray(value.identityKeys) && Array.isArray(value.signatures) && value.roamingNetworkOperatorId !== undefined)
            for (const signature of value.signatures)
                check(file, 'key statement', signature, keyStatementSignatureInput(value, signature));
        if (parentKey === 'attestations')
            check(file, 'attestation', value, attestationSignatureInput(value));
        for (const [ key, item ] of Object.entries(value))
            visit(file, item, key);
    };
    documents.forEach(({ file, json }) => visit(file, json, undefined));

    // Everything else, per document: found by its kind.
    const expect = (file, what, actual, expected) => actual === expected ? holds(what) : broken.push(`${file}: ${what}`);

    const checkpoints = new Map();
    for (const { file, json } of documents)
        for (const checkpoint of all(json, value => value['@context'] === CONTEXTS.checkpoint)) {
            expect(file, 'checkpoint id', checkpointIdOf(checkpoint, 'sha256'), checkpoint['@id']);
            checkpoints.set(checkpoint['@id'], checkpoint);
        }

    const statementDigest = (statement) => sha256(utf8(canonical({ '@context': CONTEXTS.priceStatement, ...without(statement, 'value') })));

    for (const { file, json } of documents) {

        for (const commit of all(json, value => value['@context'] === CONTEXTS.commit))
            expect(file, 'commit id', commitIdOf(commit, identificationHashOf(commit['@id'])), commit['@id']);

        for (const proof of all(json, value => value['@context'] === CONTEXT + 'proof/v1')) {
            const root = rootOfProof(proof.roamingNetwork);
            for (const attestation of proof.attestations ?? [])
                expect(file, 'proof root', root, attestation.eTag?.[3]);
        }

        for (const proof of all(json, value => value['@context'] === CONTEXT + 'checkpointProof/v1')) {
            const checkpoint = checkpoints.get(proof.checkpointId);
            expect(file, 'commit inclusion', rootOfInclusion(hashOf('sha256'), commitLeafOf({ '@id': proof.leaf.commitId, eTags: proof.leaf.eTags, revision: proof.leaf.revision }), numberOf(proof['@index']), numberOf(proof['@size']), proof['@auditPath']), checkpoint?.commits?.['@merkleRoot']);
        }

        for (const proof of all(json, value => value['@context'] === CONTEXT + 'priceStatementProof/v1')) {
            const checkpoint = checkpoints.get(proof.checkpointId);
            expect(file, 'price statement inclusion', rootOfInclusion(hashOf('sha256'), Buffer.from(statementDigest(proof.priceStatement), 'hex'), numberOf(proof['@index']), numberOf(proof['@size']), proof['@auditPath']), checkpoint?.priceStatements?.['@merkleRoot']);
        }

        for (const session of all(json, value => typeof value.ocmfBegin === 'string')) {
            const spki = createPublicKey({ key: Buffer.from(session.publicKey, 'base64'), format: 'der', type: 'spki' });
            for (const which of [ 'ocmfBegin', 'ocmfEnd' ]) {
                const [ , payload, signature ] = /^OCMF\|(.*)\|(\{[^|]*\})$/s.exec(session[which]) ?? fail(`${file}: ${which} is no OCMF`);
                const { SA, SD } = JSON.parse(signature);
                if (SA !== 'ECDSA-secp256r1-SHA256')
                    fail(`anchor: ${file}: ${which} signed with ${SA}`);
                expect(file, `the ${which} signed with the key of the container`, verify('sha256', utf8(payload), { key: spki, dsaEncoding: 'der' }, Buffer.from(SD, 'hex')), true);
            }
            const agreement = session.poiEvidence?.priceEvidence?.agreement;
            if (agreement !== undefined)
                expect(file, 'start document digest', sha256(utf8(session.ocmfBegin)), agreement.startDocumentSHA256);
        }

        for (const evidence of all(json, value => value['@context'] === EXTENSION_CONTEXTS.sessionPriceEvidence)) {
            const digests = new Map((evidence.priceStatements ?? []).map(statement => [ statementDigest(statement), statement ]));
            if (evidence.agreement !== undefined)
                expect(file, 'agreement names a statement', digests.has(evidence.agreement.priceStatementDigest), true);
            for (const receipt of evidence.publicationReceipts ?? []) {
                const statement = digests.get(receipt.priceStatementDigest);
                expect(file, 'receipt names a statement', statement !== undefined, true);
                if (statement !== undefined)
                    expect(file, 'receipt statement SHA-256', sha256(utf8(canonical(statement))), receipt.priceStatementSHA256);
                const tariffs = all(evidence.chargingStationProof, value => value['@id'] === statement?.priceStatus?.chargingTariffId || value['@id'] === evidence.agreement?.chargingTariffId).filter(value => value.currency !== undefined);
                expect(file, 'receipt tariff SHA-256', tariffs.some(tariff => sha256(utf8(canonical(tariff))) === receipt.tariffSHA256), true);
            }
        }

    }

    // The keys of meters, SubjectPublicKeyInfo: each identified by its SHA-256 (sha256-spki).
    for (const [ id, key ] of spkis)
        expect('the run', 'meter key id', sha256(Buffer.from(key, 'base64')), id);

    // Trust transitions: each continues the trust anchor and the key statement of POITrustTransitions/vectors.json.
    const succession = documents.find(({ file }) => file === 'POITrustTransitions/vectors.json').json;
    for (const { file, json } of documents)
        for (const transition of all(json, value => value['@context'] === EXTENSION_CONTEXTS.trustTransition)) {
            expect(file, 'policy id', policyIdOf(succession.anchor), transition.fromPolicyId);
            expect(file, 'key statement digest', keyStatementDigestOf(succession.operator.keyStatement), transition.fromStatementDigest);
        }

    // The hashes of the provenance of each set, and the vector files WWCP_POI.TS and WWCP_POI3 share, byte for byte.
    for (const set of CHARGY_SETS) {
        const provenance = JSON.parse(readChargy(`${set}/provenance.json`));
        for (const [ name, hash ] of Object.entries(provenance.files))
            expect(`${set}/provenance.json`, 'provenance', sha256(readFileSync(join(CHARGY_DIR, set, name))), typeof hash === 'string' ? hash : hash.sha256);
    }
    for (const [ name, fixture ] of Object.entries(SHARED_FIXTURES))
        for (const copy of [ `libs/WWCP_POI.TS/tests/vectors/${name}`, `libs/WWCP_POI/WWCP_POI3_Tests/Vectors/TS/${name}` ])
            expect(copy, 'shared copy', existsSync(join(ROOT, copy)) && readFileSync(join(ROOT, copy)).equals(readFileSync(join(CHARGY_DIR, fixture))), true);

    anchor('what of the run does not hold', JSON.stringify(broken.sort(), null, 1), JSON.stringify([ ...CHARGY_BROKEN ].sort(), null, 1));
    for (const what of CHARGY_HOLDS)
        if (verified[what] === undefined)
            fail(`anchor: nothing of the run checked as ${what}`);

}

/** A document of the run: a file and a JSON pointer into it, read on into a string, which is a JSON document of its own. */
function chargyAt(file, pointer) {
    let value = chargyDocument(file);
    for (const token of pointer === '' ? [] : pointer.slice(1).split('/').map(item => item.replaceAll('~1', '/').replaceAll('~0', '~')))
        value = value?.[Array.isArray(value) ? Number(token) : token] ?? fail(`${file}: the pointer ${pointer} names nothing`);
    return value;
}

/** The identification of a P-256 key of its SubjectPublicKeyInfo as a COSE key (RFC 9679): SHA-256 of {1: 2, -1: 1, -2: x, -3: y}. */
function coseThumbprintOfSPKI(spkiBase64) {
    const spki = Buffer.from(spkiBase64, 'base64');
    if (spki.length !== 91 || spki[26] !== 0x04)
        fail('a meter key that is no uncompressed P-256 SubjectPublicKeyInfo');
    return sha256(Buffer.concat([ Buffer.from('a401022001215820', 'hex'), spki.subarray(27, 59), Buffer.from('225820', 'hex'), spki.subarray(59) ]));
}

// =====================================================================================================================
//  9a. Prices bound to a session, made here: chargy/POIPrices
// =====================================================================================================================
//
// The documents of the prices of a session ChargyWebApp fc513cd made (build-tools/generatePOIPriceExample.mjs, POIPrices),
// made here as it made them, of the same public seeds - the CPO's Ed25519 key 161, the attestation keys 142 and 144, the
// checkpoint keys 42 and 44, the witness 151 -, on POIHistory/archived-session.chargy of the run: every signature
// deterministic, so that the files are generated, not frozen, and drift guarded as the vector files are. Two things are
// not as there: the readings of the meter are signed by a P-256 key of a seed of its own (RFC 6979), not by the published
// test key whose ECDSA signatures differ every time, its key in the container and in the proof of the station with it;
// and two counterexamples show what their README says, which their fixtures no longer do since SPECIFICATION.md says
// otherwise - foreign-tariff a tariff of the pattern {operatorId}*T{suffix}, DE*POI*T2, conditional-price a restriction
// POI defines, maxEnergy. ML-DSA-65 node:crypto signs with randomness: pqc-price stays the one of the run.
//
// Each case is made twice: once with the readings of its fixture and the key of its meter, which must give the fixture
// itself, its JSON as canonical JSON (the anchor); then with the readings signed anew, which is the file written.


/** JSON with its numbers as written: two spaces, LF, a final newline. */
const serializeRaw = (value) => JSON.stringify(value, (_key, item) => item !== null && typeof item === 'object' && item[RAW] !== undefined ? `\u0000raw:${item[RAW]}\u0000` : item, 2)
                                    .replace(/"\\u0000raw:([^"\\]*)\\u0000"/gu, '$1') + '\n';

/** A signature r || s (Base64) as DER, in upper case hex, as OCMF gives it. */
function derOfRaw(rawBase64) {
    const raw     = Buffer.from(rawBase64, 'base64');
    const integer = (bytes) => {
        let value = bytes;
        while (value.length > 1 && value[0] === 0 && value[1] < 0x80)
            value = value.subarray(1);
        if (value[0] >= 0x80)
            value = Buffer.concat([ Buffer.of(0), value ]);
        return Buffer.concat([ Buffer.of(0x02, value.length), value ]);
    };
    const body = Buffer.concat([ integer(raw.subarray(0, 32)), integer(raw.subarray(32)) ]);
    return Buffer.concat([ Buffer.of(0x30, body.length), body ]).toString('hex').toUpperCase();
}

/** The SubjectPublicKeyInfo of an ES256 key of its COSE key (EC2, crv 1): the uncompressed point, in Base64. */
function spkiOfES256(coseKey) {
    const bytes = Buffer.from(coseKey, 'base64');
    return Buffer.concat([ Buffer.from('3059301306072a8648ce3d020106082a8648ce3d030107034200' + '04', 'hex'), bytes.subarray(8, 40), bytes.subarray(43, 75) ]).toString('base64');
}

/** The price statements of a checkpoint in the order of its tree (12.3, RoamingNetworkPriceStatement.InOrder). */
const statementsInOrder = (statements, digest) => [ ...statements ].sort((left, right) => {
    const ordinal = (a, b) => a < b ? -1 : a > b ? 1 : 0;
    return ordinal(left.entityType, right.entityType) || ordinal(left.entityId, right.entityId) || numberOf(left.sequence) - numberOf(right.sequence) || ordinal(digest(left), digest(right));
});

function ownPriceSessions() {

    const SET         = 'POIPrices';
    const original    = parseRaw(readChargy('POIHistory/archived-session.chargy'));
    const provenance  = JSON.parse(readChargy(`${SET}/provenance.json`));
    const START       = Date.parse(provenance.chargingStarted);
    const iso         = (time) => new Date(time).toISOString();
    const raw         = (text) => ({ [RAW]: text });

    const NETWORK     = original.poiEvidence.roamingNetworkId;
    const EVSE        = original.poiEvidence.EVSEId;
    const CPO         = 'DE*POI';
    const TARIFF      = 'DE*POI*T1';
    const SERIAL      = 'CHARGY-POI-METER-001';
    const base        = original.poiEvidence.historicalEvidence.versions[0];
    const baseProof   = base.chargingStationProof;
    const operatorOf  = base.checkpoints[0].operator;

    const seedByte    = (byte) => Buffer.alloc(32, byte).toString('hex');
    const ed          = (byte) => ed25519(seedByte(byte));
    const digestOf    = (statement) => sha256(utf8(canonical({ '@context': CONTEXTS.priceStatement, ...without(statement, 'value') })));

    // The CPO's signing key for price statements, Ed25519 of the seed 161, as the generator of ChargyWebApp names it.
    const cpoKey = (usages = [ 'priceStatements' ]) => {
        const key     = ed(161);
        const coseKey = coseKeyOf(key.publicKey);
        return { algorithm: 'Ed25519', sign: key.sign,
                 json: { '@id': sha256(Buffer.from(coseKey, 'base64')), key: coseKey, usages, notBefore: '2026-01-01T00:00:00.000Z', notAfter: '2030-01-01T00:00:00.000Z' } };
    };

    // The meter: of a seed of its own, its readings signed with the nonces of RFC 6979.
    const meter     = es256(seedOf('CHARGY-POI-METER-001, the meter of the prices of a session'));
    const meterSPKI = spkiOfES256(meter.coseKey);

    /** A reading of the meter, as the generator of ChargyWebApp signs it again: IT, ID and TT set, the rate given. */
    const reading = (ocmf, rate) => {
        const payload = JSON.parse(ocmf.substring(ocmf.indexOf('|') + 1, ocmf.lastIndexOf('|')));
        payload.IT = 'NONE';
        payload.ID = 'ADHOC-PRICE-DEMO';
        payload.TT = `001;EUR;0;${rate};0;0`;
        const text = JSON.stringify(payload);
        return `OCMF|${text}|${JSON.stringify({ SA: 'ECDSA-secp256r1-SHA256', SE: 'hex', SD: derOfRaw(meter.sign(text)) })}`;
    };

    const price = (key, changes = {}) => {
        const value = { '@context': CONTEXTS.priceStatement, roamingNetworkId: NETWORK, entityType: 'EVSE', entityId: EVSE,
                        priceStatus: { prices: [ { chargingTariffId: TARIFF, elements: [ { priceComponents: [ { type: 'ENERGY', price: raw('0.35'), stepSize: 1 } ] } ] } ] },
                        signedAt: iso(START - 300_000), validFrom: iso(START - 60_000), validUntil: iso(START + 300_000), sequence: 0, role: 'chargingStationOperator', signer: CPO,
                        algorithm: key.algorithm, keyId: key.json['@id'], ...changes, value: 'placeholder' };
        return { ...value, value: key.sign(canonical(without(value, 'value'))) };
    };
    const reprice = (statement, key, changes) => price(key, { ...statement, ...changes });

    const agreementOf = (key, statement, begin, changes = {}) => {
        const value = { '@context': EXTENSION_CONTEXTS.sessionPriceAgreement, roamingNetworkId: NETWORK, EVSEId: EVSE, meterSerialNumber: SERIAL, chargingStarted: iso(START),
                        startDocumentSHA256: sha256(utf8(begin)), chargingMode: 'adhoc', chargingTariffId: TARIFF, priceStatementDigest: digestOf(statement),
                        priceBinding: 'fixed-at-start', pricingProfile: 'chargy-gross-rates/v1', role: 'chargingStationOperator', signer: CPO, signedAt: iso(START + 60_000),
                        algorithm: key.algorithm, keyId: key.json['@id'], ...changes };
        return { ...value, value: key.sign(canonical(value)) };
    };

    /** The proof of the station with the key of the CPO, its commit, attestations and checkpoint, naming the statements. */
    const publication = (key, statements, meterKey, further = []) => {

        const proof    = copyOf(baseProof);
        proof.roamingNetwork.chargingStationOperators[0].signingKeys = [ key.json, ...further.map(item => item.json) ];
        if (meterKey !== undefined)
            for (const energyMeter of all(proof.roamingNetwork, value => value.serialNumber === SERIAL))
                energyMeter.publicKeys = [ meterKey ];

        const eTag     = [ 'effectiveTree', 'sha256', 'hex', rootOfProof(proof.roamingNetwork) ];
        const eTags    = [ [ 'json', 'sha256', 'hex', sha256(utf8(canonical(proof.roamingNetwork))) ], [ 'cbor', 'sha256', 'hex', createHash('sha256').update(cborOf(proof.roamingNetwork)).digest('hex') ], eTag ];
        const content  = { '@context': CONTEXTS.commit, roamingNetworkId: NETWORK, revision: 0, eTags };
        const commit   = { '@id': commitIdOf(content, 'sha256'), ...content };
        proof.commitId = commit['@id'];
        proof.revision = 0;
        proof.attestations = baseProof.attestations.map((item, index) => {
            const value = { ...item, commitId: commit['@id'], revision: 0, eTag, value: 'placeholder' };
            return { ...value, value: ed(index === 0 ? 142 : 144).sign(attestationSignatureInput(value)) };
        });

        const ordered  = statementsInOrder(statements, digestOf);
        const at       = iso(START + 86_400_000);
        const body     = { '@context': CONTEXTS.checkpoint, roamingNetworkId: NETWORK, epoch: 1, sequence: 0, commitId: commit['@id'], revision: 0, eTags,
                           commits:         { '@merkleRoot': mth(hashOf('sha256'), [ commitLeafOf(commit) ]).toString('hex'), '@size': 1 },
                           priceStatements: { '@merkleRoot': mth(hashOf('sha256'), ordered.map(statement => Buffer.from(digestOf(statement), 'hex'))).toString('hex'), '@size': ordered.length },
                           createdAt: at };
        const identified = { '@id': checkpointIdOf(body, 'sha256'), ...body };
        const signatures = [ 42, 44, 151 ].map((seed, index) => {
            const signature = { role: index < 2 ? 'roamingNetworkOperator' : 'witness', signer: index < 2 ? operatorOf['@id'] : 'CHARGY-DEMO-WITNESS', signedAt: at, algorithm: 'Ed25519',
                                keyId: index < 2 ? operatorOf.signingKeyCertificates[index].signingKey['@id'] : base.checkpoints[0].checkpoint.signatures[2].keyId };
            return { ...signature, value: ed(seed).sign(roleSignatureInput(CONTEXTS.checkpointSignature, signature, 'checkpoint', checkpointAsSigned(identified))) };
        });
        const checkpoint  = { ...identified, signatures };
        const commitProof = { '@context': CONTEXT + 'checkpointProof/v1', checkpointId: checkpoint['@id'], leaf: { commitId: commit['@id'], eTags, revision: 0 },
                              '@index': 0, '@size': 1, '@auditPath': [] };
        return { proof, commitProof, checkpoints: [ { checkpoint, operator: copyOf(operatorOf) } ] };

    };

    /** A session with the price evidence of a case, its readings given (the anchor) or signed anew with the rate given. */
    const made = ({ usages, statements: editStatements, agreement: editAgreement, missingAgreement = false, rate = '35', missingProof = false, tamperedProof = false, fork = false, consentReceipt, further } = {},
                  readings) => {

        const key        = cpoKey(usages);
        const begin      = readings?.begin ?? reading(original.ocmfBegin, rate);
        const end        = readings?.end   ?? reading(original.ocmfEnd,   rate);
        const meterKey   = readings === undefined ? { '@id': sha256(Buffer.from(meterSPKI, 'base64')), key: meterSPKI } : undefined;
        const statements = editStatements === undefined ? [ price(key) ] : editStatements([ price(key) ], key);
        const published  = publication(key, statements, meterKey, further);
        const selected   = statements[0];
        const checkpoint = published.checkpoints[0].checkpoint;

        const priceProofs = statements.length === 1 ? [ { '@context': CONTEXT + 'priceStatementProof/v1', checkpointId: checkpoint['@id'], priceStatement: selected, '@index': 0, '@size': 1, '@auditPath': [] } ] : [];
        if (tamperedProof)
            priceProofs[0].priceStatement = { ...selected, value: selected.value.slice(0, -4) + 'AAAA' };

        const evidence = { '@context': EXTENSION_CONTEXTS.sessionPriceEvidence, EVSEId: EVSE, chargingStationProof: published.proof, priceStatements: statements,
                           ...(missingAgreement    ? {} : { agreement: agreementOf(key, selected, begin, editAgreement) }),
                           ...(missingProof        ? {} : { priceStatementProofs: priceProofs, checkpoints: published.checkpoints }),
                           ...(consentReceipt === undefined ? {} : { consentReceipt: consentReceipt(key, selected, published.proof) }) };
        const history  = { ...copyOf(original.poiEvidence.historicalEvidence), versions: [ { chargingStationProof: published.proof, commitProof: published.commitProof, checkpoints: published.checkpoints } ] };

        if (fork) {
            const bare      = without(checkpoint, '@id', 'signatures', 'priceStatements');
            const forked    = { '@id': checkpointIdOf(bare, 'sha256'), ...bare };
            const signed    = checkpoint.signatures.filter(signature => signature.role === 'roamingNetworkOperator')
                                                    .map((signature, index) => ({ ...signature, value: ed(index === 0 ? 42 : 44).sign(roleSignatureInput(CONTEXTS.checkpointSignature, signature, 'checkpoint', checkpointAsSigned(forked))) }));
            history.versions[0].commitProof = { ...published.commitProof, checkpointId: forked['@id'] };
            history.versions[0].checkpoints = [ { checkpoint: { ...forked, signatures: signed }, operator: copyOf(operatorOf) } ];
        }

        return { ...copyOf(original), ...(meterKey === undefined ? {} : { publicKey: meterSPKI }), ocmfBegin: begin, ocmfEnd: end,
                 poiEvidence: { ...copyOf(original.poiEvidence), historicalEvidence: history, priceEvidence: evidence } };

    };

    const status   = (statement, edit) => { const priceStatus = copyOf(statement.priceStatus); edit(priceStatus.prices[0]); return { priceStatus }; };
    const element  = (prices) => prices.elements[0];

    // The cases of the generator of ChargyWebApp, by their file; `ownCase` where this one makes it otherwise.
    const CASES = {
        'session-with-price.chargy':    {},
        'missing-agreement.chargy':     { missingAgreement: true },
        'empty-prices.chargy':          { missingAgreement: true, missingProof: true, statements: () => [] },
        'decimal-price.chargy':         { statements: (items, key) => [ reprice(items[0], key, status(items[0], prices => element(prices).priceComponents[0].price = raw('0.3500'))) ] },
        'missing-publication.chargy':   { missingProof: true },
        'invalid-signature.chargy':     { statements: items => [ { ...items[0], value: items[0].value.slice(0, -4) + 'AAAA' } ], missingAgreement: true, missingProof: true },
        'wrong-evse.chargy':            { statements: (items, key) => [ reprice(items[0], key, { entityId: 'DE*POI*E9*1' }) ], missingProof: true },
        'expired-price.chargy':         { statements: (items, key) => [ reprice(items[0], key, { validUntil: iso(START - 1) }) ] },
        'foreign-tariff.chargy':        { statements: (items, key) => [ reprice(items[0], key, status(items[0], prices => prices.chargingTariffId = 'DE*POI*FOREIGN')) ],
                                          ownCase:    (items, key) => [ reprice(items[0], key, status(items[0], prices => prices.chargingTariffId = 'DE*POI*T2')) ] },
        'unauthorized-key.chargy':      { usages: [ 'infrastructure' ] },
        'wrong-session.chargy':         { agreement: { startDocumentSHA256: 'ff'.repeat(32) } },
        'contract-mode.chargy':         { agreement: { chargingMode: 'contract' } },
        'variable-binding.chargy':      { agreement: { priceBinding: 'variable' } },
        'signed-rate-conflict.chargy':  { rate: '65' },
        'tampered-publication.chargy':  { tamperedProof: true },
        'checkpoint-fork.chargy':       { fork: true },
        'split-price-chain.chargy':     { missingProof: true, statements: (items, key) => [ ...items, reprice(items[0], key, status(items[0], prices => element(prices).priceComponents[0].price = raw('0.45'))) ] },
        'broken-price-chain.chargy':    { missingProof: true, statements: (items, key) => [ ...items, reprice(items[0], key, { sequence: 1, previous: 'ff'.repeat(32), validFrom: iso(START - 1000) }) ] },
        'ambiguous-offers.chargy':      { missingProof: true, missingAgreement: true, statements: (items, key) => [ ...items, reprice(items[0], key, { entityType: 'ChargingPool', entityId: 'DE*POI*P1' }) ] },
        'conditional-price.chargy':     { statements: (items, key) => [ reprice(items[0], key, status(items[0], prices => element(prices).restrictions = { max_kwh: raw('5') })) ],
                                          ownCase:    (items, key) => [ reprice(items[0], key, status(items[0], prices => element(prices).restrictions = { maxEnergy: raw('5') })) ] },
    };

    if (Object.keys(CASES).length + 1 !== Object.keys(provenance.files).length || !Object.keys(provenance.files).includes('pqc-price.chargy'))
        fail(`chargy/${SET}: the cases are not those of ${SET} of the run, pqc-price.chargy aside`);

    const documents = {};
    for (const [ file, { ownCase, ...options } ] of Object.entries(CASES)) {
        const fixture = parseRaw(readChargy(`${SET}/${file}`));
        const remade  = canonical(made(options, { begin: fixture.ocmfBegin, end: fixture.ocmfEnd }));
        if (remade !== canonical(fixture))
            fail(`anchor: chargy/${SET}/${file} is not made as the generator of ChargyWebApp made it, of its readings: ${differences(parseRaw(remade), parseRaw(canonical(fixture))).slice(0, 5).join('; ')}`);
        const own = made(ownCase === undefined ? options : { ...options, statements: ownCase });
        for (const which of [ 'ocmfBegin', 'ocmfEnd' ]) {
            const [ , payload, signature ] = /^OCMF\|(.*)\|(\{[^|]*\})$/su.exec(own[which]);
            if (!verify('sha256', utf8(payload), { key: createPublicKey({ key: Buffer.from(meterSPKI, 'base64'), format: 'der', type: 'spki' }), dsaEncoding: 'der' }, Buffer.from(JSON.parse(signature).SD, 'hex')))
                fail(`chargy/${SET}/${file}: node:crypto does not verify its ${which} with the key of its meter`);
        }
        documents[`${SET}/${file}`] = own;
    }

    // Made here alone, of no fixture: a flat fee besides the price of energy, the flat fee without a step size, as a FLAT
    // price component has none - of the simple profile of gross rates since WWCP_POI `c4c3c5a` and WWCP_POI.TS `4ec2191`,
    // which asked a flat fee for a step size before, so that its agreement was "unsupported".
    documents[`${SET}/flat-fee.chargy`] = made({ statements: (items, key) => [ reprice(items[0], key, status(items[0], prices => element(prices).priceComponents.push({ type: 'FLAT', price: raw('1.00') }))) ] });

    // Made here alone, of no fixture: the profile of contracts (WWCP_POI `b414296`, WWCP_POI.TS `f8b3992`) - the agreement
    // of session-with-price.chargy, signed again by the CPO, of a session started through an e-mobility provider of the
    // profile of contracts, of one paid ad hoc of it, and of another charging mode of it.
    documents[`${SET}/contract-profile.chargy`]       = made({ agreement: { chargingMode: 'contract',     pricingProfile: CONTRACT_PROFILE } });
    documents[`${SET}/adhoc-contract-profile.chargy`] = made({ agreement: { chargingMode: 'adhoc',        pricingProfile: CONTRACT_PROFILE } });
    documents[`${SET}/subscription-mode.chargy`]      = made({ agreement: { chargingMode: 'subscription', pricingProfile: CONTRACT_PROFILE } });

    // Made here alone, of no fixture: two price statements of the EVSE, of sequence 1 and 1,000,001 - or 1,000,002 or 2,000,000 - the
    // agreement of the later one (P7): a station proof whose price statements advance by more than 1,000,000 a server
    // would not have taken, so that no price of it is current.
    const sequenced = (later) => made({ missingProof: true, statements: (items, key) => [ reprice(items[0], key, { sequence: later, previous: 'ff'.repeat(32) }),
                                                                                         reprice(items[0], key, { sequence: 1, previous: 'ee'.repeat(32), validFrom: iso(START - 120_000) }) ] });
    // Made here alone, of no fixture: contract-mode.chargy without its publication (P11), a price unsupported and unpublished.
    documents[`${SET}/contract-mode-unpublished.chargy`] = made({ agreement: { chargingMode: 'contract' }, missingProof: true });
    documents[`${SET}/price-sequence-advance.chargy`] = sequenced(1_000_001);
    documents[`${SET}/price-sequence-gap.chargy`]     = sequenced(2_000_000);
    documents[`${SET}/price-sequence-gap-1000001.chargy`] = sequenced(1_000_002);

    // Customer consent receipts (SPECIFICATION.md, section 14.9): deterministic ephemeral Ed25519 customer key (seed 171)
    // and EMSP keys (seeds 172/173), countersigned before chargingStarted by the CPO or EMSP.
    const ephemeralOf = (byte) => {
        const k  = ed(byte);
        const ck = coseKeyOf(k.publicKey);
        return { algorithm: 'Ed25519', sign: k.sign, json: { '@id': sha256(Buffer.from(ck, 'base64')), key: ck } };
    };
    const partyKeyOf = (byte, usages) => {
        const k  = ed(byte);
        const ck = coseKeyOf(k.publicKey);
        return { algorithm: 'Ed25519', sign: k.sign,
                 json: { '@id': sha256(Buffer.from(ck, 'base64')), key: ck, ...(usages === undefined ? {} : { usages }),
                         notBefore: '2026-01-01T00:00:00.000Z', notAfter: '2030-01-01T00:00:00.000Z' } };
    };
    const driverEph   = ephemeralOf(171);
    const empSignKey  = partyKeyOf(172, [ 'priceStatements', 'tariffs' ]);
    const empIdKey    = partyKeyOf(173);
    const NONCE       = '00112233445566778899aabbccddeeff';
    const CONSENT_AT  = iso(START - 20_000);
    const CONSENT_END = iso(START + 280_000);
    const COUNTER_AT  = iso(START - 19_000);

    const buildConsentReceipt = ({ eph = driverEph, counter, role = 'chargingStationOperator', signer = CPO,
                                   tariffObj, statementObj, offerObj,
                                   consentChanges = {}, receiptChanges = {}, tamperCustomer = false, tamperCounter = false }) => {
        const consentUnsigned = {
            '@context':         EXTENSION_CONTEXTS.customerConsent,
            roamingNetworkId:   NETWORK,
            EVSEId:             EVSE,
            chargingMode:       'adhoc',
            ...(tariffObj    === undefined ? {} : { chargingTariffId: tariffObj['@id'], tariffSHA256: sha256(utf8(canonical(tariffObj))) }),
            ...(statementObj === undefined ? {} : { priceStatementDigest: digestOf(statementObj), priceStatementSHA256: sha256(utf8(canonical(statementObj))) }),
            ...(offerObj     === undefined ? {} : { chargingTariffOfferId: offerObj['@id'], offerSHA256: sha256(utf8(canonical(offerObj))) }),
            nonce:              NONCE,
            ephemeralKey:       eph.json,
            consentedAt:        CONSENT_AT,
            notAfter:           CONSENT_END,
            algorithm:          eph.algorithm,
            ...consentChanges,
        };
        const customerSig   = eph.sign(canonical(consentUnsigned));
        const consentSigned = { ...consentUnsigned, value: tamperCustomer ? customerSig.slice(0, -4) + 'AAAA' : customerSig };
        const receiptUnsigned = {
            '@context':       EXTENSION_CONTEXTS.customerConsentReceipt,
            consent:          consentSigned,
            role,
            signer,
            countersignedAt:  COUNTER_AT,
            algorithm:        counter.algorithm,
            keyId:            counter.json['@id'],
            ...receiptChanges,
        };
        const counterSig = counter.sign(canonical(receiptUnsigned));
        return { ...receiptUnsigned, value: tamperCounter ? counterSig.slice(0, -4) + 'AAAA' : counterSig };
    };

    const tariffOfProof = (proof) => proof.roamingNetwork.chargingStationOperators[0].chargingTariffs.find(item => item['@id'] === TARIFF);

    documents[`${SET}/consent-valid.chargy`] = made({
        consentReceipt: (key, selected, proof) => buildConsentReceipt({ counter: key, tariffObj: tariffOfProof(proof), statementObj: selected }),
    });
    documents[`${SET}/consent-cpo-key.chargy`] = made({
        consentReceipt: (key, selected, proof) => buildConsentReceipt({
            eph: { algorithm: key.algorithm, sign: key.sign, json: { '@id': key.json['@id'], key: key.json.key } },
            counter: key, tariffObj: tariffOfProof(proof), statementObj: selected,
        }),
    });
    documents[`${SET}/consent-rno-key.chargy`] = made({
        consentReceipt: (key, selected, proof) => {
            const rnoSign = operatorOf.signingKeyCertificates[0].signingKey;
            return buildConsentReceipt({
                eph: { algorithm: 'Ed25519', sign: ed(42).sign, json: { '@id': rnoSign['@id'], key: rnoSign.key } },
                counter: key, tariffObj: tariffOfProof(proof), statementObj: selected,
            });
        },
    });
    documents[`${SET}/consent-after-start.chargy`] = made({
        consentReceipt: (key, selected, proof) => buildConsentReceipt({
            counter: key, tariffObj: tariffOfProof(proof), statementObj: selected,
            receiptChanges: { countersignedAt: iso(START + 1_000) },
        }),
    });
    documents[`${SET}/consent-expired-before-start.chargy`] = made({
        consentReceipt: (key, selected, proof) => buildConsentReceipt({
            counter: key, tariffObj: tariffOfProof(proof), statementObj: selected,
            consentChanges: { consentedAt: iso(START - 120_000), notAfter: iso(START - 1_000) },
            receiptChanges: { countersignedAt: iso(START - 60_000) },
        }),
    });
    documents[`${SET}/consent-wrong-price.chargy`] = made({
        consentReceipt: (key, selected, proof) => buildConsentReceipt({
            counter: key, tariffObj: tariffOfProof(proof),
            statementObj: reprice(selected, key, status(selected, prices => element(prices).priceComponents[0].price = raw('0.29'))),
        }),
    });
    documents[`${SET}/consent-mode-mismatch.chargy`] = made({
        consentReceipt: (key, selected, proof) => buildConsentReceipt({
            counter: key, tariffObj: tariffOfProof(proof), statementObj: selected,
            consentChanges: { chargingMode: 'contract' },
        }),
    });
    documents[`${SET}/consent-tampered-customer.chargy`] = made({
        consentReceipt: (key, selected, proof) => buildConsentReceipt({
            counter: key, tariffObj: tariffOfProof(proof), statementObj: selected, tamperCustomer: true,
        }),
    });
    documents[`${SET}/consent-tampered-counter.chargy`] = made({
        consentReceipt: (key, selected, proof) => buildConsentReceipt({
            counter: key, tariffObj: tariffOfProof(proof), statementObj: selected, tamperCounter: true,
        }),
    });

    const validReceipt = documents[`${SET}/consent-valid.chargy`].poiEvidence.priceEvidence.consentReceipt;
    const validProof   = documents[`${SET}/consent-valid.chargy`].poiEvidence.priceEvidence.chargingStationProof;
    const validStmt    = documents[`${SET}/consent-valid.chargy`].poiEvidence.priceEvidence.priceStatements[0];
    const validTariff  = tariffOfProof(validProof);
    const defaultKey   = cpoKey();

    const empOffer = {
        '@id':                        'gdf-roaming-flat',
        name:                         { en: 'GDF Roaming' },
        chargingTariff:               { currency: 'EUR', elements: [ { priceComponents: [ { type: 'ENERGY', price: raw('0.39'), stepSize: 1 } ] } ] },
        chargingStationOperatorIds:   [ CPO ],
        created:                      '2026-01-01T00:00:00.000Z',
        lastChange:                   '2026-01-01T00:00:00.000Z',
    };
    const empProvider = {
        '@id':         'DE-GDF',
        name:          { en: 'GDF Mobility' },
        signingKeys:   [ empSignKey.json ],
        identityKeys:  [ empIdKey.json ],
        created:       '2026-01-01T00:00:00.000Z',
        lastChange:    '2026-01-01T00:00:00.000Z',
    };
    const empReceipt = buildConsentReceipt({
        counter:        empSignKey,
        role:           'eMobilityProvider',
        signer:         'DE-GDF',
        offerObj:       empOffer,
        consentChanges: { chargingMode: 'contract', eMobilityProviderId: 'DE-GDF' },
    });

    documents[`${SET}/consent-vectors.json`] = {
        driverPinPolicy:            { expectedEphemeralKeyThumbprint: driverEph.json['@id'] },
        receiptPinPolicy:           { expectedReceiptSHA256: sha256(utf8(canonical(validReceipt))) },
        wrongPinPolicy:             { expectedEphemeralKeyThumbprint: 'aa'.repeat(32) },
        invalidHexPolicy:           { expectedEphemeralKeyThumbprint: 'not-64-hex' },
        empProvider,
        empOffer,
        empReceipt,
        windowTooLong:              buildConsentReceipt({ counter: defaultKey, tariffObj: validTariff, statementObj: validStmt, consentChanges: { notAfter: iso(START - 20_000 + 901_000) } }),
        ephemeralHolder:            buildConsentReceipt({ counter: defaultKey, tariffObj: validTariff, statementObj: validStmt, consentChanges: { ephemeralKey: { ...driverEph.json, holder: 'Alice' } } }),
        shortNonce:                 buildConsentReceipt({ counter: defaultKey, tariffObj: validTariff, statementObj: validStmt, consentChanges: { nonce: '00112233445566778899aabbccddee' } }),
        adhocWithProvider:          buildConsentReceipt({ counter: defaultKey, tariffObj: validTariff, statementObj: validStmt, consentChanges: { eMobilityProviderId: 'DE-GDF' } }),
        empWrongSigner:             buildConsentReceipt({ counter: empSignKey, role: 'eMobilityProvider', signer: 'DE-GDF', offerObj: empOffer, consentChanges: { chargingMode: 'contract', eMobilityProviderId: 'NL-TNM' } }),
        countersignedOutsideWindow: buildConsentReceipt({ counter: defaultKey, tariffObj: validTariff, statementObj: validStmt, receiptChanges: { countersignedAt: iso(START - 21_000) } }),
    };

    // Generalized meter-key binding and historical meter evidence (SPECIFICATION.md, sections 8.8 point 1, 14.1 and 14.2):
    // deterministic multi-curve, Ed25519, ML-DSA-65, X.509 certificateChain, CA root and station-level signer fixtures.
    const { meterKeys, certificateChains, refusedKeys } = buildMeterKeyVectors(original);
    documents[`${SET}/meter-key-vectors.json`]         = meterKeys;
    documents[`${SET}/meter-certificate-chains.json`]  = certificateChains;
    documents[REFUSED_METER_KEYS_FILE]                 = refusedKeys;

    // What a reader and a verifier refuse of historical meter evidence (14.2), and what they take beside it.
    const historyOf = (name) => parseRaw(readChargy(`POIHistory/${name}.chargy`)).poiEvidence.historicalEvidence;
    documents[HISTORICAL_EVIDENCE_FILE] = historicalEvidenceDocuments({ archived: historyOf('archived-session'), plain: historyOf('missing-checkpoint'), rotation: historyOf('key-rotation') });

    // Witness publication policies and receipts (14.6): what they are refused for, and which receipts count.
    const published = parseRaw(readChargy('POIPublication/session-before-start.chargy')).poiEvidence.priceEvidence;
    documents[PRICE_PUBLICATION_FILE] = pricePublicationDocument({ evidence: published, policy: JSON.parse(readChargy('POIPublication/witness-policy.json')), start: JSON.parse(readChargy('POIPublication/provenance.json')).chargingStarted });

    // Session price evidence and agreements (14.4, 14.5): session-with-price.chargy, its station proof giving further keys of the CPO.
    documents[SESSION_PRICE_FILE] = sessionPriceDocument({ evidence: made({ further: furtherKeys(iso(START)) }).poiEvidence.priceEvidence, start: iso(START), evaluatedAt: provenance.evaluatedAt });

    // Customer consent receipts (14.9), verified with the station proof and the price statement of the same evidence.
    documents[CUSTOMER_CONSENT_FILE] = customerConsentDocument({ evidence: documents[SESSION_PRICE_FILE].evidences.valid, start: iso(START) });

    // The transitions WWCP_POI.TS and WWCP_POI3 share, the certificates of the next operator in their order (D112).
    const shared = documents[SHARED_TRANSITION_FILE] = sharedTransitions(chargyAt('POITrustTransitions/vectors.json', ''));

    // Made here alone, of no fixture (P2): policy-transition.json of POITrustTransitions, its next operator given customData
    // of nested arrays of zeros, both quorums signing it again (Ed25519 of the seeds 41/43 and 51/53, as the run signed it,
    // anchored first: signing the transition again gives its signatures). Within 2 MiB canonically, it exceeds 2,097,152
    // bytes indented by two spaces - or, of fewer zeros, stays within them. Written compactly: COMPACT_DOCUMENTS.
    {
        const TRANSITION = 'POITrustTransitions/policy-transition.json';
        const original   = chargyAt(TRANSITION, '');
        const inputOf    = (value, signature) => canonical({ ...without(value, 'signatures'), side: signature.side, algorithm: signature.algorithm, keyId: signature.keyId });
        const seedOf     = new Map(original.signatures.map(signature => [ signature.keyId, [ 41, 43, 51, 53 ].find(seed => ed(seed).sign(inputOf(original, signature)) === signature.value) ?? fail(`${TRANSITION}: a signature of ${signature.keyId} of no seed of 41, 43, 51 and 53`) ]));
        const signed     = (value) => ({ ...value, signatures: value.signatures.map(signature => ({ ...signature, value: ed(seedOf.get(signature.keyId)).sign(inputOf(value, signature)) })) });
        anchor(`${TRANSITION}, signed again`, canonical(signed(original)), canonical(original));
        const LIMIT      = 2_097_152, DEPTH = 30;
        const padded     = (zeros) => {
            let nested = new Array(zeros).fill(0);
            for (let level = 1; level < DEPTH; level++)
                nested = [ nested ];
            return signed({ ...original, toOperator: { ...shared.targetOperator, customData: { padding: nested } } });
        };
        const indented   = (value) => Buffer.byteLength(JSON.stringify(value, null, 2), 'utf8');
        const excessive  = padded(34_000), within = padded(30_000);
        if (!(Buffer.byteLength(canonical(excessive), 'utf8') <= LIMIT && indented(excessive) > LIMIT && indented(within) <= LIMIT))
            fail(`P2: ${Buffer.byteLength(canonical(excessive), 'utf8')} bytes canonically, ${indented(excessive)} and ${indented(within)} indented, not within, beyond and within ${LIMIT}`);
        documents['POIPrices/trust-transition-excessive.json'] = excessive;
        documents['POIPrices/trust-transition-padded.json']    = within;
    }

    // Trust transitions (13.3): those of POITrustTransitions changed and signed again.
    documents[TRUST_TRANSITION_FILE] = trustTransitionDocument(shared);

    return documents;

}

/** The documents made here written compactly, as their canonical JSON and a final newline: indented, they would be large. */
const COMPACT_DOCUMENTS = new Set([ HISTORICAL_EVIDENCE_FILE, PRICE_PUBLICATION_FILE, SESSION_PRICE_FILE, CUSTOMER_CONSENT_FILE, TRUST_TRANSITION_FILE, REFUSED_METER_KEYS_FILE, 'POIPrices/trust-transition-excessive.json', 'POIPrices/trust-transition-padded.json' ]);

function buildMeterKeyVectors(archivedOriginal) {

    const sessionDoc      = parseRaw(readChargy('POISession/completed-session-with-evse-proof.chargy'));
    const sessionProv     = JSON.parse(readChargy('POISession/provenance.json'));
    const baseSessionProof = sessionDoc.poiEvidence.chargingStationProof;

    const edKeyPair = (byte) => {
        const priv = createPrivateKey({
            key:    Buffer.concat([ Buffer.from('302e020100300506032b657004220420', 'hex'), Buffer.alloc(32, byte) ]),
            format: 'der',
            type:   'pkcs8',
        });
        const spki = createPublicKey(priv).export({ format: 'der', type: 'spki' });
        const raw  = spki.subarray(12);
        const cose = Buffer.concat([ Buffer.from('a301012006215820', 'hex'), raw ]);
        return {
            priv,
            pub:          createPublicKey(priv),
            spkiDer:      spki,
            spkiBase64:   spki.toString('base64'),
            spkiId:       sha256(spki),
            coseBase64:   cose.toString('base64'),
            coseId:       sha256(cose),
            signBytes:    (buf) => sign(null, buf, priv),
        };
    };

    const derTLV = (tag, ...parts) => {
        const body = Buffer.concat(parts);
        if (body.length < 0x80)  return Buffer.concat([ Buffer.of(tag, body.length), body ]);
        if (body.length < 0x100) return Buffer.concat([ Buffer.of(tag, 0x81, body.length), body ]);
        return Buffer.concat([ Buffer.of(tag, 0x82, (body.length >> 8) & 0xff, body.length & 0xff), body ]);
    };

    const CURVES = {
        p384: {
            oidDer: Buffer.from('06052b81040022', 'hex'),
            coseHeader: Buffer.from('a401022002215830', 'hex'),
            coseYHeader: Buffer.from('225830', 'hex'),
            size: 48,
            p:  0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffffn,
            a:  0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000fffffffcn,
            n:  0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973n,
            G: [ 0xaa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7n,
                 0x3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5fn ],
        },
        bp256r1: {
            oidDer: Buffer.from('06092b2403030208010107', 'hex'),
            coseHeader: Buffer.from('a4010220190100215820', 'hex'),
            coseYHeader: Buffer.from('225820', 'hex'),
            size: 32,
            p:  0xa9fb57dba1eea9bc3e660a909d838d726e3bf623d52620282013481d1f6e5377n,
            a:  0x7d5a0975fc2c3057eef67530417affe7fb8055c126dc5c6ce94a4b44f330b5d9n,
            n:  0xa9fb57dba1eea9bc3e660a909d838d718c397aa3b561a6f7901e0e82974856a7n,
            G: [ 0x8bd2aeb9cb7e57cb2c4b482ffc81b7afb9de27e1e3bd23c23a4453bd9ace3262n,
                 0x547ef835c3dac4fd97f8461a14611dc9c27745132ded8e545c1d54c72f046997n ],
        },
        p192r1: {
            oidDer: Buffer.from('06082a8648ce3d030101', 'hex'),
            coseHeader: null,
            coseYHeader: null,
            size: 24,
            p:  0xfffffffffffffffffffffffffffffffeffffffffffffffffn,
            a:  0xfffffffffffffffffffffffffffffffefffffffffffffffcn,
            n:  0xffffffffffffffffffffffff99def836146bc9b1b4d22831n,
            G: [ 0x188da80eb03090f67cbf20eb43a18800f4ff0afd82ff1012n,
                 0x07192b95ffc8da78631011ed6b24cdd573f977a11e794811n ],
        },
    };

    const curveAdd = (curve, P, Q) => {
        if (P === null) return Q;
        if (Q === null) return P;
        if (P[0] === Q[0] && modulo(P[1] + Q[1], curve.p) === 0n)
            return null;
        const lambda = P[0] === Q[0]
                           ? modulo(3n * P[0] * P[0] + curve.a, curve.p) * inverse(modulo(2n * P[1], curve.p), curve.p) % curve.p
                           : modulo(Q[1] - P[1], curve.p) * inverse(modulo(Q[0] - P[0], curve.p), curve.p) % curve.p;
        const x = modulo(lambda * lambda - P[0] - Q[0], curve.p);
        return [ x, modulo(lambda * (P[0] - x) - P[1], curve.p) ];
    };

    const curveTimes = (curve, k) => [ ...k.toString(2) ].reduce((sum, bit) => bit === '1' ? curveAdd(curve, curveAdd(curve, sum, sum), curve.G) : curveAdd(curve, sum, sum), null);

    const ecMaterialOf = (curve, label) => {
        const d      = modulo(bigintOf(Buffer.from(seedOf(label), 'hex')), curve.n - 1n) + 1n;
        const [ x, y ] = curveTimes(curve, d);
        const xBytes = bytesOf(x, curve.size);
        const yBytes = bytesOf(y, curve.size);
        const algSeq = derTLV(0x30, Buffer.from('06072a8648ce3d0201', 'hex'), curve.oidDer);
        const spkiUncompressed = derTLV(0x30, algSeq, derTLV(0x03, Buffer.of(0x00, 0x04), xBytes, yBytes));
        const spkiCompressed   = derTLV(0x30, algSeq, derTLV(0x03, Buffer.of(0x00, (y & 1n) === 1n ? 0x03 : 0x02), xBytes));
        // Independently verify that OpenSSL / node:crypto accepts the generated SPKI DER
        createPublicKey({ key: spkiUncompressed, format: 'der', type: 'spki' });
        createPublicKey({ key: spkiCompressed,   format: 'der', type: 'spki' });
        const cose = curve.coseHeader === null ? null : Buffer.concat([ curve.coseHeader, xBytes, curve.coseYHeader, yBytes ]);
        return {
            spkiDer:            spkiUncompressed,
            spkiBase64:         spkiUncompressed.toString('base64'),
            spkiId:             sha256(spkiUncompressed),
            compressedBase64:   spkiCompressed.toString('base64'),
            compressedId:       sha256(spkiCompressed),
            coseBase64:         cose === null ? null : cose.toString('base64'),
            coseId:             cose === null ? sha256(spkiUncompressed) : sha256(cose),
        };
    };

    // Deterministic X.509 v3 certificate builder signed with Ed25519 (RFC 5280 + RFC 8410) and verified with node:crypto
    const x509NameCN = (cn) => {
        const cnBytes = utf8(cn);
        return derTLV(0x30, derTLV(0x31, derTLV(0x30, Buffer.from('0603550403', 'hex'), derTLV(0x0c, cnBytes))));
    };
    const utcTimeDer = (isoText) => {
        const d   = new Date(isoText);
        const pad = (n) => String(n).padStart(2, '0');
        const txt = `${pad(d.getUTCFullYear() % 100)}${pad(d.getUTCMonth() + 1)}${pad(d.getUTCDate())}${pad(d.getUTCHours())}${pad(d.getUTCMinutes())}${pad(d.getUTCSeconds())}Z`;
        return derTLV(0x17, utf8(txt));
    };
    const buildEd25519X509 = ({ serialByte, issuerCN, subjectCN, notBefore, notAfter, spkiDer, isCA, keyUsageBitString, signer }) => {
        const edAlg = Buffer.from('300506032b6570', 'hex');
        const bcVal = isCA ? derTLV(0x30, Buffer.from('0101ff', 'hex')) : Buffer.from('3000', 'hex');
        const bcExt = derTLV(0x30, Buffer.from('0603551d13', 'hex'), Buffer.from('0101ff', 'hex'), derTLV(0x04, bcVal));
        const kuExt = derTLV(0x30, Buffer.from('0603551d0f', 'hex'), Buffer.from('0101ff', 'hex'), derTLV(0x04, derTLV(0x03, keyUsageBitString)));
        const tbs = derTLV(
            0x30,
            Buffer.from('a003020102', 'hex'),
            Buffer.of(0x02, 0x01, serialByte),
            edAlg,
            x509NameCN(issuerCN),
            derTLV(0x30, utcTimeDer(notBefore), utcTimeDer(notAfter)),
            x509NameCN(subjectCN),
            spkiDer,
            derTLV(0xa3, derTLV(0x30, bcExt, kuExt)),
        );
        const sig  = signer.signBytes(tbs);
        const cert = derTLV(0x30, tbs, edAlg, derTLV(0x03, Buffer.of(0x00), sig));
        if (!new X509Certificate(cert).verify(signer.pub))
            fail(`meter-key-vectors: node:crypto failed to verify generated X.509 certificate '${subjectCN}'`);
        return cert.toString('base64');
    };

    const reattestAt = (baseProof, editFn, signerSeeds = [ 42, 44 ]) => {
        const proof = copyOf(baseProof);
        editFn(proof);
        const eTag = [ 'effectiveTree', 'sha256', 'hex', rootOfProof(proof.roamingNetwork) ];
        const eTags = [
            [ 'json', 'sha256', 'hex', sha256(utf8(canonical(proof.roamingNetwork))) ],
            [ 'cbor', 'sha256', 'hex', createHash('sha256').update(cborOf(proof.roamingNetwork)).digest('hex') ],
            eTag,
        ];
        const content  = { '@context': CONTEXTS.commit, roamingNetworkId: proof.roamingNetwork['@id'], revision: 2, eTags };
        const commitId = commitIdOf(content, 'sha256');
        proof.commitId = commitId;
        proof.revision = 2;
        proof.attestations = baseProof.attestations.map((item, index) => {
            const unsigned = { ...item, commitId, revision: 2, eTag, value: 'placeholder' };
            return { ...unsigned, value: edKeyPair(signerSeeds[index]).signBytes(utf8(attestationSignatureInput(unsigned))).toString('base64') };
        });
        return { proof, eTags, commitId };
    };

    const stationEntityOf = (proof) => proof.roamingNetwork.chargingStationOperators[0].chargingPools[0].chargingStations['@leaves'][0]['@entity'];
    const evseMeterOf     = (proof) => stationEntityOf(proof).EVSEs[0].energyMeter;

    // 1. Existing P-256 meter key converted to canonical COSE_Key format
    const baseP256SPKI = Buffer.from(sessionDoc.publicKey, 'base64');
    const baseP256COSE = Buffer.concat([ Buffer.from('a401022001215820', 'hex'), baseP256SPKI.subarray(27, 59), Buffer.from('225820', 'hex'), baseP256SPKI.subarray(59) ]);
    const p256CoseEntry = { '@id': sha256(baseP256COSE), key: baseP256COSE.toString('base64') };

    // 2. Curve & PQC materials
    const p384Mat   = ecMaterialOf(CURVES.p384,    'CHARGY-POI-METER-P384-2026');
    const bp256Mat  = ecMaterialOf(CURVES.bp256r1, 'CHARGY-POI-METER-BP256R1-2026');
    const bp256Aux  = ecMaterialOf(CURVES.bp256r1, 'CHARGY-POI-METER-BP256R1-AUX-2026');
    const p192Mat   = ecMaterialOf(CURVES.p192r1,  'CHARGY-POI-METER-SECP192R1-2026');
    const stationEd = edKeyPair(181);

    // Public ML-DSA-65 test key frozen in POIPrices/pqc-price.chargy
    const pqcFrozenCoseText = parseRaw(readChargy('POIPrices/pqc-price.chargy')).poiEvidence.priceEvidence.chargingStationProof.roamingNetwork.chargingStationOperators[0].signingKeys[0].key;
    const pqcCoseBytes      = Buffer.from(pqcFrozenCoseText, 'base64');
    const pqcPubBytes       = decodeCbor(pqcCoseBytes)[-1];
    const pqcSPKIBytes      = Buffer.concat([ Buffer.from(ML_DSA_SPKI[-49], 'hex'), pqcPubBytes ]);
    const mldsaSPKIEntry    = { '@id': sha256(pqcSPKIBytes), key: pqcSPKIBytes.toString('base64') };
    const mldsaCOSEEntry    = { '@id': sha256(pqcCoseBytes), key: pqcFrozenCoseText };

    // Deterministic 2048-bit RSA SPKI (product of RFC 2409 Oakley Group 2 and RFC 5114 2.1 1024-bit safe primes, e = 65537)
    const rsaP1 = BigInt('0xFFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381FFFFFFFFFFFFFFFF');
    const rsaP2 = BigInt('0xB10B8F96A080E01DDE92DE5EAE5D54EC52C99FBCFB06A3C69A6A9DCA52D23B616073E28675A23D189838EF1E2EE652C013ECB4AEA906112324975C3CD49B83BFACCBDD7D90C4BD7098488E9C219A73724EFFD6FAE5644738FAA31A4FF55BCCC0A151AF5F0DC8B4BD45BF37DF365C1A65E68CFDA76D4DA708DF1FB2BC2E4A4371');
    const rsaModBytes = Buffer.concat([ Buffer.of(0x00), bytesOf(rsaP1 * rsaP2, 256) ]);
    const rsaPubInner = derTLV(0x30, derTLV(0x02, rsaModBytes), Buffer.from('0203010001', 'hex'));
    const rsaSPKIDer  = derTLV(0x30, Buffer.from('300d06092a864886f70d0101010500', 'hex'), derTLV(0x03, Buffer.of(0x00), rsaPubInner));
    createPublicKey({ key: rsaSPKIDer, format: 'der', type: 'spki' });
    const rsaSPKIEntry = { '@id': sha256(rsaSPKIDer), key: rsaSPKIDer.toString('base64') };

    // 3. Deterministic X.509 certificates (CA keyCertSign|cRLSign = 0x01,0x06; leaf digitalSignature = 0x07,0x80; leaf keyEncipherment-only = 0x05,0x20)
    const metrologyCA = edKeyPair(182);
    const foreignCA   = edKeyPair(183);
    const nonCAIssuer = edKeyPair(184);

    const metrologyRootCert = buildEd25519X509({
        serialByte: 1, issuerCN: 'PTB Metrology Root CA', subjectCN: 'PTB Metrology Root CA',
        notBefore: '2026-01-01T00:00:00.000Z', notAfter: '2030-01-01T00:00:00.000Z',
        spkiDer: metrologyCA.spkiDer, isCA: true, keyUsageBitString: Buffer.of(0x01, 0x06), signer: metrologyCA,
    });
    const foreignRootCert = buildEd25519X509({
        serialByte: 2, issuerCN: 'Unrelated Vendor Root CA', subjectCN: 'Unrelated Vendor Root CA',
        notBefore: '2026-01-01T00:00:00.000Z', notAfter: '2030-01-01T00:00:00.000Z',
        spkiDer: foreignCA.spkiDer, isCA: true, keyUsageBitString: Buffer.of(0x01, 0x06), signer: foreignCA,
    });
    const nonCACert = buildEd25519X509({
        serialByte: 3, issuerCN: 'PTB Metrology Root CA', subjectCN: 'Non-CA Device Certificate',
        notBefore: '2026-01-01T00:00:00.000Z', notAfter: '2030-01-01T00:00:00.000Z',
        spkiDer: nonCAIssuer.spkiDer, isCA: false, keyUsageBitString: Buffer.of(0x07, 0x80), signer: metrologyCA,
    });
    const validP192LeafCert = buildEd25519X509({
        serialByte: 4, issuerCN: 'PTB Metrology Root CA', subjectCN: 'CHARGY-POI-METER-001',
        notBefore: '2026-01-01T00:00:00.000Z', notAfter: '2028-01-01T00:00:00.000Z',
        spkiDer: p192Mat.spkiDer, isCA: false, keyUsageBitString: Buffer.of(0x07, 0x80), signer: metrologyCA,
    });
    const validBP256LeafCert = buildEd25519X509({
        serialByte: 5, issuerCN: 'PTB Metrology Root CA', subjectCN: 'STATION-EDL40-METER-01',
        notBefore: '2026-01-01T00:00:00.000Z', notAfter: '2028-01-01T00:00:00.000Z',
        spkiDer: bp256Mat.spkiDer, isCA: false, keyUsageBitString: Buffer.of(0x07, 0x80), signer: metrologyCA,
    });
    const expiredLeafCert = buildEd25519X509({
        serialByte: 6, issuerCN: 'PTB Metrology Root CA', subjectCN: 'CHARGY-POI-METER-001',
        notBefore: '2026-01-01T00:00:00.000Z', notAfter: '2026-10-01T00:00:00.000Z',
        spkiDer: p192Mat.spkiDer, isCA: false, keyUsageBitString: Buffer.of(0x07, 0x80), signer: metrologyCA,
    });
    const noDigitalSigLeafCert = buildEd25519X509({
        serialByte: 7, issuerCN: 'PTB Metrology Root CA', subjectCN: 'CHARGY-POI-METER-001',
        notBefore: '2026-01-01T00:00:00.000Z', notAfter: '2028-01-01T00:00:00.000Z',
        spkiDer: p192Mat.spkiDer, isCA: false, keyUsageBitString: Buffer.of(0x05, 0x20), signer: metrologyCA,
    });
    const issuedByNonCALeafCert = buildEd25519X509({
        serialByte: 8, issuerCN: 'Non-CA Device Certificate', subjectCN: 'CHARGY-POI-METER-001',
        notBefore: '2026-01-01T00:00:00.000Z', notAfter: '2028-01-01T00:00:00.000Z',
        spkiDer: p192Mat.spkiDer, isCA: false, keyUsageBitString: Buffer.of(0x07, 0x80), signer: nonCAIssuer,
    });

    // 4. Re-attested station proofs for each scenario
    const p256CoseProof = reattestAt(baseSessionProof, p => {
        evseMeterOf(p).publicKeys = [ p256CoseEntry ];
    }).proof;

    const p384Proof = reattestAt(baseSessionProof, p => {
        evseMeterOf(p).publicKeys = [ { '@id': p384Mat.spkiId, key: p384Mat.spkiBase64 } ];
    }).proof;

    // A declared algorithm of a measurement key (P12): the one of the key in the names of the specification, ECDSA-<curve>,
    // else none of these - another curve, another way of naming it, a number, null.
    const declaredAlgorithmProofs = Object.fromEntries([ [ 'matching', 'ECDSA-secp384r1' ], [ 'other-curve', 'ECDSA-secp256r1' ], [ 'other-name', 'ECDSA-P384' ],
                                                         [ 'number', 384 ], [ 'null', null ] ].map(([ name, algorithm ]) => [ name, reattestAt(baseSessionProof, p => {
        evseMeterOf(p).publicKeys = [ { '@id': p384Mat.spkiId, key: p384Mat.spkiBase64, algorithm } ];
    }).proof ]));

    const p192UncompressedProof = reattestAt(baseSessionProof, p => {
        evseMeterOf(p).signatureMethods = [ 'EDL40', 'OCMF' ];
        evseMeterOf(p).publicKeys = [ { '@id': p192Mat.spkiId, key: p192Mat.spkiBase64 } ];
    }).proof;

    const p192CompressedProof = reattestAt(baseSessionProof, p => {
        evseMeterOf(p).signatureMethods = [ 'EDL40', 'OCMF' ];
        evseMeterOf(p).publicKeys = [ { '@id': p192Mat.compressedId, key: p192Mat.compressedBase64 } ];
    }).proof;

    const multiSourceProof = reattestAt(baseSessionProof, p => {
        const station = stationEntityOf(p);
        station.serialNumber = 'STATION-WB-2026-01';
        station.signatureMethods = [ 'EDL40', 'OCMF' ];
        station.publicKeys = [ { '@id': stationEd.spkiId, key: stationEd.spkiBase64 } ];
        station.energyMeters = [
            {
                '@id': 'DE*POI*SM1',
                role: 'station',
                serialNumber: 'STATION-EDL40-METER-01',
                signatureMethods: [ 'EDL40' ],
                publicKeys: [ { '@id': bp256Mat.spkiId, key: bp256Mat.spkiBase64, certificateChain: [ validBP256LeafCert ] } ],
                created: '2026-01-01T00:00:00.000Z',
                lastChange: '2026-01-01T00:00:00.000Z',
            },
            {
                '@id': 'DE*POI*SM2',
                role: 'station',
                serialNumber: 'STATION-AUX-METER-02',
                signatureMethods: [ 'OCMF' ],
                publicKeys: [ { '@id': bp256Aux.spkiId, key: bp256Aux.spkiBase64 } ],
                created: '2026-01-01T00:00:00.000Z',
                lastChange: '2026-01-01T00:00:00.000Z',
            },
        ];
    }).proof;

    const mldsaSPKIProof = reattestAt(baseSessionProof, p => {
        evseMeterOf(p).publicKeys = [ mldsaSPKIEntry ];
    }).proof;

    const mldsaCOSEProof = reattestAt(baseSessionProof, p => {
        evseMeterOf(p).publicKeys = [ mldsaCOSEEntry ];
    }).proof;

    // Composite ML-DSA keys (RFC 10073) of the public seeds of WWCP_POI.TS (tests/build/composite-vectors.mjs): the ML-DSA
    // key of the seed of the byte of the last arc of its OID, the traditional key of that byte + 64; each SubjectPublicKeyInfo
    // anchored on the canonical identification its manifest gives (P8).
    const COMPOSITE_MANIFEST = JSON.parse(readFileSync(join(ROOT, 'libs/WWCP_POI.TS/tests/vectors/composite/manifest.json'), 'utf8'));
    const traditionalOf = (curve, byte) => {
        const pkcs8 = curve === 'Ed25519' ? Buffer.concat([ Buffer.from('302e020100300506032b657004220420', 'hex'), Buffer.alloc(32, byte) ])
                    : curve === 'Ed448'   ? Buffer.concat([ Buffer.from('3047020100300506032b6571043b0439', 'hex'), Buffer.alloc(57, byte) ])
                    :                       Buffer.concat([ Buffer.from('304e020100301006072a8648ce3d020106052b81040022043730350201010430', 'hex'), Buffer.alloc(48, byte) ]);
        const spki  = createPublicKey(createPrivateKey({ key: pkcs8, format: 'der', type: 'pkcs8' })).export({ format: 'der', type: 'spki' });
        return spki.subarray(curve === 'Ed25519' ? -32 : curve === 'Ed448' ? -57 : -97);
    };
    const compositeProofs = {}, compositeIds = {};
    for (const [ arc, algorithm, mlDsaSet, curve ] of [ [ 39, 'MLDSA44-Ed25519-SHA512', 'ML-DSA-44', 'Ed25519' ], [ 46, 'MLDSA65-ECDSA-P384-SHA512', 'ML-DSA-65', 'P-384' ],
                                                        [ 48, 'MLDSA65-Ed25519-SHA512', 'ML-DSA-65', 'Ed25519' ], [ 49, 'MLDSA87-ECDSA-P384-SHA512', 'ML-DSA-87', 'P-384' ],
                                                        [ 51, 'MLDSA87-Ed448-SHAKE256', 'ML-DSA-87', 'Ed448' ] ]) {
        const oid   = { 'ML-DSA-44': 0x11, 'ML-DSA-65': 0x12, 'ML-DSA-87': 0x13 }[mlDsaSet];
        const mlDsa = createPublicKey(createPrivateKey({ key: Buffer.concat([ Buffer.from(`3034020100300b06096086480165030403${oid.toString(16)}04228020`, 'hex'), Buffer.alloc(32, arc) ]), format: 'der', type: 'pkcs8' }))
                          .export({ format: 'der', type: 'spki' }).subarray(-{ 'ML-DSA-44': 1312, 'ML-DSA-65': 1952, 'ML-DSA-87': 2592 }[mlDsaSet]);
        const raw   = Buffer.concat([ mlDsa, traditionalOf(curve, arc + 64) ]);
        const spki  = derTLV(0x30, derTLV(0x30, Buffer.from(`06082b060105050706${arc.toString(16)}`, 'hex')), derTLV(0x03, Buffer.of(0), raw));
        const given = COMPOSITE_MANIFEST.vectors.find(item => item.algorithm === algorithm) ?? fail(`composite/manifest.json of WWCP_POI.TS: no ${algorithm}`);
        anchor(`the composite ${algorithm} key of the seeds of WWCP_POI.TS`, sha256(spki), given.canonicalId);
        anchor(`the OID of ${algorithm}`, `1.3.6.1.5.5.7.6.${arc}`, given.oid);
        compositeIds[algorithm]    = sha256(spki);
        compositeProofs[algorithm] = reattestAt(baseSessionProof, p => {
            evseMeterOf(p).publicKeys = [ { '@id': sha256(spki), key: spki.toString('base64') } ];
        }).proof;
    }

    const rsaProof = reattestAt(baseSessionProof, p => {
        evseMeterOf(p).publicKeys = [ rsaSPKIEntry ];
    }).proof;

    const certChainProof = reattestAt(baseSessionProof, p => {
        evseMeterOf(p).signatureMethods = [ 'EDL40', 'OCMF' ];
        evseMeterOf(p).publicKeys = [ {
            '@id': p192Mat.spkiId,
            key: p192Mat.spkiBase64,
            certificateChain: [ validP192LeafCert, metrologyRootCert ],
        } ];
    }).proof;

    const certLeafOnlyProof = reattestAt(baseSessionProof, p => {
        evseMeterOf(p).signatureMethods = [ 'EDL40', 'OCMF' ];
        evseMeterOf(p).publicKeys = [ {
            '@id': p192Mat.spkiId,
            key: p192Mat.spkiBase64,
            certificateChain: [ validP192LeafCert ],
        } ];
    }).proof;

    const certExpiredProof = reattestAt(baseSessionProof, p => {
        evseMeterOf(p).signatureMethods = [ 'EDL40', 'OCMF' ];
        evseMeterOf(p).publicKeys = [ {
            '@id': p192Mat.spkiId,
            key: p192Mat.spkiBase64,
            certificateChain: [ expiredLeafCert, metrologyRootCert ],
        } ];
    }).proof;

    const certNoDigitalSigProof = reattestAt(baseSessionProof, p => {
        evseMeterOf(p).signatureMethods = [ 'EDL40', 'OCMF' ];
        evseMeterOf(p).publicKeys = [ {
            '@id': p192Mat.spkiId,
            key: p192Mat.spkiBase64,
            certificateChain: [ noDigitalSigLeafCert, metrologyRootCert ],
        } ];
    }).proof;

    const certNonCAIssuerProof = reattestAt(baseSessionProof, p => {
        evseMeterOf(p).signatureMethods = [ 'EDL40', 'OCMF' ];
        evseMeterOf(p).publicKeys = [ {
            '@id': p192Mat.spkiId,
            key: p192Mat.spkiBase64,
            certificateChain: [ issuedByNonCALeafCert, nonCACert ],
        } ];
    }).proof;

    // 5. Historical station-level EDL40 Brainpool meter evidence with checkpoint inclusion (14.2)
    const histVersion0  = archivedOriginal.poiEvidence.historicalEvidence.versions[0];
    const histOperator  = histVersion0.checkpoints[0].operator;
    const histReattested = reattestAt(histVersion0.chargingStationProof, p => {
        stationEntityOf(p).energyMeters = [
            {
                '@id': 'DE*POI*SM1',
                role: 'station',
                serialNumber: 'STATION-EDL40-METER-01',
                signatureMethods: [ 'EDL40' ],
                publicKeys: [ { '@id': bp256Mat.spkiId, key: bp256Mat.spkiBase64, certificateChain: [ validBP256LeafCert ] } ],
                created: '2026-01-01T00:00:00.000Z',
                lastChange: '2026-01-01T00:00:00.000Z',
            },
        ];
    }, [ 142, 144 ]);
    const histCheckpointAt = histVersion0.checkpoints[0].checkpoint.createdAt;
    const histCommitObj    = { '@id': histReattested.commitId, eTags: histReattested.eTags, revision: 2 };
    const histCpBody       = {
        '@context': CONTEXTS.checkpoint,
        roamingNetworkId: archivedOriginal.poiEvidence.roamingNetworkId,
        epoch: 1,
        sequence: 0,
        commitId: histReattested.commitId,
        revision: 2,
        eTags: histReattested.eTags,
        commits: { '@merkleRoot': mth(hashOf('sha256'), [ commitLeafOf(histCommitObj) ]).toString('hex'), '@size': 1 },
        createdAt: histCheckpointAt,
    };
    const histCpIdentified = { '@id': checkpointIdOf(histCpBody, 'sha256'), ...histCpBody };
    const histCpSignatures = [ 42, 44, 151 ].map((seed, index) => {
        const sig = {
            role: index < 2 ? 'roamingNetworkOperator' : 'witness',
            signer: index < 2 ? histOperator['@id'] : 'CHARGY-DEMO-WITNESS',
            signedAt: histCheckpointAt,
            algorithm: 'Ed25519',
            keyId: index < 2 ? histOperator.signingKeyCertificates[index].signingKey['@id'] : histVersion0.checkpoints[0].checkpoint.signatures[2].keyId,
        };
        return { ...sig, value: edKeyPair(seed).signBytes(utf8(roleSignatureInput(CONTEXTS.checkpointSignature, sig, 'checkpoint', checkpointAsSigned(histCpIdentified)))).toString('base64') };
    });
    const histCheckpoint = { ...histCpIdentified, signatures: histCpSignatures };
    const histStationMeterEvidence = {
        '@context': EXTENSION_CONTEXTS.historicalMeterEvidence,
        EVSEId: archivedOriginal.poiEvidence.EVSEId,
        versions: [ {
            chargingStationProof: histReattested.proof,
            commitProof: {
                '@context': CONTEXT + 'checkpointProof/v1',
                checkpointId: histCheckpoint['@id'],
                leaf: { commitId: histReattested.commitId, eTags: histReattested.eTags, revision: 2 },
                '@index': 0,
                '@size': 1,
                '@auditPath': [],
            },
            checkpoints: [ { checkpoint: histCheckpoint, operator: copyOf(histOperator) } ],
        } ],
    };

    const meterKeys = {
        generatedAt: sessionProv.generatedAt,
        expected: {
            p256CoseId:             p256CoseEntry['@id'],
            p384SpkiId:             p384Mat.spkiId,
            p384CanonicalId:        p384Mat.coseId,
            bp256SpkiId:            bp256Mat.spkiId,
            bp256CanonicalId:       bp256Mat.coseId,
            p192UncompressedId:     p192Mat.spkiId,
            p192CompressedId:       p192Mat.compressedId,
            p192CanonicalId:        p192Mat.spkiId,
            stationEdSpkiId:        stationEd.spkiId,
            stationEdCanonicalId:   stationEd.coseId,
            mldsaSpkiId:            mldsaSPKIEntry['@id'],
            mldsaCanonicalId:       mldsaCOSEEntry['@id'],
        },
        certificates: {
            metrologyRootCA: metrologyRootCert,
            foreignRootCA:   foreignRootCert,
        },
        p256CoseProof,
        p384Proof,
        p192UncompressedProof,
        p192CompressedProof,
        multiSourceProof,
        mldsaSPKIProof,
        mldsaCOSEProof,
        rsaProof,
        compositeIds,
        compositeProofs,
        declaredAlgorithmProofs,
        certChainProof,
        certLeafOnlyProof,
        certExpiredProof,
        certNoDigitalSigProof,
        certNonCAIssuerProof,
        histStationMeterEvidence,
    };

    // 6. The certificate chains of the key of the meter of the session by the rules of 14.1 (WWCP_POI bab34e7)
    const of = { baseSessionProof, reattestAt, evseMeterOf, stationEntityOf, generatedAt: sessionProv.generatedAt };
    return { meterKeys, certificateChains: buildCertificateChains(of), refusedKeys: refusedMeterKeyDocument(of) };

}

/** The profile of gross rates of a session started through an e-mobility provider (WWCP_POI `b414296`). */
const CONTRACT_PROFILE = 'chargy-contract-gross-rates/v1';

/** The documents made here (chargy/), by their file. */
let OWN_DOCUMENTS;

/** What the cases made here show, where it is not what the README of the run says. */
const OWN_SAYS = {
    'foreign-tariff.chargy':    'Genuine price naming a tariff outside this EVSE\'s references: DE*POI*T2, of the pattern {operatorId}*T{suffix}',
    'conditional-price.chargy': 'Conditional tariff elements are explicitly unsupported: an element restricted by maxEnergy',
    'flat-fee.chargy':          'A flat fee of 1.00 besides the energy price of 0.35 per kWh, the flat fee without a step size, as a FLAT price component has none: of the simple profile of gross rates, bound',
    'contract-profile.chargy':  `A session started through an e-mobility provider (contract) of the profile of contracts (${CONTRACT_PROFILE}): the price the CPO charges the provider, bound`,
    'adhoc-contract-profile.chargy': `A session paid ad hoc (adhoc) of the profile of contracts (${CONTRACT_PROFILE}), not the one of its charging mode: unsupported`,
    'subscription-mode.chargy': `A session of another charging mode (subscription) of the profile of contracts (${CONTRACT_PROFILE}): no profile is the one of it, unsupported`,
    'contract-mode-unpublished.chargy': 'The agreement of contract-mode.chargy, a session started through an e-mobility provider (contract) of the simple profile, its price statement not published in a checkpoint',
    'trust-transition-excessive.json': 'The policy transition of trust-transition-shared.json, its next operator given customData of nested arrays of zeros, both quorums signing it again: within 2 MiB canonically, beyond 2,097,152 bytes indented by two spaces (written compactly)',
    'trust-transition-shared.json':    '`POITrustTransitions/vectors.json`, the next operator of its policy transitions giving its certificates in the order of the keys they certify, signed again by both quorums: the vector file `trust-transitions.json` of WWCP_POI.TS and WWCP_POI3 (section 13.3)',
    'trust-transition-padded.json':    'The same of fewer zeros: within 2,097,152 bytes indented by two spaces (written compactly)',
    'price-sequence-advance.chargy': 'Two price statements of the EVSE, of sequence 1 and 1,000,001, the agreement of the later one: they advance by 1,000,000, as a server takes them',
    'price-sequence-gap.chargy':     'Two price statements of the EVSE, of sequence 1 and 2,000,000, the agreement of the later one: they advance by more than 1,000,000, which a server would not have taken',
    'price-sequence-gap-1000001.chargy': 'Two price statements of the EVSE, of sequence 1 and 1,000,002, the agreement of the later one: they advance by 1,000,001, one more than a server takes',
    'consent-valid.chargy':          'Pre-start bilateral customer consent receipt with a fresh ephemeral Ed25519 session key, countersigned by DE*POI before chargingStarted',
    'consent-cpo-key.chargy':        'Customer consent receipt reusing the CPO signing key as the customer ephemeral key: rejected',
    'consent-rno-key.chargy':        'Customer consent receipt reusing an RNO signing key as the customer ephemeral key: rejected',
    'consent-after-start.chargy':    'Customer consent receipt countersigned after chargingStarted: rejected',
    'consent-expired-before-start.chargy': 'Customer consent window expired before chargingStarted: rejected',
    'consent-wrong-price.chargy':    'Customer consented to 0.29 EUR/kWh while the session binds 0.35 EUR/kWh: rejected',
    'consent-mode-mismatch.chargy':  'Customer consented to contract mode while the CPO agreement claims adhoc: rejected',
    'consent-tampered-customer.chargy': 'Customer ephemeral consent signature tampered after signing: rejected',
    'consent-tampered-counter.chargy':  'CPO consent countersignature tampered after signing: rejected',
    'consent-vectors.json':          'Customer consent policies, EMSP-countersigned roaming offer receipt, and malformed consent receipt counterexamples (section 14.9)',
    'meter-certificate-chains.json': 'X.509 certificate chains of the P-256 key of the meter of the session by the rules of section 14.1: at most 4 certificates, each once, v3, one signature algorithm, no extension twice or critical unevaluated, pathLenConstraint, no end-entity CA, anyExtendedKeyUsage, SHA-2/EdDSA/ML-DSA signatures by accepted keys (Ed25519, P-256, P-384, RSA-2048, RSA-1024, ML-DSA-65)',
    'historical-meter-evidence.json': 'The evidence of `POIHistory` changed, checkpoints signed again: what a reader and a verifier refuse of historical meter evidence, and what they take beside it (section 14.2)',
    'witness-publications.json':     'Witness publication policies, price publication receipts and the evidence of `POIPublication` with receipts signed again: what a policy and a receipt are refused for, and which receipts count (section 14.6)',
    'session-price-evidences.json':  'The price evidence of `session-with-price.chargy`, its station giving further keys of the operator, one change each: what evidence is refused for as it is read, and what its price statements, its agreement, its price and its publication fail for (sections 14.4 and 14.5)',
    'customer-consents.json':        'Customer consent receipts, `receipts` by name, each changed one way and signed again by the customer and by who countersigns it, with the `offers`, e-mobility `providers` and `policies` a verifier holds: what a receipt is refused for as it is read, what one read fails for as it is verified for a session (`verify-*`), and what is taken beside it (section 14.9); `evidences`, the price evidence of a session giving null for its receipt',
    'trust-transitions.json':        'The transitions of `trust-transition-shared.json` changed and signed again, `transitions` by name, with the `operators` and `anchors` they continue: what a transition is refused for as it is read and as it is verified, and what is taken beside it (section 13.3)',
    'refused-meter-keys.json':       'The station proof of the session, its meter given many keys at once, one named by a request: malformed, unsupported or wrongly identified ones, their certificate chains, and those a verifier takes beside them (section 14.1)',
    'meter-key-vectors.json':        'Generalized meter-key binding and historical meter evidence fixtures across P-384, Brainpool P-256r1, secp192r1, Ed25519, ML-DSA-65, X.509 certificate chains, station-level meters and EDL40/OCMF signature methods (sections 8.8, 14.1 and 14.2)',
};

/** The files of chargy/ as text: each document, and the README and provenance of each set. */
function ownChargyFiles() {

    const files = {};
    for (const [ file, document ] of Object.entries(OWN_DOCUMENTS))
        files[`${OWN_CHARGY}/${file}`] = COMPACT_DOCUMENTS.has(file) ? canonical(document) + '\n' : serializeRaw(document);

    for (const [ implementation, copy ] of Object.entries(SHARED_TRANSITIONS)) {
        const held = readFileSync(join(ROOT, copy), 'utf8'), ofRun = deviation('transition-operator-as-held').knownDeviations.includes(implementation);
        if (held !== (ofRun ? readChargy('POITrustTransitions/vectors.json') : files[`${OWN_CHARGY}/${SHARED_TRANSITION_FILE}`]))
            fail(`${copy}: not the trust transitions ${ofRun ? 'of the run' : 'made here'}, byte for byte`);
    }

    const SET  = 'POIPrices';
    const run  = JSON.parse(readChargy(`${SET}/provenance.json`));
    const said = (name) => OWN_SAYS[name] ?? (readChargy(`${SET}/README.md`).match(new RegExp(`^\\| \`${name.replaceAll('.', '\\.')}\` \\| (.+?) \\|$`, 'm')) ?? fail(`${SET}/README.md: no row of ${name}`))[1];
    const made = Object.keys(files).filter(name => name.startsWith(`${OWN_CHARGY}/${SET}/`)).map(name => name.slice(`${OWN_CHARGY}/${SET}/`.length)).sort();

    files[`${OWN_CHARGY}/${SET}/provenance.json`] = JSON.stringify({
        generator:        'WWCPPOIConformanceTests: tools/generate-test-vectors.mjs, section 9a',
        madeAs:           `build-tools/generatePOIPriceExample.mjs of ChargyWebApp ${CHARGY.split('-').pop()} made ${SET}, each case anchored on its fixture`,
        evaluatedAt:      run.evaluatedAt,
        chargingStarted:  run.chargingStarted,
        checkpointAt:     run.checkpointAt,
        evseId:           run.evseId,
        keySeeds:         `PUBLIC TEST KEYS ONLY: CPO Ed25519=161; RNO identities 41/43, historical keys 142/144, checkpoint 42/44, witness 151; the meter ES256 of the seed of "CHARGY-POI-METER-001, the meter of the prices of a session" (RFC 6979)`,
        profile:          run.profile,
        files:            Object.fromEntries(made.map(name => [ name, sha256(utf8(files[`${OWN_CHARGY}/${SET}/${name}`])) ])),
    }, null, 2) + '\n';

    files[`${OWN_CHARGY}/${SET}/README.md`] = [
        '# Session price evidence, made by WWCPPOIConformanceTests',
        '',
        'GENERATED by `tools/generate-test-vectors.mjs` (section 9a) - never edit, regenerate. Public test material only.',
        '',
        `The cases of \`${SET}\` of ChargyWebApp \`${CHARGY.split('-').pop()}\` (\`build-tools/generatePOIPriceExample.mjs\`), made as it made`,
        'them, of the same public seeds, on `POIHistory/archived-session.chargy` of its fixtures - but every signature',
        'deterministic: the readings of the meter are signed with a P-256 key of a seed of its own, with the nonces of RFC 6979,',
        'not with the published test key, whose ECDSA signatures differ every time. Each case is anchored first: made with the',
        'readings of its fixture, it is that fixture. `pqc-price.chargy` is not made here: node:crypto signs ML-DSA-65 with',
        'randomness. `flat-fee.chargy`, `contract-profile.chargy`, `adhoc-contract-profile.chargy`,',
        '`subscription-mode.chargy`, `contract-mode-unpublished.chargy`, `price-sequence-advance.chargy`,',
        '`price-sequence-gap.chargy` and `price-sequence-gap-1000001.chargy` are of no fixture, made',
        'here alone. What both WWCP_POI3 and WWCP_POI.TS give for each is',
        'in `poi-verifier.json` (`sessionPrice-*`).',
        '',
        `The fixed evaluation clock is **${run.evaluatedAt.replace('.000Z', 'Z')}**; charging starts at ${run.chargingStarted.replace('.000Z', 'Z')}.`,
        '',
        '| File | Expected scoped result |',
        '| --- | --- |',
        ...made.map(name => `| \`${name}\` | ${said(name)} |`),
        '',
    ].join('\n');

    return files;

}

/** A document made here: a file and a JSON pointer into it. */
function ownAt(file, pointer) {
    let value = OWN_DOCUMENTS[file] ?? fail(`chargy/${file}: no document made here`);
    for (const token of pointer === '' ? [] : pointer.slice(1).split('/').map(item => item.replaceAll('~1', '/').replaceAll('~0', '~')))
        value = value?.[Array.isArray(value) ? Number(token) : token] ?? fail(`chargy/${file}: the pointer ${pointer} names nothing`);
    return value;
}

function verifierVectors() {

    anchorTheChargyRun();
    OWN_DOCUMENTS = ownPriceSessions();

    const TS_README  = 'libs/WWCP_POI.TS/README.md';
    const POI_README = 'libs/WWCP_POI/README.md';
    const vectors    = [];
    const accept     = (vector) => vectors.push({ expected: 'accepted', ...vector });
    const frozenRef  = (file, pointer = '') => ({ file, pointer });
    const frozenAt   = (file, pointer) => chargyAt(file, pointer);
    // A document made here (chargy/) where one of the file is made here, else the one of the run.
    const ref        = (file, pointer = '') => OWN_DOCUMENTS[file] === undefined ? frozenRef(file, pointer) : { documents: OWN_CHARGY, file, pointer };
    const at         = (file, pointer) => OWN_DOCUMENTS[file] === undefined ? frozenAt(file, pointer) : ownAt(file, pointer);
    const provenance = (set) => JSON.parse(readChargy(`${set}/provenance.json`));

    // Anchored on SPECIFICATION.md sections 13 and 14, and on both READMEs and WWCP_POI3/Verifier.
    quoted(SPEC,       '## 13. Local trust contexts and trust transitions',          'section 13 of SPECIFICATION.md');
    quoted(SPEC,       '## 14. Session, meter and price publication verification',   'section 14 of SPECIFICATION.md');
    quoted(SPEC,       '"chargy-gross-rates/v1"',                                    'the simple gross-rate profile in SPECIFICATION.md');
    quoted(SPEC,       '"chargy-contract-gross-rates/v1"',                           'the contract gross-rate profile in SPECIFICATION.md');
    quoted(SPEC,       '"witnessed-before-signed-start"',                            'the witnessed publication verdict in SPECIFICATION.md');
    quoted(SPEC,       '"bilateral-receipt-verified"',                               'the bilateral consent verdict in SPECIFICATION.md');
    quoted(SPEC,       '"driver-pinned-receipt-verified"',                           'the driver-pinned consent verdict in SPECIFICATION.md');
    quoted(TS_README,  '## Shared trust and session verification (sections 13 and 14)', 'that WWCP_POI.TS names sections 13 and 14');
    quoted(POI_README, '**Session, meter and price publication verification ([SPECIFICATION.md](SPECIFICATION.md), sections 13.2, 13.3 and 14):**', 'that WWCP_POI names sections 13 and 14');
    const SPEC_SECTIONS = {
        'Meter-key association:VerifiedMeterKeyBinding.cs':                                      '14.1 Meter-key binding',
        'Historical meter evidence:HistoricalMeterEvidence.cs':                                  '14.2 Historical meter evidence and authorized checkpoints',
        'CPO envelope authority and compact trust succession:AuthorizedChargingDocumentKeys.cs': '14.3 CPO charging document keys',
        'CPO envelope authority and compact trust succession:TrustTransition.cs':                '13.3 Compact trust transitions',
        'Session-bound prices:SessionPriceEvidence.cs':                                          '14.5 Session price evidence',
        'Independent price publication receipts:PricePublication.cs':                            '14.6 Independent price publication policies and receipts',
        'Customer consent receipts:CustomerConsentReceipt.cs':                                   '14.9 Customer consent receipts',
    };
    const basis = (section, file) => {
        const specSection = SPEC_SECTIONS[`${section}:${file}`] ?? fail(`no SPECIFICATION.md section mapped for ${section}:${file}`);
        quoted(SPEC, `### ${specSection}`, `section ${specSection} of SPECIFICATION.md`);
        quoted(TS_README, `### ${section}`, `the section ${section}`);
        return `${SPEC}, section ${specSection.split(' ')[0]}; ${TS_README}, ${section}; WWCP_POI3/Verifier/${file}`;
    };

    /** What a README of the run says a counterexample is: its row of the table. */
    const said = (set, name) => (readChargy(`${set}/README.md`).match(new RegExp(`^\\| \`${name.replaceAll('.', '\\.')}\` \\| (.+?) \\|$`, 'm')) ?? fail(`${set}/README.md: no row of ${name}`))[1];

    // The local trust of a verification: the trust anchor and key statement a fixture bootstraps with, every identity
    // key of the anchor trusted.
    const bootstrapOf = (file, at, context = 'current', keyStatement = '/poiEvidence/bootstrap/keyStatement/keyStatement', refOf = ref) =>
        ({ anchor: refOf(file, '/poiEvidence/bootstrap/trustAnchor'), keyStatement: refOf(file, keyStatement), at, context });

    const EVSE    = provenance('POISession').evseId;
    const SERIAL  = provenance('POISession').meterSerial;

    // ---- The key of the meter of an EVSE, of a current station proof (VerifiedMeterKeyBinding): the one key the proof
    //      gives its meter, of the serial number asked for, identified by the SHA-256 of its SubjectPublicKeyInfo and,
    //      canonically, by its COSE thumbprint - both calculated here -, plus generalized multi-curve, EdDSA, ML-DSA,
    //      station-meter, charging-station, EDL40/OCMF and X.509 certificateChain bindings (section 14.1).
    const MKV = 'POIPrices/meter-key-vectors.json';
    {
        const session  = provenance('POISession');
        const mkv      = at(MKV, '');
        const sessionTrust = bootstrapOf('POISession/completed-session-with-evse-proof.chargy', session.generatedAt);
        const meterKey = (id, file, description, request = {}) => {
            const proof = at(file, '/poiEvidence/chargingStationProof');
            const keys  = all(proof, value => value.serialNumber === SERIAL).flatMap(meter => meter.publicKeys);
            const key   = keys.find(candidate => request.keyId === undefined || candidate['@id'] === request.keyId) ?? fail(`${file}: no key of the meter`);
            anchor(`the identification of the meter key of ${file}`, sha256(Buffer.from(key.key, 'base64')), key['@id']);
            accept({ id, kind: 'meterKey', basis: basis('Meter-key association', 'VerifiedMeterKeyBinding.cs'), description,
                     trust: bootstrapOf(file, session.generatedAt), proof: ref(file, '/poiEvidence/chargingStationProof'),
                     request: { evseId: EVSE, meterSerialNumber: SERIAL, keyFormat: 'spki-der', ...request },
                     result: { evseId: EVSE, chargingStationId: 'DE*POI*S1', meterSource: 'evse-meter', meterId: 'DE*POI*M1', meterSerialNumber: SERIAL,
                               signatureMethods: [ 'OCMF' ], signatureMethod: null, certificateTrust: 'none',
                               keyId: key['@id'], keyIdScheme: 'sha256-spki',
                               canonicalKeyId: coseThumbprintOfSPKI(key.key), algorithm: 'ECDSA-secp256r1',
                               encodings: [ 'COSE_Key', 'CBOR', 'base64' ], association: 'current-snapshot' } });
        };
        anchor('the meter key of POISession', at('POISession/completed-session-with-evse-proof.chargy', '/publicKey') && sha256(Buffer.from(at('POISession/completed-session-with-evse-proof.chargy', '/publicKey'), 'base64')), session.meterKeyId);
        meterKey('meterKey-session', 'POISession/completed-session-with-evse-proof.chargy', 'The key of the meter of DE*POI*E1*1 its station proof gives, at the time the session was generated.');
        meterKey('meterKey-container-key-conflict', 'POISession/container-key-conflict.chargy', `${said('POISession', 'container-key-conflict.chargy')}: the proof gives the same key; the key of the container is no input of the binding.`);
        meterKey('meterKey-foreign-key', 'POISession/foreign-meter-key-proof.chargy', `${said('POISession', 'foreign-meter-key-proof.chargy')}: the binding is of the key the proof gives; that the readings do not verify with it is the app's check.`);
        meterKey('meterKey-tampered-end-reading', 'POISession/tampered-end-reading.chargy', `${said('POISession', 'tampered-end-reading.chargy')}: the binding is of the proof alone.`);
        meterKey('meterKey-ambiguous-by-id', 'POISession/ambiguous-meter-keys.chargy', `${said('POISession', 'ambiguous-meter-keys.chargy')}: asked for one by its identification, that one is bound.`,
                 { keyId: session.meterKeyId });

        const B14_1 = basis('Meter-key association', 'VerifiedMeterKeyBinding.cs');
        const COSE_ENC = [ 'COSE_Key', 'CBOR', 'base64' ];
        const SPKI_ENC = [ 'SubjectPublicKeyInfo', 'DER', 'base64' ];

        accept({
            id: 'meterKey-p256-cose-key', kind: 'meterKey', basis: B14_1,
            description: 'The same P-256 meter key supplied in explicit cose-key format, yielding the same RFC 9679 canonicalKeyId as spki-der.',
            trust: sessionTrust, proof: ref(MKV, '/p256CoseProof'),
            request: { evseId: EVSE, meterSerialNumber: SERIAL, keyFormat: 'cose-key', signatureMethod: 'ocmf' },
            result: {
                evseId: EVSE, chargingStationId: 'DE*POI*S1', meterSource: 'evse-meter', meterId: 'DE*POI*M1', meterSerialNumber: SERIAL,
                signatureMethods: [ 'OCMF' ], signatureMethod: 'OCMF', certificateTrust: 'none',
                keyId: mkv.expected.p256CoseId, keyIdScheme: 'sha256-cose-key-thumbprint', canonicalKeyId: mkv.expected.p256CoseId,
                algorithm: 'ECDSA-secp256r1', encodings: COSE_ENC, association: 'current-snapshot',
            },
        });
        accept({
            id: 'meterKey-p384-spki', kind: 'meterKey', basis: B14_1,
            description: 'EVSE meter ECDSA secp384r1 (P-384) SubjectPublicKeyInfo normalized to a canonical COSE_Key.',
            trust: sessionTrust, proof: ref(MKV, '/p384Proof'),
            request: { evseId: EVSE, meterSerialNumber: SERIAL, keyFormat: 'spki-der' },
            result: {
                evseId: EVSE, chargingStationId: 'DE*POI*S1', meterSource: 'evse-meter', meterId: 'DE*POI*M1', meterSerialNumber: SERIAL,
                signatureMethods: [ 'OCMF' ], signatureMethod: null, certificateTrust: 'none',
                keyId: mkv.expected.p384SpkiId, keyIdScheme: 'sha256-spki', canonicalKeyId: mkv.expected.p384CanonicalId,
                algorithm: 'ECDSA-secp384r1', encodings: COSE_ENC, association: 'current-snapshot',
            },
        });
        // A declared algorithm (P12): taken where it is the one of the key, as the specification names it.
        accept({
            id: 'meterKey-declared-algorithm', kind: 'meterKey', basis: `${B14_1}; ${SPEC}, 14.1`,
            description: 'The P-384 SubjectPublicKeyInfo of meterKey-p384-spki, declaring its algorithm as the specification names it, ECDSA-secp384r1.',
            trust: sessionTrust, proof: ref(MKV, '/declaredAlgorithmProofs/matching'),
            request: { evseId: EVSE, meterSerialNumber: SERIAL, keyFormat: 'spki-der' },
            result: {
                evseId: EVSE, chargingStationId: 'DE*POI*S1', meterSource: 'evse-meter', meterId: 'DE*POI*M1', meterSerialNumber: SERIAL,
                signatureMethods: [ 'OCMF' ], signatureMethod: null, certificateTrust: 'none',
                keyId: mkv.expected.p384SpkiId, keyIdScheme: 'sha256-spki', canonicalKeyId: mkv.expected.p384CanonicalId,
                algorithm: 'ECDSA-secp384r1', encodings: COSE_ENC, association: 'current-snapshot',
            },
        });
        accept({
            id: 'meterKey-station-meter-brainpool-edl40', kind: 'meterKey', basis: B14_1,
            description: 'Explicit station-meter selection from chargingStation.energyMeters binding a brainpoolP256r1 EDL40 meter with CA-anchored leaf certificate.',
            trust: sessionTrust, proof: ref(MKV, '/multiSourceProof'),
            request: {
                evseId: EVSE, meterSerialNumber: 'STATION-EDL40-METER-01', keyFormat: 'spki-der',
                meterSource: 'station-meter', signatureMethod: 'edl40',
                trustedCertificates: [ mkv.certificates.metrologyRootCA ],
            },
            result: {
                evseId: EVSE, chargingStationId: 'DE*POI*S1', meterSource: 'station-meter', meterId: 'DE*POI*SM1', meterSerialNumber: 'STATION-EDL40-METER-01',
                signatureMethods: [ 'EDL40' ], signatureMethod: 'EDL40', certificateTrust: 'ca-anchored',
                keyId: mkv.expected.bp256SpkiId, keyIdScheme: 'sha256-spki', canonicalKeyId: mkv.expected.bp256CanonicalId,
                algorithm: 'ECDSA-brainpoolP256r1', encodings: COSE_ENC, association: 'current-snapshot',
            },
        });
        accept({
            id: 'meterKey-secp192r1-uncompressed', kind: 'meterKey', basis: B14_1,
            description: 'Non-COSE metrology curve secp192r1 uncompressed SubjectPublicKeyInfo normalized to canonical uncompressed SPKI DER with EDL40 signatureMethod.',
            trust: sessionTrust, proof: ref(MKV, '/p192UncompressedProof'),
            request: { evseId: EVSE, meterSerialNumber: SERIAL, keyFormat: 'spki-der', signatureMethod: 'EDL40' },
            result: {
                evseId: EVSE, chargingStationId: 'DE*POI*S1', meterSource: 'evse-meter', meterId: 'DE*POI*M1', meterSerialNumber: SERIAL,
                signatureMethods: [ 'EDL40', 'OCMF' ], signatureMethod: 'EDL40', certificateTrust: 'none',
                keyId: mkv.expected.p192UncompressedId, keyIdScheme: 'sha256-spki', canonicalKeyId: mkv.expected.p192CanonicalId,
                algorithm: 'ECDSA-secp192r1', encodings: SPKI_ENC, association: 'current-snapshot',
            },
        });
        accept({
            id: 'meterKey-secp192r1-compressed', kind: 'meterKey', basis: B14_1,
            description: 'Compressed secp192r1 SubjectPublicKeyInfo normalizes to the exact same uncompressed SPKI DER canonicalKeyId while retaining its own @id.',
            trust: sessionTrust, proof: ref(MKV, '/p192CompressedProof'),
            request: { evseId: EVSE, meterSerialNumber: SERIAL, keyFormat: 'spki-der', signatureMethod: 'EDL40' },
            result: {
                evseId: EVSE, chargingStationId: 'DE*POI*S1', meterSource: 'evse-meter', meterId: 'DE*POI*M1', meterSerialNumber: SERIAL,
                signatureMethods: [ 'EDL40', 'OCMF' ], signatureMethod: 'EDL40', certificateTrust: 'none',
                keyId: mkv.expected.p192CompressedId, keyIdScheme: 'sha256-spki', canonicalKeyId: mkv.expected.p192CanonicalId,
                algorithm: 'ECDSA-secp192r1', encodings: SPKI_ENC, association: 'current-snapshot',
            },
        });
        accept({
            id: 'meterKey-charging-station-ed25519', kind: 'meterKey', basis: B14_1,
            description: 'Explicit charging-station measurement signer binding the charging station\'s own Ed25519 measurement public key and OCMF signatureMethod.',
            trust: sessionTrust, proof: ref(MKV, '/multiSourceProof'),
            request: {
                evseId: EVSE, meterSerialNumber: 'STATION-WB-2026-01', meterId: 'DE*POI*S1',
                keyFormat: 'spki-der', meterSource: 'charging-station', signatureMethod: 'OCMF',
            },
            result: {
                evseId: EVSE, chargingStationId: 'DE*POI*S1', meterSource: 'charging-station', meterId: 'DE*POI*S1', meterSerialNumber: 'STATION-WB-2026-01',
                signatureMethods: [ 'EDL40', 'OCMF' ], signatureMethod: 'OCMF', certificateTrust: 'none',
                keyId: mkv.expected.stationEdSpkiId, keyIdScheme: 'sha256-spki', canonicalKeyId: mkv.expected.stationEdCanonicalId,
                algorithm: 'EdDSA-Ed25519', encodings: COSE_ENC, association: 'current-snapshot',
            },
        });
        accept({
            id: 'meterKey-mldsa65-spki', kind: 'meterKey', basis: B14_1,
            description: 'Post-quantum ML-DSA-65 measurement SubjectPublicKeyInfo normalized to a canonical AKP COSE_Key.',
            trust: sessionTrust, proof: ref(MKV, '/mldsaSPKIProof'),
            request: { evseId: EVSE, meterSerialNumber: SERIAL, keyFormat: 'spki-der' },
            result: {
                evseId: EVSE, chargingStationId: 'DE*POI*S1', meterSource: 'evse-meter', meterId: 'DE*POI*M1', meterSerialNumber: SERIAL,
                signatureMethods: [ 'OCMF' ], signatureMethod: null, certificateTrust: 'none',
                keyId: mkv.expected.mldsaSpkiId, keyIdScheme: 'sha256-spki', canonicalKeyId: mkv.expected.mldsaCanonicalId,
                algorithm: 'ML-DSA-65', encodings: COSE_ENC, association: 'current-snapshot',
            },
        });
        // Composite ML-DSA keys (RFC 10073, P8, D38): a SubjectPublicKeyInfo of the five profiles of WWCP_POI.TS, identified
        // by the SHA-256 of its DER, canonically too.
        for (const [ algorithm, keyId ] of Object.entries(mkv.compositeIds))
            accept({
                id: `meterKey-composite-${algorithm.toLowerCase()}`, kind: 'meterKey', basis: `${B14_1}; RFC 10073`,
                description: `A composite ${algorithm} measurement SubjectPublicKeyInfo (RFC 10073), of the public seeds of WWCP_POI.TS: identified by the SHA-256 of its DER.`,
                trust: sessionTrust, proof: ref(MKV, `/compositeProofs/${algorithm}`),
                request: { evseId: EVSE, meterSerialNumber: SERIAL, keyFormat: 'spki-der' },
                result: {
                    evseId: EVSE, chargingStationId: 'DE*POI*S1', meterSource: 'evse-meter', meterId: 'DE*POI*M1', meterSerialNumber: SERIAL,
                    signatureMethods: [ 'OCMF' ], signatureMethod: null, certificateTrust: 'none',
                    keyId, keyIdScheme: 'sha256-spki', canonicalKeyId: keyId,
                    algorithm, encodings: [ 'SubjectPublicKeyInfo', 'DER', 'base64' ], association: 'current-snapshot',
                },
            });
        accept({
            id: 'meterKey-mldsa65-cose', kind: 'meterKey', basis: B14_1,
            description: 'Post-quantum ML-DSA-65 AKP COSE_Key sharing the exact RFC 9679 / RFC 9964 canonicalKeyId with its SubjectPublicKeyInfo form.',
            trust: sessionTrust, proof: ref(MKV, '/mldsaCOSEProof'),
            request: { evseId: EVSE, meterSerialNumber: SERIAL, keyFormat: 'cose-key' },
            result: {
                evseId: EVSE, chargingStationId: 'DE*POI*S1', meterSource: 'evse-meter', meterId: 'DE*POI*M1', meterSerialNumber: SERIAL,
                signatureMethods: [ 'OCMF' ], signatureMethod: null, certificateTrust: 'none',
                keyId: mkv.expected.mldsaCanonicalId, keyIdScheme: 'sha256-cose-key-thumbprint', canonicalKeyId: mkv.expected.mldsaCanonicalId,
                algorithm: 'ML-DSA-65', encodings: COSE_ENC, association: 'current-snapshot',
            },
        });
        accept({
            id: 'meterKey-cert-chain-verified', kind: 'meterKey', basis: B14_1,
            description: 'secp192r1 meter key carrying a 2-certificate X.509 chain (leaf + PTB Metrology Root CA) verified under RNO attestation without external CA pins.',
            trust: sessionTrust, proof: ref(MKV, '/certChainProof'),
            request: { evseId: EVSE, meterSerialNumber: SERIAL, keyFormat: 'spki-der', requireCertificateChain: true },
            result: {
                evseId: EVSE, chargingStationId: 'DE*POI*S1', meterSource: 'evse-meter', meterId: 'DE*POI*M1', meterSerialNumber: SERIAL,
                signatureMethods: [ 'EDL40', 'OCMF' ], signatureMethod: null, certificateTrust: 'chain-verified',
                keyId: mkv.expected.p192UncompressedId, keyIdScheme: 'sha256-spki', canonicalKeyId: mkv.expected.p192CanonicalId,
                algorithm: 'ECDSA-secp192r1', encodings: SPKI_ENC, association: 'current-snapshot',
            },
        });
        accept({
            id: 'meterKey-cert-ca-anchored', kind: 'meterKey', basis: B14_1,
            description: 'secp192r1 meter key carrying its end-entity X.509 certificate anchored to a caller-pinned manufacturer/metrology CA root certificate (section 8.8 point 1, 14.1).',
            trust: sessionTrust, proof: ref(MKV, '/certLeafOnlyProof'),
            request: {
                evseId: EVSE, meterSerialNumber: SERIAL, keyFormat: 'spki-der',
                trustedCertificates: [ mkv.certificates.metrologyRootCA ],
            },
            result: {
                evseId: EVSE, chargingStationId: 'DE*POI*S1', meterSource: 'evse-meter', meterId: 'DE*POI*M1', meterSerialNumber: SERIAL,
                signatureMethods: [ 'EDL40', 'OCMF' ], signatureMethod: null, certificateTrust: 'ca-anchored',
                keyId: mkv.expected.p192UncompressedId, keyIdScheme: 'sha256-spki', canonicalKeyId: mkv.expected.p192CanonicalId,
                algorithm: 'ECDSA-secp192r1', encodings: SPKI_ENC, association: 'current-snapshot',
            },
        });
    }

    // ---- Historical meter evidence (HistoricalMeterEvidence): the keys of the meter at the signed times of the readings,
    //      with the operator of that time; its publication in a checkpoint of the operator, witnessed where the verifier
    //      trusts a witness, missing where the evidence gives none. Neither independent time is proven.
    {
        const history = provenance('POIHistory');
        const times   = [ history.begin, history.end ];
        const keyIdOf = (file, index) => at(file, '/poiEvidence/historicalEvidence/versions/' + index + '/chargingStationProof') &&
                                         all(at(file, `/poiEvidence/historicalEvidence/versions/${index}/chargingStationProof`), value => value.serialNumber === SERIAL)[0].publicKeys[0]['@id'];
        const historical = (id, file, description, publications, keyIds, { trust = bootstrapOf(file, history.evaluatedAt), policy } = {}) =>
            accept({ id, kind: 'historicalMeterEvidence', basis: basis('Historical meter evidence', 'HistoricalMeterEvidence.cs'), description, trust,
                     evidence: ref(file, '/poiEvidence/historicalEvidence'), request: { evseId: EVSE, meterSerialNumber: SERIAL, measurementTimes: times, keyFormat: 'spki-der' },
                     ...(policy === undefined ? {} : { policy }),
                     result: { bindings: keyIds.map(keyId => ({ meterId: 'DE*POI*M1', keyId, association: 'historical-attestation' })), publications, independentTime: 'not-proven' } });
        const ARCHIVED = 'POIHistory/archived-session.chargy';
        const archived = keyIdOf(ARCHIVED, 0);
        historical('historical-archived', ARCHIVED, `${said('POIHistory', 'archived-session.chargy')}.`, [ 'rno-checkpoint' ], [ archived, archived ]);
        historical('historical-archived-witnessed', ARCHIVED, 'The same, with the witness of trusted-witnesses.json trusted and one witness required: the checkpoint is witnessed.', [ 'witnessed-checkpoint' ], [ archived, archived ],
                   { policy: { witnesses: ref('POIHistory/trusted-witnesses.json'), requiredWitnesses: 1 } });
        historical('historical-archived-saved-statement', ARCHIVED, 'The same, from a historical trust context of the key statement the proof of that time gives, expired today.', [ 'rno-checkpoint' ], [ archived, archived ],
                   { trust: bootstrapOf(ARCHIVED, history.evaluatedAt, 'historical', '/poiEvidence/historicalEvidence/versions/0/chargingStationProof/roamingNetwork/operator/keyStatement') });
        // The clock of the operation 59.999 s after the evaluation: within the 60 s a historical context is bounded to (P1).
        historical('historical-archived-saved-statement-within-deadline', ARCHIVED, 'The same, verified 59.999 s after its historical trust context was evaluated: within the 60 s of its operation deadline.', [ 'rno-checkpoint' ], [ archived, archived ],
                   { trust: { ...bootstrapOf(ARCHIVED, history.evaluatedAt, 'historical', '/poiEvidence/historicalEvidence/versions/0/chargingStationProof/roamingNetwork/operator/keyStatement'),
                              clock: new Date(Date.parse(history.evaluatedAt) + 59_999).toISOString() } });
        historical('historical-expired-bootstrap', 'POIHistory/expired-bootstrap-session.chargy', `${said('POIHistory', 'expired-bootstrap-session.chargy')}: a historical trust context of it.`, [ 'rno-checkpoint' ], [ archived, archived ],
                   { trust: bootstrapOf('POIHistory/expired-bootstrap-session.chargy', history.evaluatedAt, 'historical') });
        historical('historical-missing-checkpoint', 'POIHistory/missing-checkpoint.chargy', `${said('POIHistory', 'missing-checkpoint.chargy')}.`, [ 'missing' ], [ archived, archived ]);
        historical('historical-key-rotation', 'POIHistory/key-rotation.chargy', `${said('POIHistory', 'key-rotation.chargy')}.`, [ 'missing', 'missing' ],
                   [ keyIdOf('POIHistory/key-rotation.chargy', 0), keyIdOf('POIHistory/key-rotation.chargy', 1) ]);

        const mkv = at(MKV, '');
        accept({
            id: 'historical-station-meter-edl40',
            kind: 'historicalMeterEvidence',
            basis: basis('Historical meter evidence', 'HistoricalMeterEvidence.cs'),
            description: 'Historical meter evidence binding a station-level brainpoolP256r1 EDL40 meter with CA-anchored X.509 certificateChain and witnessed checkpoint inclusion.',
            trust: bootstrapOf(ARCHIVED, history.evaluatedAt),
            evidence: ref(MKV, '/histStationMeterEvidence'),
            policy: { witnesses: ref('POIHistory/trusted-witnesses.json'), requiredWitnesses: 1 },
            request: {
                evseId: EVSE, meterSerialNumber: 'STATION-EDL40-METER-01', measurementTimes: times,
                keyFormat: 'spki-der', meterSource: 'station-meter', signatureMethod: 'EDL40',
                trustedCertificates: [ mkv.certificates.metrologyRootCA ],
            },
            result: {
                bindings: [
                    { meterId: 'DE*POI*SM1', keyId: mkv.expected.bp256SpkiId, association: 'historical-attestation' },
                    { meterId: 'DE*POI*SM1', keyId: mkv.expected.bp256SpkiId, association: 'historical-attestation' },
                ],
                publications: [ 'witnessed-checkpoint' ],
                independentTime: 'not-proven',
            },
        });
    }

    // ---- Prices bound to a session (SessionPriceEvidence): the verdicts both give, each apart - the signatures of the
    //      price statements, the agreement of the CPO, the price it binds, its publication in a checkpoint, and, with a
    //      policy of witnesses the verifier accepted, whether it was public before the signed start. The digest of the
    //      selected statement is one of the evidence; the start document is the SHA-256 of the signed start reading.
    // Where a price is selected, the organizations that witnessed its publication before the start: none without a
    // policy of witnesses; where none is, nothing was looked at (null).
    // Of the documents made here (chargy/POIPrices) where one is made, else of the run; `frozen`, of the run in any case.
    const priceCase = (set, file, request = {}, frozen = false) =>
        ({ trust: bootstrapOf(`${set}/${file}`, provenance(set).evaluatedAt ?? provenance(set).now, 'historical', undefined, frozen ? frozenRef : ref),
           evidence: (frozen ? frozenRef : ref)(`${set}/${file}`, '/poiEvidence/priceEvidence'),
           request: { evseId: EVSE, meterSerialNumber: SERIAL, chargingStarted: provenance(set).chargingStarted, startDocumentSHA256: sha256(utf8((frozen ? frozenAt : at)(`${set}/${file}`, '/ocmfBegin'))), ...request } });
    const priceVector = (id, set, file, description, verdicts, selected, { policy, organizations = selected === null ? null : [], customerConsent = 'not-proven', request, specified, deviates, frozen = false,
                                                                         requiredPublicationIncomplete = false } = {}) => {
        const [ signatures, agreement, applicability, publication, publicationBeforeStart ] = verdicts.split(' ');
        const evidence  = (frozen ? frozenAt : at)(`${set}/${file}`, '/poiEvidence/priceEvidence');
        if (selected !== null && !(evidence.priceStatements ?? []).some(statement => sha256(utf8(canonical({ '@context': CONTEXTS.priceStatement, ...without(statement, 'value') }))) === selected.digest))
            fail(`${set}/${file}: the selected digest ${selected.digest} is of no statement of the evidence`);
        const consentBasis = customerConsent !== 'not-proven' || policy?.consentPolicy !== undefined;
        accept({ id, kind: 'sessionPrice', basis: specified ?? basis(consentBasis ? 'Customer consent receipts' : policy === undefined ? 'Session-bound prices' : 'Independent price publication receipts',
                                                                     consentBasis ? 'CustomerConsentReceipt.cs' : policy === undefined ? 'SessionPriceEvidence.cs' : 'PricePublication.cs'),
                 description, ...priceCase(set, file, request, frozen),
                 ...(policy === undefined ? {} : { policy }),
                 result: { signatures, agreement, applicability, publication, publicationBeforeStart, customerConsent, witnessedBy: [], selected, organizations, requiredPublicationIncomplete },
                 ...(deviates === undefined ? {} : deviation(deviates)) });
    };
    const ED      = (energyPerKWh = '0.35') => ({ digest: 'e3581482ba56a562f612a0f70fa08be468e32d74bed90072d6f4e55a746259ac', algorithm: 'Ed25519', energyPerKWh });
    const prices  = (name, verdicts, selected) => priceVector(`sessionPrice-${name}`, 'POIPrices', `${name}.chargy`, `${said('POIPrices', `${name}.chargy`)}.`, verdicts, selected);

    prices('session-with-price',    'valid valid bound valid not-proven',              ED());
    prices('pqc-price',             'valid valid bound valid not-proven',              { digest: 'b64d5e0eacd749ecfcaa1c787a2768537d6e8b1ee65e41fc916bff54807fee57', algorithm: 'ML-DSA-65', energyPerKWh: '0.35' });
    prices('decimal-price',         'valid valid bound valid not-proven',              { digest: 'd4c9c5396af7c78dd5ef5c69ddf8eebf5742c2347345bc4c037289861dfccdd3', algorithm: 'Ed25519', energyPerKWh: '0.3500' });
    prices('empty-prices',          'missing missing missing missing not-proven',      null);
    prices('missing-agreement',     'valid missing unbound valid not-proven',          ED(null));
    prices('missing-publication',   'valid valid bound missing not-proven',            ED());
    prices('invalid-signature',     'invalid missing invalid missing not-proven',      null);
    prices('wrong-evse',            'valid missing invalid missing not-proven',        null);
    prices('expired-price',         'valid invalid missing missing not-proven',        null);
    prices('unauthorized-key',      'invalid missing invalid missing not-proven',      null);
    prices('wrong-session',         'valid invalid invalid missing not-proven',        null);
    prices('contract-mode',         'valid valid unsupported valid not-proven',        ED());
    prices('variable-binding',      'valid valid unsupported valid not-proven',        ED());
    prices('signed-rate-conflict',  'valid valid bound valid not-proven',              ED());
    prices('tampered-publication',  'valid valid bound invalid not-proven',            ED());
    prices('checkpoint-fork',       'valid valid bound valid not-proven',              ED());
    prices('split-price-chain',     'valid missing invalid missing not-proven',        null);
    prices('broken-price-chain',    'valid missing invalid missing not-proven',        null);
    prices('ambiguous-offers',      'valid missing ambiguous missing not-proven',      null);

    // ---- A price restricted by a restriction POI does not define (SPECIFICATION.md 2, 12.1): its elements are not written
    //      as a charging tariff holds them, so no price statement, refused as read, before its signature is looked at, as
    //      of an invalid signature. ChargyWebApp restricts it by max_kwh, the name of OCPI; what it meant, a conditional
    //      element, a restriction of POI would show, e.g. maxEnergy.
    {
        const CONDITIONAL  = 'POIPrices/conditional-price.chargy';
        const RESTRICTIONS = 'libs/WWCP_POI/WWCP_POI3/RoamingNetwork/ChargingTariff/ChargingTariffRestrictions.cs';
        const defined      = [ ...source(RESTRICTIONS).matchAll(/public const String\s+\w+\s*=\s*"([A-Za-z@]+)";/gu) ].map(match => match[1]);
        const statement    = frozenAt(CONDITIONAL, '/poiEvidence/priceEvidence/priceStatements/0');
        const restrictions = statement.priceStatus.prices.flatMap(price => price.elements).flatMap(element => element.restrictions === undefined ? [] : [ element.restrictions ]);
        const undefinedOf  = restrictions.flatMap(restriction => Object.keys(restriction)).filter(name => !defined.includes(name));
        if (!defined.includes('maxEnergy') || restrictions.length !== 1 || undefinedOf.join() !== 'max_kwh')
            fail(`${CONDITIONAL}: no price statement of one element restricted by max_kwh alone, which ${RESTRICTIONS} does not define`);
        quoted(SPEC, 'the `elements` are written as a charging tariff holds them (section 2, "Written forms"), as a version holds the', 'that the elements of a price status are written as a charging tariff holds them');
        priceVector('sessionPrice-conditional-price', 'POIPrices', 'conditional-price.chargy',
                    `${said('POIPrices', 'conditional-price.chargy')}: its element is restricted by max_kwh, which POI does not define (OCPI's name of its maxEnergy), so that its elements are not written as a charging tariff holds them. It is no price statement, refused as read, before its signature is looked at: no statement of the evidence holds, as of an invalid signature.`,
                    'invalid missing invalid missing not-proven', null, { specified: `${SPEC}, 2, 12.1`, frozen: true });
    }

    // ---- A price naming no identification of a charging tariff (SPECIFICATION.md 2, 12.1): no price statement, refused
    //      as read, before its signature is looked at, so that none of the evidence holds, as of an invalid signature.
    //      What ChargyWebApp meant, a tariff outside the references of the EVSE, a tariff of the operator's pattern would
    //      show. Both refuse it so since WWCP_POI.TS `80afec7` (D16, fixed).
    {
        const FOREIGN   = 'POIPrices/foreign-tariff.chargy';
        const statement = frozenAt(FOREIGN, '/poiEvidence/priceEvidence/priceStatements/0');
        const operator  = frozenAt(FOREIGN, '/poiEvidence/priceEvidence/chargingStationProof/roamingNetwork/chargingStationOperators/0');
        const tariffIds = (operator.chargingTariffs ?? []).map(tariff => tariff['@id']);
        const named     = statement.priceStatus.prices.map(price => price.chargingTariffId);
        // As ChargingTariff_Id reads it: {operatorId}*T{suffix}.
        const TARIFF_ID = /^[A-Za-z]{2}\*?[A-Za-z0-9]{3}\*?T[A-Za-z0-9_][A-Za-z0-9_*.$€-]{0,49}$/u;
        if (statement.signer !== operator['@id'] || tariffIds.length === 0 || !tariffIds.every(id => TARIFF_ID.test(id)) || named.length !== 1 || TARIFF_ID.test(named[0]))
            fail(`${FOREIGN}: no statement of ${operator['@id']}, whose tariffs ${tariffIds.join(', ')} are of the pattern, naming one price of a tariff that is not`);
        quoted(SPEC, 'identified as `ChargingTariff_Id`, `{operatorId}*T{suffix}` (`DE*GEF*T_AC`)', 'how a charging tariff is identified');
        quoted(SPEC, 'A statement naming another text is no price statement and is',                'that a price statement naming another text is refused');
        priceVector('sessionPrice-foreign-tariff', 'POIPrices', 'foreign-tariff.chargy',
                    `${said('POIPrices', 'foreign-tariff.chargy')}: its price names the charging tariff '${named[0]}', which is no identification of a charging tariff, {operatorId}*T{suffix}, as those of ${operator['@id']} are (${tariffIds.join(', ')}). It is no price statement, refused as read, before its signature is looked at: no statement of the evidence holds, as of an invalid signature.`,
                    'invalid missing invalid missing not-proven', null, { specified: `${SPEC}, 2, 12.1`, frozen: true });
    }

    // ---- What the two counterexamples meant, made here (chargy/POIPrices): a price of a tariff of the operator's pattern
    //      none of the references of the EVSE names, and an element restricted by a restriction POI defines.
    {
        const digestOf = (file) => sha256(utf8(canonical({ '@context': CONTEXTS.priceStatement, ...without(at(`POIPrices/${file}`, '/poiEvidence/priceEvidence/priceStatements/0'), 'value') })));
        const evseOf   = at('POIPrices/foreign-tariff.chargy', '/poiEvidence/priceEvidence/chargingStationProof');
        const named    = at('POIPrices/foreign-tariff.chargy', '/poiEvidence/priceEvidence/priceStatements/0').priceStatus.prices.map(price => price.chargingTariffId);
        const ofEVSE   = all(evseOf, value => value['@id'] === EVSE).flatMap(evse => evse.chargingTariffIds ?? []);
        if (named.join() !== 'DE*POI*T2' || ofEVSE.length === 0 || ofEVSE.includes('DE*POI*T2'))
            fail(`chargy/POIPrices/foreign-tariff.chargy: no price of DE*POI*T2 alone, a tariff none of the references of ${EVSE} names (${ofEVSE.join(', ')})`);
        priceVector('sessionPrice-tariff-of-another-evse', 'POIPrices', 'foreign-tariff.chargy',
                    `${OWN_SAYS['foreign-tariff.chargy']}: the references of ${EVSE} name ${ofEVSE.join(', ')}. Its signature holds, but no price of it applies to the EVSE: none is selected, nor its agreement and publication looked at, as of a price of another EVSE.`,
                    'valid missing invalid missing not-proven', null);
        const restricted = at('POIPrices/conditional-price.chargy', '/poiEvidence/priceEvidence/priceStatements/0').priceStatus.prices[0].elements[0].restrictions;
        if (canonical(restricted) !== '{"maxEnergy":5}')
            fail('chargy/POIPrices/conditional-price.chargy: no element restricted by maxEnergy alone');
        priceVector('sessionPrice-conditional-element', 'POIPrices', 'conditional-price.chargy',
                    `${OWN_SAYS['conditional-price.chargy']}, a restriction POI defines. Signed, agreed and published, its price is selected, but its rate is not given: an element under a restriction is no rate a verifier applies to the session.`,
                    'valid valid unsupported valid not-proven', { digest: digestOf('conditional-price.chargy'), algorithm: 'Ed25519', energyPerKWh: null });

        // A flat fee without a step size besides the price of energy (WWCP_POI `c4c3c5a`, WWCP_POI.TS `4ec2191`).
        const flat = at('POIPrices/flat-fee.chargy', '/poiEvidence/priceEvidence/priceStatements/0').priceStatus.prices[0].elements;
        if (canonical(flat.map(item => item.priceComponents.map(component => [ component.type, 'stepSize' in component ]))) !== '[[["ENERGY",true],["FLAT",false]]]')
            fail('chargy/POIPrices/flat-fee.chargy: no element of an energy price in a step size and a flat fee in none');
        priceVector('sessionPrice-flat-fee', 'POIPrices', 'flat-fee.chargy',
                    `${OWN_SAYS['flat-fee.chargy']}. A flat fee has no step size, so the profile asks none of it: signed, agreed and published, the price is bound, its rate of energy given.`,
                    'valid valid bound valid not-proven', { digest: digestOf('flat-fee.chargy'), algorithm: 'Ed25519', energyPerKWh: '0.35' },
                    { specified: `${basis('Session-bound prices', 'SessionPriceEvidence.cs')}; WWCP_POI c4c3c5a` });

        // A publication required (P11): not refused, the result names it - "Required price publication evidence is
        // incomplete" among the diagnostics, where the checks reach their end, a price unsupported too (D36, fixed in
        // WWCP_POI.TS: it named it only of a price without failure).
        const REQUIRED = `${basis('Session-bound prices', 'SessionPriceEvidence.cs')}; ${SPEC}, 14.5`;
        priceVector('sessionPrice-publication-required-published', 'POIPrices', 'session-with-price.chargy', `${said('POIPrices', 'session-with-price.chargy')}, a publication required: it is published.`,
                    'valid valid bound valid not-proven', ED(), { policy: { requirePublication: true }, specified: REQUIRED, organizations: [] });
        priceVector('sessionPrice-publication-required-missing', 'POIPrices', 'missing-publication.chargy', `${said('POIPrices', 'missing-publication.chargy')}, a publication required: the result names it missing.`,
                    'valid valid bound missing not-proven', ED(), { policy: { requirePublication: true }, specified: REQUIRED, organizations: [], requiredPublicationIncomplete: true });
        priceVector('sessionPrice-publication-required-unsupported', 'POIPrices', 'contract-mode-unpublished.chargy', `${OWN_SAYS['contract-mode-unpublished.chargy']}, a publication required: the price unsupported, the publication missing.`,
                    'valid valid unsupported missing not-proven', ED(), { policy: { requirePublication: true }, specified: REQUIRED, organizations: [], requiredPublicationIncomplete: true });

        // Price statements of a station proof advancing by more than 1,000,000 (P7, D35): a server would not have taken
        // them (12.2), so the price evidence fails - no price applies, none is selected; both name the advance among the
        // diagnostics. By 1,000,000 they are taken.
        priceVector('sessionPrice-sequence-advance-1000000', 'POIPrices', 'price-sequence-advance.chargy', `${OWN_SAYS['price-sequence-advance.chargy']}: the later one is selected, agreed and bound.`,
                    'valid valid bound missing not-proven', { digest: digestOf('price-sequence-advance.chargy'), algorithm: 'Ed25519', energyPerKWh: '0.35' },
                    { specified: `${basis('Session-bound prices', 'SessionPriceEvidence.cs')}; ${SPEC}, 12.2` });
        priceVector('sessionPrice-sequence-gap', 'POIPrices', 'price-sequence-gap.chargy', `${OWN_SAYS['price-sequence-gap.chargy']}: the evidence fails, no price applies, none is selected.`,
                    'valid missing invalid missing not-proven', null,
                    { specified: `${basis('Session-bound prices', 'SessionPriceEvidence.cs')}; ${SPEC}, 12.2` });
        priceVector('sessionPrice-sequence-gap-1000001', 'POIPrices', 'price-sequence-gap-1000001.chargy', `${OWN_SAYS['price-sequence-gap-1000001.chargy']}: the evidence fails, no price applies, none is selected.`,
                    'valid missing invalid missing not-proven', null,
                    { specified: `${basis('Session-bound prices', 'SessionPriceEvidence.cs')}; ${SPEC}, 12.2` });

        // The profile of contracts (WWCP_POI `b414296`, WWCP_POI.TS `f8b3992`): an agreement is bound where its profile
        // is the one of its charging mode - the simple one of `adhoc`, that of contracts of `contract` -, unsupported of any
        // other; the rates are given of either profile. contract-mode.chargy, `contract` of the simple profile, stays
        // unsupported (above).
        quoted(TS_README,  'The profile of contracts, `chargy-contract-gross-rates/v1`, fixes the same rates of a session started', 'the profile of contracts');
        quoted(POI_README, '(`adhoc`), of the profile of contracts (`chargy-contract-gross-rates/v1`) of the same rates one started through an', 'the profile of contracts');
        const contract = `${basis('Session-bound prices', 'SessionPriceEvidence.cs')}; WWCP_POI b414296`;
        for (const [ name, applicability, why ] of [
            [ 'contract-profile',       'bound',       'Its profile is the one of its charging mode: signed, agreed and published, the price is bound, its rate of energy given.' ],
            [ 'adhoc-contract-profile', 'unsupported', 'Its profile is not the one of its charging mode, the simple one: the price is selected and its rate given, but not bound.' ],
            [ 'subscription-mode',      'unsupported', 'Neither profile is one of its charging mode: the price is selected and its rate given, but not bound.' ],
        ]) {
            const agreement = at(`POIPrices/${name}.chargy`, '/poiEvidence/priceEvidence/agreement');
            if (agreement.pricingProfile !== CONTRACT_PROFILE)
                fail(`chargy/POIPrices/${name}.chargy: its agreement is not of the profile of contracts`);
            priceVector(`sessionPrice-${name}`, 'POIPrices', `${name}.chargy`, `${OWN_SAYS[`${name}.chargy`]}. ${why}`,
                        `valid valid ${applicability} valid not-proven`, ED(), { specified: contract });
        }
    }

    // ---- Receipts of witnesses (PricePublicationVerification): without a policy of witnesses, no receipt counts; with
    //      witness-policy.json accepted, two organizations, receipts of organization A (two Ed25519 keys, counting once)
    //      and B (ML-DSA-65) before the signed start.
    {
        const POLICY = { publicationPolicy: ref('POIPublication/witness-policy.json') };
        const A = 'Demo independent organization A', B = 'Demo independent organization B';
        const publication = (name, description, withoutPolicy, withPolicy, organizations) => {
            priceVector(`publication-${name}`, 'POIPublication', `${name}.chargy`, `${description}; no policy of witnesses accepted.`, `valid valid bound valid ${withoutPolicy}`, ED());
            priceVector(`publication-${name}-accepted`, 'POIPublication', `${name}.chargy`, `${description}; witness-policy.json accepted.`, `valid valid bound valid ${withPolicy}`, ED(), { policy: POLICY, organizations });
        };
        publication('session-before-start', 'Receipts of organizations A and B, both before the signed start',                       'not-proven', 'witnessed-before-signed-start', [ A, B ]);
        publication('no-receipts',          'No receipts',                                                                          'not-proven', 'not-proven', []);
        publication('late-receipt',         'The receipt of organization B after the signed start',                                  'not-proven', 'not-proven', [ A ]);
        publication('clock-overlap',        'The receipt of organization B within its clock error of the signed start',              'not-proven', 'not-proven', [ A ]);
        publication('same-organization',    'Both receipts of organization A, of its two keys: one organization',                    'not-proven', 'not-proven', [ A ]);
        publication('unknown-witness',      'A receipt of a witness the policy does not name',                                       'not-proven', 'not-proven', [ A ]);
        publication('wrong-price',          'A receipt of another price statement',                                                  'not-proven', 'invalid', [ A ]);
        publication('wrong-signed-price',   'A receipt binding another signed price statement',                                      'not-proven', 'invalid', [ A ]);
        publication('wrong-tariff',         'A receipt binding another tariff',                                                      'not-proven', 'invalid', [ A ]);
        publication('wrong-checkpoint',     'A receipt naming another checkpoint',                                                   'not-proven', 'invalid', [ A ]);
        publication('tampered-receipt',     'A receipt whose source URL was changed after it was signed',                            'not-proven', 'invalid', [ A ]);
        publication('future-receipt',       'A receipt signed after the time of the verification',                                   'not-proven', 'invalid', [ A ]);
        publication('private-source',       'A receipt of a private source URL, changed after it was signed',                         'invalid',    'invalid', [ A ]);
    }

    // ---- Customer consent receipts in SessionPriceEvidence (14.5, 14.9): bilateral pre-start CPO receipt, caller-pinned
    //      ephemeral key or receipt digest, wrong pin, party-key reuse, post-start/expired windows, bait-and-switch price,
    //      chargingMode mismatch and signature tampering.
    {
        const CV = 'POIPrices/consent-vectors.json';
        priceVector('consent-session-bilateral',            'POIPrices', 'consent-valid.chargy',                `${OWN_SAYS['consent-valid.chargy']}; no local consentPolicy pinned.`, 'valid valid bound valid not-proven', ED(), { customerConsent: 'bilateral-receipt-verified' });
        priceVector('consent-session-driver-pinned',        'POIPrices', 'consent-valid.chargy',                `${OWN_SAYS['consent-valid.chargy']}; pinned to the driver's ephemeral key thumbprint.`, 'valid valid bound valid not-proven', ED(), { policy: { consentPolicy: ref(CV, '/driverPinPolicy') }, customerConsent: 'driver-pinned-receipt-verified' });
        priceVector('consent-session-receipt-pinned',       'POIPrices', 'consent-valid.chargy',                `${OWN_SAYS['consent-valid.chargy']}; pinned to the expected receipt SHA-256.`, 'valid valid bound valid not-proven', ED(), { policy: { consentPolicy: ref(CV, '/receiptPinPolicy') }, customerConsent: 'driver-pinned-receipt-verified' });
        priceVector('consent-session-wrong-pin',            'POIPrices', 'consent-valid.chargy',                `${OWN_SAYS['consent-valid.chargy']}; caller pins another ephemeral key thumbprint.`, 'valid valid bound valid not-proven', ED(), { policy: { consentPolicy: ref(CV, '/wrongPinPolicy') }, customerConsent: 'invalid' });
        priceVector('consent-session-cpo-key-reused',       'POIPrices', 'consent-cpo-key.chargy',              `${OWN_SAYS['consent-cpo-key.chargy']}.`, 'valid valid bound valid not-proven', ED(), { customerConsent: 'invalid' });
        priceVector('consent-session-rno-key-reused',       'POIPrices', 'consent-rno-key.chargy',              `${OWN_SAYS['consent-rno-key.chargy']}.`, 'valid valid bound valid not-proven', ED(), { customerConsent: 'invalid' });
        priceVector('consent-session-countersigned-after-start', 'POIPrices', 'consent-after-start.chargy',     `${OWN_SAYS['consent-after-start.chargy']}.`, 'valid valid bound valid not-proven', ED(), { customerConsent: 'invalid' });
        priceVector('consent-session-expired-before-start', 'POIPrices', 'consent-expired-before-start.chargy', `${OWN_SAYS['consent-expired-before-start.chargy']}.`, 'valid valid bound valid not-proven', ED(), { customerConsent: 'invalid' });
        priceVector('consent-session-wrong-price-statement','POIPrices', 'consent-wrong-price.chargy',          `${OWN_SAYS['consent-wrong-price.chargy']}.`, 'valid valid bound valid not-proven', ED(), { customerConsent: 'invalid' });
        priceVector('consent-session-mode-mismatch',        'POIPrices', 'consent-mode-mismatch.chargy',        `${OWN_SAYS['consent-mode-mismatch.chargy']}.`, 'valid valid bound valid not-proven', ED(), { customerConsent: 'invalid' });
        priceVector('consent-session-tampered-customer-sig','POIPrices', 'consent-tampered-customer.chargy',    `${OWN_SAYS['consent-tampered-customer.chargy']}.`, 'valid valid bound valid not-proven', ED(), { customerConsent: 'invalid' });
        priceVector('consent-session-tampered-countersig',  'POIPrices', 'consent-tampered-counter.chargy',     `${OWN_SAYS['consent-tampered-counter.chargy']}.`, 'valid valid bound valid not-proven', ED(), { customerConsent: 'invalid' });
    }

    // ---- Trust transitions (VerifiedTrustTransition), of the trust anchor and operator of POITrustTransitions/vectors.json
    //      at its time: both quorums signed; the policy of the next anchor, calculated here; a transition opening epoch 2.
    const TT        = 'POITrustTransitions/vectors.json';
    const NOW       = at(TT, '/now');
    const ttTrust   = { anchor: ref(TT, '/anchor'), keyStatement: ref(TT, '/operator/keyStatement'), at: NOW, context: 'current' };
    const transition = (id, file, pointer, description, epoch) =>
        accept({ id, kind: 'trustTransition', basis: basis('CPO envelope authority and compact trust succession', 'TrustTransition.cs'), description, trust: ttTrust,
                 operator: ref(TT, '/operator'), transition: ref(file, pointer), acceptedAt: NOW, sequence: 0,
                 result: { requiredConsensus: 2, signedByOld: 2, signedByNext: 2, policyId: policyIdOf(at(file, pointer + '/toAnchor')), epoch } });
    transition('trustTransition-policy-in-order', SHARED_TRANSITION_FILE, '/policy', 'Old and new two-holder quorums sign a new anchor URL, identity keys, statement and certificates.', 1);
    transition('trustTransition-epoch', 'POITrustTransitions/epoch-transition.json', '', 'A transition opening epoch 2: the final checkpoint of epoch 1, the deterministic genesis of epoch 2 and its first checkpoint.', 2);
    transition('trustTransition-epoch-of-vectors', SHARED_TRANSITION_FILE, '/epoch', 'The epoch transition of trust-transition-shared.json, which WWCP_POI.TS and WWCP_POI3 share.', 2);
    transition('trustTransition-policy-padded', 'POIPrices/trust-transition-padded.json', '', `${OWN_SAYS['trust-transition-padded.json']}: taken.`, 1);

    // ---- The keys a CPO signs its documents with (AuthorizedChargingDocumentKeys): of the proof of its station.
    accept({ id: 'chargingDocumentKeys-base', kind: 'chargingDocumentKeys', basis: basis('CPO envelope authority and compact trust succession', 'AuthorizedChargingDocumentKeys.cs'),
             description: 'The keys DE*POI may sign its charging documents with, of the proof of DE*POI*E1*1: its one Ed25519 key, as COSE names its algorithm.',
             trust: ttTrust, proof: ref(TT, '/baseProof'), request: { evseId: EVSE, operatorId: 'DE*POI', at: '2026-11-01T00:05:01.000Z' },
             result: { chargingStationId: 'DE*POI*S1', keys: all(at(TT, '/baseProof'), value => Array.isArray(value.signingKeys) && value['@id'] === 'DE*POI')[0].signingKeys.map(key => ({ id: key['@id'], algorithm: 'EdDSA-Ed25519' })) } });

    // ---- What is calculated alone, here as well: policy identities, the digest of a key statement, what a receipt binds.
    for (const [ id, pointer, description ] of [ [ 'trustPolicyId-anchor', '/anchor', 'The trust anchor of vectors.json.' ],
                                               [ 'trustPolicyId-target', '/targetAnchor', 'The trust anchor a transition of vectors.json delegates to.' ] ])
        accept({ id, kind: 'trustPolicyId', basis: basis('CPO envelope authority and compact trust succession', 'TrustTransition.cs'), description: `${description} Its policy identity: the SHA-256 of the canonical JSON of {network, holders, minConsensus, urls}.`,
                 trustAnchor: ref(TT, pointer), result: { policyId: policyIdOf(at(TT, pointer)) } });
    for (const [ id, pointer, description ] of [ [ 'keyStatementDigest-operator', '/operator/keyStatement', 'The key statement of the operator of vectors.json.' ],
                                               [ 'keyStatementDigest-target', '/targetOperator/keyStatement', 'The key statement of the operator a transition of vectors.json delegates to.' ] ])
        accept({ id, kind: 'keyStatementDigest', basis: basis('CPO envelope authority and compact trust succession', 'TrustTransition.cs'), description: `${description} Its digest: the SHA-256 of its content, with its @context, without its signatures.`,
                 keyStatement: ref(TT, pointer), result: { digest: keyStatementDigestOf(at(TT, pointer)) } });
    {
        const SESSION   = 'POIPublication/session-before-start.chargy';
        const statement = '/poiEvidence/priceEvidence/priceStatements/0';
        const tariff    = '/poiEvidence/priceEvidence/chargingStationProof/roamingNetwork/chargingStationOperators/0/chargingTariffs/0';
        accept({ id: 'offerHashes-session-before-start', kind: 'offerHashes', basis: basis('Independent price publication receipts', 'PricePublication.cs'),
                 description: 'What a receipt binds of an offer: the SHA-256 of the canonical JSON of the price statement as signed, its value included, and of the tariff selected.',
                 priceStatement: ref(SESSION, statement), tariff: ref(SESSION, tariff),
                 result: { priceStatementSHA256: sha256(utf8(canonical(at(SESSION, statement)))), tariffSHA256: sha256(utf8(canonical(at(SESSION, tariff)))) } });
    }

    // ---- Refusals: what both refuse, each with its control - the same check, of what the refusal is about given
    //      otherwise, which both take - and what changes from the control to the refusal, checked here: in the case
    //      ("changes", all of it), and where a document of the run is another one, in that document ("documentChanges",
    //      prefixes covering every difference, each one at least). Where both word the refusal alike, "reason" names it.
    const REFUSAL_FIELDS = [ 'id', 'kind', 'basis', 'description', 'expected', 'control', 'reason', 'reasons', 'changes', 'documentChanges', 'knownDeviations', 'deviation' ];
    const refuse = ({ control, changes, documentChanges, reason, ...vector }) => {
        const refused   = Object.fromEntries(Object.entries(vector).filter(([ key ]) => !REFUSAL_FIELDS.includes(key)));
        anchor(`what ${vector.id} changes`, JSON.stringify(differences(refused, control).sort()), JSON.stringify([ ...changes ].sort()));
        const documents = [ ...new Set(changes.filter(path => /\/(file|pointer)$/.test(path)).map(path => path.replace(/\/(file|pointer)$/, ''))) ];
        if (documents.length !== (documentChanges === undefined ? 0 : 1))
            fail(`${vector.id}: ${documents.length} documents change, ${documentChanges === undefined ? 'none' : 'one'} named`);
        for (const path of documents) {
            const named  = (object) => path.split('/').slice(1).reduce((item, key) => item[key], object);
            const docOf  = (r) => r.documents === OWN_CHARGY ? ownAt(r.file, r.pointer) : chargyAt(r.file, r.pointer);
            const found  = differences(docOf(named(refused)), docOf(named(control)));
            const covers = (prefix, difference) => difference === prefix || difference.startsWith(prefix + '/');
            const loose  = found.filter(difference => !documentChanges.some(prefix => covers(prefix, difference)));
            const unused = documentChanges.filter(prefix => !found.some(difference => covers(prefix, difference)));
            if (loose.length > 0 || unused.length > 0)
                fail(`${vector.id}: the document of ${path} differs${loose.length > 0 ? ` in ${loose.join(', ')} as well` : ''}${unused.length > 0 ? ` not in ${unused.join(', ')}` : ''}`);
        }
        vectors.push({ expected: 'refused', ...vector, control, ...(reason === undefined ? {} : { reason }), changes, ...(documentChanges === undefined ? {} : { documentChanges }) });
    };

    // Both word these alike, WWCP_POI3 with a "!" at the end.
    const NO_TRIAL  = 'Select exactly one explicitly identified meter key; no trial verification across keys';
    const NO_MATCH  = 'The signed meter identity does not match the selected EVSE meter';
    const OTHER_EVSE = 'DE*POI*E9*9';
    const statementNotValid = (time, statement) => `The key statement is not valid at ${time}: it was signed at ${statement.signedAt} and is valid until ${statement.validUntil}!`;

    // ---- The key of a meter: a proof of another meter, a key or meter or EVSE the proof does not give, two keys and none
    //      asked for, a key of a SubjectPublicKeyInfo read as a COSE key. The trust is the bootstrap of the session.
    {
        const SESSION   = 'POISession/completed-session-with-evse-proof.chargy';
        const session   = provenance('POISession');
        const B         = basis('Meter-key association', 'VerifiedMeterKeyBinding.cs');
        const meterCase = (file, request = {}) => ({ trust: bootstrapOf(SESSION, session.generatedAt), proof: ref(file, '/poiEvidence/chargingStationProof'),
                                                     request: { evseId: EVSE, meterSerialNumber: SERIAL, keyFormat: 'spki-der', ...request } });
        const refuseKey = (id, description, refused, control, reason, changes, documentChanges) =>
            refuse({ id, kind: 'meterKey', basis: B, description, ...refused, control, ...(typeof reason === 'object' ? { reasons: reason } : { reason }), changes, documentChanges });
        const AMBIGUOUS = 'POISession/ambiguous-meter-keys.chargy', WRONG_METER = 'POISession/wrong-meter-proof.chargy';
        const SERIAL_OF_THE_EVSE = '/roamingNetwork/chargingStationOperators/0/chargingPools/0/chargingStations/@leaves/0/@entity/EVSEs/0/energyMeter/serialNumber';
        anchor('the serial number of the meter of DE*POI*E1*1 in its proof', chargyAt(SESSION, '/poiEvidence/chargingStationProof' + SERIAL_OF_THE_EVSE), SERIAL);

        refuseKey('meterKey-ambiguous', `${said('POISession', 'ambiguous-meter-keys.chargy')}: no key asked for by its identification.`,
                  meterCase(AMBIGUOUS), meterCase(AMBIGUOUS, { keyId: session.meterKeyId }), NO_TRIAL, [ '/request/keyId' ]);
        refuseKey('meterKey-unknown-key', 'A key of the meter asked for by an identification the proof does not give.',
                  meterCase(SESSION, { keyId: '00'.repeat(32) }), meterCase(SESSION, { keyId: session.meterKeyId }), NO_TRIAL, [ '/request/keyId' ]);
        refuseKey('meterKey-wrong-meter-proof', `${said('POISession', 'wrong-meter-proof.chargy')}: the proof, attested again, names another serial number for the meter of the EVSE.`,
                  meterCase(WRONG_METER), meterCase(SESSION), NO_MATCH, [ '/proof/file' ], [ SERIAL_OF_THE_EVSE, '/commitId', '/revision', '/attestations' ]);
        refuseKey('meterKey-other-serial', 'The key of a meter of another serial number than the proof gives the EVSE.',
                  meterCase(SESSION, { meterSerialNumber: 'CHARGY-POI-METER-002' }), meterCase(SESSION), NO_MATCH, [ '/request/meterSerialNumber' ]);
        refuseKey('meterKey-other-meter', 'The key of the meter of the EVSE asked for with the identification of another meter.',
                  meterCase(SESSION, { meterId: 'DE*POI*M2' }), meterCase(SESSION, { meterId: 'DE*POI*M1' }), NO_MATCH, [ '/request/meterId' ]);
        refuseKey('meterKey-other-evse', 'The key of the meter of an EVSE the proof does not give.',
                  meterCase(SESSION, { evseId: OTHER_EVSE }), meterCase(SESSION), `The proof gives no charging station of the EVSE '${OTHER_EVSE}' completely!`, [ '/request/evseId' ]);
        refuseKey('meterKey-cose-key', 'The key of the meter, a SubjectPublicKeyInfo, read as a COSE key: no COSE key, 90 bytes following the first item of CBOR.',
                  meterCase(SESSION, { keyFormat: 'cose-key' }), meterCase(SESSION),
                  'The measurement COSE key is invalid: 90 unexpected trailing byte(s) after the CBOR data item!', [ '/request/keyFormat' ]);

        // A declared algorithm not the one of the key (P12, D39): refused as an invalid key, before any certificate.
        {
            const declared = (name) => ({ ...meterCase(SESSION), proof: ref(MKV, `/declaredAlgorithmProofs/${name}`) });
            for (const [ name, what ] of [ [ 'other-curve', 'ECDSA-secp256r1, another curve' ], [ 'other-name', 'ECDSA-P384, the curve named otherwise than the specification names it' ],
                                           [ 'number', 'the number 384, no name' ], [ 'null', 'null' ] ])
                refuse({ id: `meterKey-declared-algorithm-${name}`, kind: 'meterKey', basis: `${B}; ${SPEC}, 14.1`,
                         description: `The P-384 SubjectPublicKeyInfo of meterKey-declared-algorithm, declaring as its algorithm ${what}: not the one of the key.`,
                         ...declared(name), control: declared('matching'), reason: 'The declared measurement key algorithm does not match the key',
                         changes: [ '/proof/pointer' ], documentChanges: [ '/roamingNetwork/chargingStationOperators/0/chargingPools/0/chargingStations/@leaves/0/@entity/EVSEs/0/energyMeter/publicKeys/0/algorithm', '/commitId', '/attestations' ] });
        }

        const mkv = at(MKV, '');
        const sessionTrust = bootstrapOf(SESSION, session.generatedAt);
        const mkvCase = (pointer, request = {}) => ({
            trust: sessionTrust,
            proof: ref(MKV, pointer),
            request: { evseId: EVSE, meterSerialNumber: SERIAL, keyFormat: 'spki-der', ...request },
        });
        const EVSE_METER_PATH = '/roamingNetwork/chargingStationOperators/0/chargingPools/0/chargingStations/@leaves/0/@entity/EVSEs/0/energyMeter';

        refuseKey('meterKey-no-cross-source-fallback',
                  'Station energyMeter serial number requested under default evse-meter source: refused without falling back to chargingStation.energyMeters.',
                  mkvCase('/multiSourceProof', { meterSerialNumber: 'STATION-EDL40-METER-01', trustedCertificates: [ mkv.certificates.metrologyRootCA ] }),
                  mkvCase('/multiSourceProof', { meterSerialNumber: 'STATION-EDL40-METER-01', meterSource: 'station-meter', trustedCertificates: [ mkv.certificates.metrologyRootCA ] }),
                  NO_MATCH, [ '/request/meterSource' ]);

        refuseKey('meterKey-no-station-signer-fallback',
                  'ChargingStation serial number requested under default evse-meter source: refused without falling back to chargingStation.publicKeys.',
                  mkvCase('/multiSourceProof', { meterSerialNumber: 'STATION-WB-2026-01' }),
                  mkvCase('/multiSourceProof', { meterSerialNumber: 'STATION-WB-2026-01', meterSource: 'charging-station' }),
                  NO_MATCH, [ '/request/meterSource' ]);

        refuseKey('meterKey-missing-station-meters',
                  'Explicit station-meter source requested against a station proof whose chargingStation has no energyMeters array.',
                  meterCase(SESSION, { meterSource: 'station-meter' }),
                  meterCase(SESSION),
                  'The charging station of the selected EVSE supplies no station energy meters', [ '/request/meterSource' ]);

        refuseKey('meterKey-missing-station-keys',
                  'Explicit charging-station source requested against a station proof whose chargingStation declares no measurement publicKeys or signatureMethods.',
                  meterCase(SESSION, { meterSource: 'charging-station' }),
                  meterCase(SESSION),
                  'The charging station of the selected EVSE supplies no station measurement keys', [ '/request/meterSource' ]);

        refuseKey('meterKey-unsupported-signature-method',
                  'EDL40 signatureMethod requested against an OCMF-only EVSE meter: refused as unsupported-signature-method.',
                  meterCase(SESSION, { signatureMethod: 'EDL40' }),
                  meterCase(SESSION, { signatureMethod: 'OCMF' }),
                  "The selected measurement signer does not declare the requested signature method 'EDL40'", [ '/request/signatureMethod' ]);

        refuseKey('meterKey-unsupported-rsa-key',
                  'EVSE meter declaring an RSA-2048 SubjectPublicKeyInfo: refused as unsupported-key.',
                  mkvCase('/rsaProof'),
                  mkvCase('/p384Proof'),
                  "Unsupported measurement public key algorithm '1.2.840.113549.1.1.1'",
                  [ '/proof/pointer' ], [ EVSE_METER_PATH + '/publicKeys/0', '/commitId', '/attestations' ]);

        refuseKey('meterKey-cert-missing-when-required',
                  'Meter key without an X.509 certificateChain refused when requireCertificateChain is true.',
                  mkvCase('/p192UncompressedProof', { requireCertificateChain: true }),
                  mkvCase('/p192UncompressedProof'),
                  'The measurement public key supplies no X.509 certificateChain', [ '/request/requireCertificateChain' ]);

        refuseKey('meterKey-cert-untrusted-ca',
                  'Valid meter X.509 certificate chain checked against an unrelated caller-pinned root CA: refused as untrusted-certificate.',
                  mkvCase('/certLeafOnlyProof', { trustedCertificates: [ mkv.certificates.foreignRootCA ] }),
                  mkvCase('/certLeafOnlyProof', { trustedCertificates: [ mkv.certificates.metrologyRootCA ] }),
                  'The measurement certificate chain does not terminate at a caller-trusted CA certificate', [ '/request/trustedCertificates/0' ]);

        refuseKey('meterKey-cert-expired',
                  'Meter X.509 certificate expired before context.evaluatedAt: refused as invalid-key.',
                  mkvCase('/certExpiredProof'),
                  mkvCase('/certChainProof'),
                  'The certificate 1 of the measurement public key is not valid at',
                  [ '/proof/pointer' ], [ EVSE_METER_PATH + '/publicKeys/0/certificateChain/0', '/commitId', '/attestations' ]);

        refuseKey('meterKey-cert-no-digital-signature',
                  'End-entity meter X.509 certificate whose keyUsage omits digitalSignature: refused as invalid-key.',
                  mkvCase('/certNoDigitalSigProof'),
                  mkvCase('/certChainProof'),
                  'The end-entity measurement certificate does not allow digital signatures',
                  [ '/proof/pointer' ], [ EVSE_METER_PATH + '/publicKeys/0/certificateChain/0', '/commitId', '/attestations' ]);

        refuseKey('meterKey-cert-non-ca-issuer',
                  'Meter X.509 certificateChain whose issuing certificate lacks basicConstraints cA=true: refused as invalid-key.',
                  mkvCase('/certNonCAIssuerProof'),
                  mkvCase('/certChainProof'),
                  'The certificate 1 of a measurement public key is not validly issued by the CA certificate 2',
                  [ '/proof/pointer' ], [ EVSE_METER_PATH + '/publicKeys/0/certificateChain', '/commitId', '/attestations' ]);
    }

    // ---- The keys of a meter refused (14.1): their Base64, DER and CBOR, algorithm, curve and point, identification and
    //      certificates, one of many of one proof named by the request. The trust is the bootstrap of the session.
    refusedMeterKeyVectors({ accept, refuse, ref, at, basis, evse: EVSE, serial: SERIAL, session: provenance('POISession'),
                             trust: bootstrapOf('POISession/completed-session-with-evse-proof.chargy', provenance('POISession').generatedAt) });

    // ---- The certificate chain of the key of a meter by the rules of 14.1 (WWCP_POI bab34e7): of the P-256 key of the
    //      meter of the session, each chain in a station proof attested again (chargy/POIPrices/meter-certificate-chains.json).
    //      The structure of a certificate is refused as invalid-key, its signature algorithm as untrusted-certificate.
    {
        const SESSION   = 'POISession/completed-session-with-evse-proof.chargy';
        const session   = provenance('POISession');
        const CHAINS    = 'POIPrices/meter-certificate-chains.json';
        const chains    = at(CHAINS, '');
        const B         = basis('Meter-key association', 'VerifiedMeterKeyBinding.cs');
        const CHAIN_OF  = '/roamingNetwork/chargingStationOperators/0/chargingPools/0/chargingStations/@leaves/0/@entity/EVSEs/0/energyMeter/publicKeys/0/certificateChain';
        const chainCase = (name, request = {}) => ({ trust: bootstrapOf(SESSION, session.generatedAt), proof: ref(CHAINS, `/proofs/${name}`),
                                                     request: { evseId: EVSE, meterSerialNumber: SERIAL, keyFormat: 'spki-der', ...request } });
        const key       = at(CHAINS, '/proofs/valid' + CHAIN_OF.replace(/\/certificateChain$/, ''));
        anchor('the key of the meter of the certificate chains, the key of the meter of the session', key['@id'], session.meterKeyId);
        const chained   = (id, description, name, request = {}, certificateTrust = 'chain-verified') => accept({
            id, kind: 'meterKey', basis: B, description, ...chainCase(name, request),
            result: { evseId: EVSE, chargingStationId: 'DE*POI*S1', meterSource: 'evse-meter', meterId: 'DE*POI*M1', meterSerialNumber: SERIAL,
                      signatureMethods: [ 'OCMF' ], signatureMethod: null, certificateTrust,
                      keyId: key['@id'], keyIdScheme: 'sha256-spki', canonicalKeyId: coseThumbprintOfSPKI(key.key), algorithm: 'ECDSA-secp256r1',
                      encodings: [ 'COSE_Key', 'CBOR', 'base64' ], association: 'current-snapshot' } });
        const refuseChain = (id, description, name, control, reason) =>
            refuse({ id, kind: 'meterKey', basis: B, description, ...chainCase(name), control: chainCase(control), reason,
                     changes: [ '/proof/pointer' ], documentChanges: [ CHAIN_OF, '/commitId', '/attestations' ] });
        const refuseRequest = (id, description, name, request, controlRequest, reason, changes) =>
            refuse({ id, kind: 'meterKey', basis: B, description, ...chainCase(name, request), control: chainCase(name, controlRequest), reason, changes });
        const CERTIFICATE = (n) => `The certificate ${n} of the measurement public key`;
        const ANCHOR      = 'The caller-trusted CA certificate issuing the measurement certificate chain';

        chained('meterKey-cert-four-certificates', 'A certificateChain of 4 certificates, the most it may hold: the meter certificate, two intermediate CAs and the root.', 'fourCertificates');
        chained('meterKey-cert-self-issued-not-counted', 'A root of pathLenConstraint 0 above a self-issued intermediate CA (of the name of the root, a key of its own): a self-issued certificate is no intermediate to count (RFC 5280 6.1.4).', 'selfIssued');
        chained('meterKey-cert-critical-eku-any', 'A meter certificate whose critical extendedKeyUsage holds anyExtendedKeyUsage besides clientAuth.', 'criticalEKUWithAny');
        chained('meterKey-cert-non-critical-eku', 'A meter certificate whose extendedKeyUsage, not critical, holds clientAuth alone: a non-critical extendedKeyUsage is not evaluated.', 'nonCriticalEKU');
        chained('meterKey-cert-rsassa-pss-sha256', 'A meter certificate signed by an RSA-2048 CA with RSASSA-PSS of SHA-256 and MGF1 of SHA-256.', 'rsaPSSSHA256');
        chained('meterKey-cert-ml-dsa-65-ca', 'A meter certificate signed by an ML-DSA-65 CA, of the algorithms accepted by default.', 'mlDsa65');
        // The validity of the certificates of the key (P13, D34): of a chain a caller-trusted CA issues, both bounds include
        // the anchor's. WWCP_POI3 includes its notAfter alone.
        const validity = (id, description, name, request, certificateTrust, certificateNotBefore, certificateNotAfter, deviates) => accept({
            id, kind: 'meterKeyValidity', basis: B, description, ...chainCase(name, request), result: { certificateTrust, certificateNotBefore, certificateNotAfter },
            ...(deviates === undefined ? {} : deviation(deviates)) });
        validity('meterKey-cert-validity-chain', 'The validity of the certificates of a chain of the meter certificate and its root: from the later notBefore to the earlier notAfter of both.', 'valid', {},
                 'chain-verified', '2026-01-01T00:00:00.000Z', '2028-01-01T00:00:00.000Z');
        validity('meterKey-cert-validity-anchor-not-after', 'The meter certificate alone, issued by a caller-trusted root valid until 2027-06-01, before the meter certificate expires: the validity ends with the anchor.', 'leafOnly',
                 { trustedCertificates: [ chains.trusted.rootUntilJune ] }, 'ca-anchored', '2026-01-01T00:00:00.000Z', '2027-06-01T00:00:00.000Z');
        validity('meterKey-cert-validity-anchor-not-before', 'The meter certificate alone, issued by a caller-trusted root valid from 2026-06-01, after the meter certificate begins: the validity begins with the anchor.', 'leafOnly',
                 { trustedCertificates: [ chains.trusted.rootFromJune ] }, 'ca-anchored', '2026-06-01T00:00:00.000Z', '2028-01-01T00:00:00.000Z');

        chained('meterKey-cert-anchored-path-length', 'A chain of the meter certificate and an intermediate CA, issued by a caller-trusted root of pathLenConstraint 1.', 'intermediate',
                { trustedCertificates: [ chains.trusted.rootPathLength1 ] }, 'ca-anchored');

        refuseChain('meterKey-cert-five-certificates', 'A certificateChain of 5 certificates, one more than it may hold.', 'fiveCertificates', 'fourCertificates',
                    'The certificateChain of a measurement public key must not hold more than 4 certificates');
        refuseChain('meterKey-cert-duplicate', 'A certificateChain giving its root twice.', 'duplicate', 'valid',
                    `${CERTIFICATE(3)} appears more than once in its certificateChain`);
        refuseChain('meterKey-cert-version-1', 'A meter certificate of X.509 version 1, without extensions.', 'version1', 'valid',
                    `${CERTIFICATE(1)} must be an X.509 v3 certificate`);
        refuseChain('meterKey-cert-signature-algorithm-mismatch', 'A meter certificate signed with Ed25519 whose TBSCertificate names ecdsa-with-SHA256.', 'signatureAlgorithmMismatch', 'valid',
                    `${CERTIFICATE(1)} names another signature algorithm inside its TBSCertificate than outside`);
        refuseChain('meterKey-cert-repeated-extension', 'A meter certificate naming its keyUsage twice.', 'repeatedExtension', 'valid',
                    `${CERTIFICATE(1)} repeats the extension '2.5.29.15'`);
        refuseChain('meterKey-cert-leaf-critical-policies', 'A meter certificate marking its certificatePolicies critical.', 'leafCriticalPolicies', 'leafPolicies',
                    `${CERTIFICATE(1)} marks the extension '2.5.29.32' critical, which a verifier does not evaluate`);
        refuseChain('meterKey-cert-ca-critical-policies', 'A root CA of the chain marking its certificatePolicies critical.', 'caCriticalPolicies', 'caPolicies',
                    `${CERTIFICATE(2)} marks the extension '2.5.29.32' critical, which a verifier does not evaluate`);
        refuseChain('meterKey-cert-path-length', 'A root of pathLenConstraint 0 above an intermediate CA that is not self-issued.', 'pathLength0', 'pathLength1',
                    `${CERTIFICATE(3)} allows 0 intermediate CA certificates below it, but 1 follow`);
        refuseChain('meterKey-cert-leaf-ca', 'A meter certificate of basicConstraints cA = true.', 'leafCA', 'valid',
                    'The end-entity measurement certificate must not be a CA certificate');
        refuseChain('meterKey-cert-negative-path-length', 'A meter certificate whose basicConstraints sets cA = true and pathLenConstraint = -1.', 'negativePathLength', 'valid',
                    `${CERTIFICATE(1)} has an invalid basicConstraints extension`);
        refuseChain('meterKey-cert-non-ca-with-path-length', 'A meter certificate whose basicConstraints leaves cA false and sets pathLenConstraint = 0 (RFC 5280 4.2.1.9).', 'nonCAWithPathLength', 'valid',
                    `${CERTIFICATE(1)} has an invalid basicConstraints extension`);
        refuseChain('meterKey-cert-critical-eku-without-any', 'A meter certificate whose critical extendedKeyUsage holds clientAuth alone, no anyExtendedKeyUsage.', 'criticalEKUWithoutAny', 'criticalEKUWithAny',
                    'The critical extendedKeyUsage of the end-entity measurement certificate must allow anyExtendedKeyUsage');
        refuseChain('meterKey-cert-malformed-critical-eku', 'A meter certificate whose critical extendedKeyUsage extension holds an OCTET STRING instead of a SEQUENCE of keyPurposeIds.', 'malformedCriticalEKU', 'criticalEKUWithAny',
                    'The critical extendedKeyUsage of the end-entity measurement certificate must allow anyExtendedKeyUsage');
        refuseChain('meterKey-cert-ecdsa-sha1', 'A meter certificate signed by a P-256 CA with ecdsa-with-SHA1.', 'ecdsaSHA1', 'ecdsaSHA256',
                    `${CERTIFICATE(1)} is signed with the signature algorithm '1.2.840.10045.4.1', which is not permitted`);
        refuseChain('meterKey-cert-rsassa-pss-sha1', 'A meter certificate signed by an RSA-2048 CA with RSASSA-PSS of empty parameters: of SHA-1 and MGF1 of SHA-1.', 'rsaPSSDefaults', 'rsaPSSSHA256',
                    `${CERTIFICATE(1)} is signed with RSASSA-PSS of a hash other than SHA-256, SHA-384 or SHA-512`);
        refuseChain('meterKey-cert-rsa-1024', 'A meter certificate signed with sha256WithRSAEncryption by an RSA key of 1024 bits.', 'rsa1024', 'rsaPKCS1',
                    `${CERTIFICATE(1)} is signed by an RSA key of 1024 bits, fewer than 2048`);

        refuseRequest('meterKey-cert-leaf-only-unanchored', 'A certificateChain of the meter certificate alone, with no caller-trusted CA certificate: no signature of the chain is verified.', 'leafOnly',
                      {}, { trustedCertificates: [ chains.trusted.root ] },
                      'A certificateChain of one certificate has no issuing CA certificate in the chain or in trustedCertificates', [ '/request/trustedCertificates' ]);
        refuseRequest('meterKey-cert-anchor-critical-policies', 'The meter certificate alone, issued by a caller-trusted root that marks its certificatePolicies critical.', 'leafOnly',
                      { trustedCertificates: [ chains.trusted.rootCriticalPolicies ] }, { trustedCertificates: [ chains.trusted.root ] },
                      `${ANCHOR} marks the extension '2.5.29.32' critical, which a verifier does not evaluate`, [ '/request/trustedCertificates/0' ]);
        refuseRequest('meterKey-cert-anchor-repeated-extension', 'The meter certificate alone, issued by a caller-trusted root naming its keyUsage twice: refused before the root is read (WWCP_POI d6252bb).', 'leafOnly',
                      { trustedCertificates: [ chains.trusted.rootRepeatedExtension ] }, { trustedCertificates: [ chains.trusted.root ] },
                      "A caller-trusted CA certificate repeats the extension '2.5.29.15'", [ '/request/trustedCertificates/0' ]);
        refuseRequest('meterKey-cert-anchor-path-length', 'A chain of the meter certificate and an intermediate CA, issued by a caller-trusted root of pathLenConstraint 0.', 'intermediate',
                      { trustedCertificates: [ chains.trusted.rootPathLength0 ] }, { trustedCertificates: [ chains.trusted.rootPathLength1 ] },
                      `${ANCHOR} allows 0 intermediate CA certificates below it, but 1 follow`, [ '/request/trustedCertificates/0' ]);
        refuseRequest('meterKey-cert-unaccepted-p384', 'A meter certificate signed by a P-384 CA, the verifier accepting P-256 keys alone for certificates.', 'p384',
                      { acceptedCertificateAlgorithms: [ 'ECDSA-secp256r1' ] }, { acceptedCertificateAlgorithms: [ 'ECDSA-secp384r1' ] },
                      `${CERTIFICATE(1)} is signed by a key of the algorithm 'ECDSA-secp384r1', which the verifier does not accept`, [ '/request/acceptedCertificateAlgorithms/0' ]);
        refuseRequest('meterKey-cert-unaccepted-ml-dsa-65', 'A meter certificate signed by an ML-DSA-65 CA, the verifier accepting Ed25519 keys alone for certificates.', 'mlDsa65',
                      { acceptedCertificateAlgorithms: [ 'EdDSA-Ed25519' ] }, {},
                      `${CERTIFICATE(1)} is signed by a key of the algorithm 'ML-DSA-65', which the verifier does not accept`, [ '/request/acceptedCertificateAlgorithms' ]);
    }

    // ---- Historical meter evidence: the counterexamples of POIHistory against archived-session.chargy, a publication or
    //      more witnesses required than the evidence gives, the bootstrap expired today, another EVSE or meter, a time
    //      before the key statement of the evidence.
    {
        const history   = provenance('POIHistory');
        const ARCHIVED  = 'POIHistory/archived-session.chargy', EXPIRED = 'POIHistory/expired-bootstrap-session.chargy';
        const B         = basis('Historical meter evidence', 'HistoricalMeterEvidence.cs');
        const histCase  = (file, { request = {}, trust = bootstrapOf(ARCHIVED, history.evaluatedAt), policy } = {}) =>
            ({ trust, evidence: ref(file, '/poiEvidence/historicalEvidence'),
               request: { evseId: EVSE, meterSerialNumber: SERIAL, measurementTimes: [ history.begin, history.end ], keyFormat: 'spki-der', ...request },
               ...(policy === undefined ? {} : { policy }) });
        const refuseHistory = (id, description, refused, control, reason, changes, documentChanges) =>
            refuse({ id, kind: 'historicalMeterEvidence', basis: B, description, ...refused, control, reason, changes, documentChanges });
        const coverage  = (time, why) => `No historical EVSE/meter/key coverage at ${time}: ${why}`;
        const WITNESSED = (requiredWitnesses) => ({ witnesses: ref('POIHistory/trusted-witnesses.json'), requiredWitnesses });
        const MISSING   = 'Required historical commit inclusion evidence is missing';
        const swapped   = (name, why, reason, documentChanges) =>
            refuseHistory(`historical-${name}`, `${said('POIHistory', `${name}.chargy`)}: ${why}`, histCase(`POIHistory/${name}.chargy`), histCase(ARCHIVED), reason, [ '/evidence/file' ], documentChanges);

        swapped('conflicting-assignments', 'its second version gives another key at the same times.', 'Conflicting historical key assignments cover the same measurement time', [ '/versions/1' ]);
        swapped('wrong-period', 'the attestations of the proof of its first version, signed again at another time.',
                coverage(history.begin, `Valid attestations of trusted keys of 0 holders attest the root effectiveTree:sha256:hex:${rootOfProof(at('POIHistory/wrong-period.chargy', '/poiEvidence/historicalEvidence/versions/0/chargingStationProof').roamingNetwork)} of the proof, not of 2!`),
                [ '/versions/0/chargingStationProof/attestations' ]);
        swapped('tampered-checkpoint', 'the commit its inclusion proof names is another.', 'The proof does not lead to the commits of the checkpoint!', [ '/versions/0/commitProof/leaf/commitId' ]);

        refuseHistory('historical-missing-checkpoint-witness-required', `${said('POIHistory', 'missing-checkpoint.chargy')}; one witness of trusted-witnesses.json required.`,
                      histCase('POIHistory/missing-checkpoint.chargy', { policy: WITNESSED(1) }), histCase('POIHistory/missing-checkpoint.chargy'), MISSING, [ '/policy' ]);
        refuseHistory('historical-key-rotation-publication-required', `${said('POIHistory', 'key-rotation.chargy')}; a publication required.`,
                      histCase('POIHistory/key-rotation.chargy', { policy: { requirePublication: true } }), histCase('POIHistory/key-rotation.chargy'), MISSING, [ '/policy' ]);
        refuseHistory('historical-archived-two-witnesses', 'archived-session.chargy, two witnesses required: the checkpoint is witnessed by one.',
                      histCase(ARCHIVED, { policy: WITNESSED(2) }), histCase(ARCHIVED, { policy: WITNESSED(1) }), 'Historical checkpoint lacks the locally required RNO/witness quorum', [ '/policy/requiredWitnesses' ]);
        refuseHistory('historical-expired-bootstrap-current', `${said('POIHistory', 'expired-bootstrap-session.chargy')}: a current trust context of it.`,
                      histCase(EXPIRED, { trust: bootstrapOf(EXPIRED, history.evaluatedAt) }), histCase(EXPIRED, { trust: bootstrapOf(EXPIRED, history.evaluatedAt, 'historical') }),
                      statementNotValid(history.evaluatedAt, at(EXPIRED, '/poiEvidence/bootstrap/keyStatement/keyStatement')), [ '/trust/context' ]);
        refuseHistory('historical-other-evse', 'archived-session.chargy, asked for another EVSE.',
                      histCase(ARCHIVED, { request: { evseId: OTHER_EVSE } }), histCase(ARCHIVED), 'Historical evidence belongs to another EVSE', [ '/request/evseId' ]);
        refuseHistory('historical-other-serial', 'archived-session.chargy, asked for a meter of another serial number.',
                      histCase(ARCHIVED, { request: { meterSerialNumber: 'CHARGY-POI-METER-002' } }), histCase(ARCHIVED), coverage(history.begin, NO_MATCH), [ '/request/meterSerialNumber' ]);
        // A historical context bounds one verification operation to 60 s from its evaluation (P1, D33): the clock of the
        // operation at 60 s, or before the evaluation, refused. WWCP_POI3 takes no clock and does not bound it.
        quoted(SPEC, '`validUntil` is `evaluatedAt + 60 s`, bounding one verification operation', 'the operation deadline of a historical trust context');
        const SAVED    = bootstrapOf(ARCHIVED, history.evaluatedAt, 'historical', '/poiEvidence/historicalEvidence/versions/0/chargingStationProof/roamingNetwork/operator/keyStatement');
        const clocked  = (ms) => ({ ...SAVED, clock: new Date(Date.parse(history.evaluatedAt) + ms).toISOString() });
        const DEADLINE = 'Historical authorization is outside its operation deadline';
        refuse({ id: 'historical-operation-deadline', kind: 'historicalMeterEvidence', basis: B, description: 'archived-session.chargy, from a historical trust context of the key statement of that time, verified 60 s after the context was evaluated: at its operation deadline.',
                 ...histCase(ARCHIVED, { trust: clocked(60_000) }), control: histCase(ARCHIVED, { trust: clocked(59_999) }), reason: DEADLINE, changes: [ '/trust/clock' ] });
        refuse({ id: 'historical-operation-before-evaluation', kind: 'historicalMeterEvidence', basis: B, description: 'archived-session.chargy, from a historical trust context of the key statement of that time, verified 1 ms before the context was evaluated.',
                 ...histCase(ARCHIVED, { trust: clocked(-1) }), control: histCase(ARCHIVED, { trust: clocked(59_999) }), reason: DEADLINE, changes: [ '/trust/clock' ] });

        const BEFORE = '2026-05-01T10:00:00.000Z';
        refuseHistory('historical-before-statement', 'archived-session.chargy, its first reading at a time before the key statement its first version gives was signed.',
                      histCase(ARCHIVED, { request: { measurementTimes: [ BEFORE, history.end ] } }), histCase(ARCHIVED),
                      coverage(BEFORE, statementNotValid(BEFORE, at(ARCHIVED, '/poiEvidence/historicalEvidence/versions/0/chargingStationProof/roamingNetwork/operator/keyStatement'))), [ '/request/measurementTimes/0' ]);

        const mkv = at(MKV, ''), stationMeter = all(mkv.histStationMeterEvidence, value => value.serialNumber === 'STATION-EDL40-METER-01')[0];
        historicalEvidenceVectors({ accept, refuse, ref, at, bootstrapOf, basis, history, evse: EVSE, serial: SERIAL, witnesses: ref('POIHistory/trusted-witnesses.json'),
                                    meterKeys: { canonicalOf:     (evidence) => coseThumbprintOfSPKI(all(evidence, value => value.serialNumber === SERIAL)[0].publicKeys[0].key),
                                                 certificateId:   sha256(Buffer.from(stationMeter.publicKeys[0].certificateChain[0], 'base64')),
                                                 stationEvidence: ref(MKV, '/histStationMeterEvidence'),
                                                 station:         { meterSerialNumber: stationMeter.serialNumber, meterSource: 'station-meter', signatureMethod: 'EDL40', trustedCertificates: [ mkv.certificates.metrologyRootCA ] } } });
    }

    // ---- Prices bound to a session: another EVSE, a start after the verification or before the key statement; and, taken,
    //      another meter or start document than the agreement binds.
    {
        const B       = basis('Session-bound prices', 'SessionPriceEvidence.cs');
        const PRICE   = 'session-with-price.chargy';
        const control = priceCase('POIPrices', PRICE);
        const refusePrice = (id, description, request, reason) =>
            refuse({ id, kind: 'sessionPrice', basis: B, description, ...priceCase('POIPrices', PRICE, request), control, reason, changes: Object.keys(request).map(key => `/request/${key}`) });
        refusePrice('sessionPrice-other-evse', 'The price of session-with-price.chargy, asked for another EVSE.', { evseId: OTHER_EVSE }, 'Price evidence belongs to another EVSE');
        refusePrice('sessionPrice-started-after-verification', 'The price of session-with-price.chargy, of a session started after the time of the verification.',
                    { chargingStarted: new Date(Date.parse(provenance('POIPrices').evaluatedAt) + 1000).toISOString() }, 'Invalid original price context');
        refusePrice('sessionPrice-started-before-statement', 'The price of session-with-price.chargy, of a session started before the key statement its station proof gives was signed.',
                    { chargingStarted: '2026-05-01T10:00:00.000Z' }, statementNotValid('2026-05-01T10:00:00.000Z', at(`POIPrices/${PRICE}`, '/poiEvidence/priceEvidence/chargingStationProof/roamingNetwork/operator/keyStatement')));
        // The operation deadline of the historical context of a price (P1, D33).
        const priceClocked = (ms) => { const of = priceCase('POIPrices', PRICE); return { ...of, trust: { ...of.trust, clock: new Date(Date.parse(of.trust.at) + ms).toISOString() } }; };
        refuse({ id: 'sessionPrice-operation-deadline', kind: 'sessionPrice', basis: B, description: 'The price of session-with-price.chargy, verified 60 s after its historical trust context was evaluated: at its operation deadline.',
                 ...priceClocked(60_000), control: priceClocked(0), reason: 'Historical authorization is outside its operation deadline', changes: [ '/trust/clock' ] });
        priceVector('sessionPrice-other-meter', 'POIPrices', PRICE, 'The price of session-with-price.chargy, asked for a meter of another serial number: the agreement binds the meter, so neither it nor the price holds.',
                    'valid invalid invalid missing not-proven', null, { request: { meterSerialNumber: 'CHARGY-POI-METER-002' } });
        priceVector('sessionPrice-other-start-document', 'POIPrices', PRICE, 'The price of session-with-price.chargy, with the SHA-256 of its end reading as the start document: the agreement binds the start, so neither it nor the price holds.',
                    'valid invalid invalid missing not-proven', null, { request: { startDocumentSHA256: sha256(utf8(at(`POIPrices/${PRICE}`, '/ocmfEnd'))) } });

        // What evidence is refused for as it is read, and what each of its verdicts fails for.
        sessionPriceVectors({ accept, refuse, ref, at, basis, evidence: at(SESSION_PRICE_FILE, '/evidences/valid'), start: provenance('POIPrices').chargingStarted, evaluatedAt: provenance('POIPrices').evaluatedAt,
                              sessionCase: (evidence) => ({ ...control, evidence }),
                              result:      (verdicts, selected) => {
                                  const [ signatures, agreement, applicability, publication ] = verdicts.split(' ');
                                  return { signatures, agreement, applicability, publication, publicationBeforeStart: 'not-proven', customerConsent: 'not-proven', witnessedBy: [], selected,
                                           organizations: selected === null ? null : [], requiredPublicationIncomplete: false };
                              } });
    }

    // ---- Trust transitions: the counterexamples of POITrustTransitions against the transitions they change, a transition
    //      out of order or accepted before it was signed.
    {
        const B        = basis('CPO envelope authority and compact trust succession', 'TrustTransition.cs');
        const EPOCH    = 'POITrustTransitions/epoch-transition.json';
        const ttCase   = (file, pointer = '', { acceptedAt = NOW, sequence = 0 } = {}) => ({ trust: ttTrust, operator: ref(TT, '/operator'), transition: ref(file, pointer), acceptedAt, sequence });
        const refuseTransition = (id, description, refused, control, reason, changes, documentChanges) =>
            refuse({ id, kind: 'trustTransition', basis: B, description, ...refused, control, reason, changes, documentChanges });
        const INTERVAL = 'Transition is expired, out of order or not accepted within its signed interval';
        const INVALID_CERTIFICATE = `The certificate of the signing key '${at(SHARED_TRANSITION_FILE, '/invalidCertificate/toOperator/signingKeyCertificates/1/signingKey/@id')}' is invalid: The signature is invalid`;
        const SHARED   = ttCase(SHARED_TRANSITION_FILE, '/policy');

        // As the run gives them, the next operator of its policy transitions names its certificates out of their order (D112).
        const OUT_OF_ORDER = (id, description, refused) =>
            refuse({ id, kind: 'trustTransition', basis: B, description, ...refused, control: SHARED, reason: "signingKeyCertificates' is not written as the content holds it: its elements are in the order the content holds them in!",
                     changes: [ '/transition/documents', '/transition/file', ...(refused.transition.pointer === SHARED.transition.pointer ? [] : [ '/transition/pointer' ]) ], documentChanges: [ '/toOperator/signingKeyCertificates', '/signatures' ], ...deviation('transition-operator-as-held') });
        OUT_OF_ORDER('trustTransition-policy-out-of-order', 'policy-transition.json: its next operator gives its certificates not in the order of the @ids of the keys they certify.', ttCase('POITrustTransitions/policy-transition.json'));
        OUT_OF_ORDER('trustTransition-policy-of-vectors-out-of-order', 'The policy transition of vectors.json of the run, the certificates of its next operator out of their order as well.', ttCase(TT, '/policy'));

        refuseTransition('trustTransition-invalid-target-certificate-in-order', 'The policy transition of trust-transition-shared.json, both quorums signing genuinely an invalid certificate of the next operator.',
                         ttCase(SHARED_TRANSITION_FILE, '/invalidCertificate'), SHARED, INVALID_CERTIFICATE, [ '/transition/pointer' ], [ '/toOperator/signingKeyCertificates/1/value', '/signatures' ]);
        refuseTransition('trustTransition-wrong-genesis', 'epoch-transition.json, signed again with another genesis of epoch 2.',
                         ttCase('POITrustTransitions/wrong-genesis.json'), ttCase(EPOCH), 'The next epoch must start from the exact deterministic genesis and final checkpoint', [ '/transition/file' ], [ '/epochChange/genesis', '/signatures' ]);
        // An indented UTF-8 representation exceeding 2 MiB (P2, D37), what a transition is measured by, not its canonical
        // JSON. WWCP_POI3 takes it.
        quoted(SPEC, 'an indented UTF-8 representation exceeding 2 MiB', 'the size of a trust transition');
        refuse({ id: 'trustTransition-excessive', kind: 'trustTransition', basis: B, description: `${OWN_SAYS['trust-transition-excessive.json']}.`,
                 ...ttCase('POIPrices/trust-transition-excessive.json'), control: ttCase('POIPrices/trust-transition-padded.json'), reason: 'Unsupported or excessive trust transition',
                 changes: [ '/transition/file' ], documentChanges: [ '/toOperator/customData/padding', '/signatures' ] });
        refuseTransition('trustTransition-out-of-order', 'The policy transition of trust-transition-shared.json, its sequence 0, applied as the second transition.',
                         ttCase(SHARED_TRANSITION_FILE, '/policy', { sequence: 1 }), SHARED, INTERVAL, [ '/sequence' ]);
        refuseTransition('trustTransition-accepted-before-signed', 'The policy transition of trust-transition-shared.json, accepted a second before it was signed.',
                         ttCase(SHARED_TRANSITION_FILE, '/policy', { acceptedAt: new Date(Date.parse(at(SHARED_TRANSITION_FILE, '/policy/signedAt')) - 1000).toISOString() }), SHARED, INTERVAL, [ '/acceptedAt' ]);

        // What a transition is refused for as it is read and as it is verified, each of a transition signed again.
        trustTransitionVectors({ accept, refuse, ref, basis: B, deviation, acceptedAt: NOW });
    }

    // ---- The keys a CPO signs its documents with: of the live documents of POITrustTransitions, each of the time it was
    //      last updated - a proof giving only a key for price statements, a document of another CPO, a time after the
    //      verification; and, taken, the keys of a key transition, and of a key change the proof does not give.
    {
        const B        = basis('CPO envelope authority and compact trust succession', 'AuthorizedChargingDocumentKeys.cs');
        const live     = (name) => `POITrustTransitions/live-${name}.json`;
        const keysCase = (file, pointer, request = {}) => ({ trust: ttTrust, proof: ref(file, pointer), request: { evseId: EVSE, operatorId: 'DE*POI', ...request } });
        const liveCase = (name, request = {}) => keysCase(live(name), '/poiEvidence/chargingStationProof', { at: at(live(name), '/lastUpdated'), ...request });
        const keysOf   = (name) => all(at(live(name), '/poiEvidence/chargingStationProof'), value => Array.isArray(value.signingKeys) && value['@id'] === 'DE*POI')[0].signingKeys
                                       .filter(key => key.usages === undefined || key.usages.includes('chargeTransparencyRecords')).map(key => ({ id: key['@id'], algorithm: 'EdDSA-Ed25519' }));
        const refuseKeys = (id, description, refused, control, reason, changes, documentChanges) =>
            refuse({ id, kind: 'chargingDocumentKeys', basis: B, description, ...refused, control, reason, changes, documentChanges });

        refuseKeys('chargingDocumentKeys-price-only-key', 'live-price-only-key.json: a genuine station proof gives DE*POI one key, for price statements only. Its control is the proof of live-wrong-cpo.json, whose key is for charge transparency records as well. WWCP_POI3 words it "charge transparency records", WWCP_POI.TS "charging transparency records".',
                   liveCase('price-only-key'), liveCase('wrong-cpo'), 'The proven CPO supplies no valid keys authorized for', [ '/proof/file' ],
                   [ '/roamingNetwork/chargingStationOperators/0/signingKeys/0/usages', '/commitId', '/attestations' ]);
        refuseKeys('chargingDocumentKeys-foreign-cpo', `live-wrong-cpo.json: the document names ${at(live('wrong-cpo'), '/chargingStationOperator/@id')} as its CPO, the proof DE*POI as the operator of the EVSE.`,
                   liveCase('wrong-cpo', { operatorId: at(live('wrong-cpo'), '/chargingStationOperator/@id') }), liveCase('wrong-cpo'), 'The live document CPO is not the operator of the proven EVSE', [ '/request/operatorId' ]);
        refuseKeys('chargingDocumentKeys-after-verification', 'The keys of DE*POI of the proof of vectors.json, at a time after the verification.',
                   keysCase(TT, '/baseProof', { at: new Date(Date.parse(NOW) + 1000).toISOString() }), keysCase(TT, '/baseProof', { at: '2026-11-01T00:05:01.000Z' }), 'Invalid charging-document evaluation time', [ '/request/at' ]);
        accept({ id: 'chargingDocumentKeys-key-transition', kind: 'chargingDocumentKeys', basis: B, description: 'live-key-transition.json: the station proof gives DE*POI a second key, attested by the RNO: both keys are authorized.',
                 ...liveCase('key-transition'), result: { chargingStationId: 'DE*POI*S1', keys: keysOf('key-transition') } });
        accept({ id: 'chargingDocumentKeys-key-change-without-poi', kind: 'chargingDocumentKeys', basis: B, description: 'live-key-change-without-poi.json: the document names a second key of DE*POI the station proof does not give: only the key of the proof is authorized.',
                 ...liveCase('key-change-without-poi'), result: { chargingStationId: 'DE*POI*S1', keys: keysOf('key-change-without-poi') } });
    }

    // ---- A receipt of a witness read alone (PricePublicationReceipt): of the two organizations, and of a private source.
    {
        const B       = basis('Independent price publication receipts', 'PricePublication.cs');
        const BEFORE  = 'POIPublication/session-before-start.chargy', PRIVATE = 'POIPublication/private-source.chargy';
        const receipt = (file, index) => ({ receipt: ref(file, `/poiEvidence/priceEvidence/publicationReceipts/${index}`) });
        for (const [ index, name, description ] of [ [ 0, 'a', 'The receipt of organization A of session-before-start.chargy (Ed25519).' ], [ 1, 'b', 'The receipt of organization B of session-before-start.chargy (ML-DSA-65).' ] ])
            accept({ id: `publicationReceipt-${name}`, kind: 'publicationReceipt', basis: B, description: `${description} Its digest: the SHA-256 of its canonical JSON, its signature included.`,
                     ...receipt(BEFORE, index), result: { digest: sha256(utf8(canonical(at(BEFORE, `/poiEvidence/priceEvidence/publicationReceipts/${index}`)))) } });
        refuse({ id: 'publicationReceipt-private-source', kind: 'publicationReceipt', basis: B,
                 description: `private-source.chargy: the receipt of organization B names ${at(PRIVATE, '/poiEvidence/priceEvidence/publicationReceipts/1/publicSourceURL')} as its source, no public DNS host name - refused as read, before its signature is looked at.`,
                 ...receipt(PRIVATE, 1), control: receipt(BEFORE, 1), reason: 'Publication sources require a public DNS hostname', changes: [ '/receipt/file' ], documentChanges: [ '/publicSourceURL' ] });

        // Policies and receipts changed one way each, and which receipts count for the price of a session.
        const published = provenance('POIPublication');
        pricePublicationVectors({ accept, refuse, at, ref, basis, evidence: at(BEFORE, '/poiEvidence/priceEvidence'), policy: at('POIPublication/witness-policy.json', ''), start: published.chargingStarted, now: published.now,
                                  sessionCase: (evidence) => ({ ...priceCase('POIPublication', 'session-before-start.chargy'), evidence }),
                                  result:      (publicationBeforeStart, organizations) => ({ signatures: 'valid', agreement: 'valid', applicability: 'bound', publication: 'valid', publicationBeforeStart, customerConsent: 'not-proven',
                                                                                             witnessedBy: [], selected: ED(), organizations, requiredPublicationIncomplete: false }) });
    }

    // ---- Customer consent receipts read and verified standalone (14.9, CustomerConsentReceipt): CPO and EMSP receipts,
    //      EMSP contract roaming offer verification, malformed consentPolicy, and schema-enforced privacy/window refusals.
    {
        const B        = basis('Customer consent receipts', 'CustomerConsentReceipt.cs');
        const VALID    = 'POIPrices/consent-valid.chargy';
        const CV       = 'POIPrices/consent-vectors.json';
        const cpoControl = { receipt: ref(VALID, '/poiEvidence/priceEvidence/consentReceipt') };
        const empControl = { receipt: ref(CV, '/empReceipt') };

        const cpoDoc = at(VALID, '/poiEvidence/priceEvidence/consentReceipt');
        const empDoc = at(CV,    '/empReceipt');

        accept({ id: 'customerConsentReceipt-cpo-digest', kind: 'customerConsentReceipt', basis: B,
                 description: 'The CPO-countersigned customer consent receipt of consent-valid.chargy, read standalone with its canonical SHA-256 digest.',
                 ...cpoControl,
                 result: { digest: sha256(utf8(canonical(cpoDoc))), ephemeralKeyId: cpoDoc.consent.ephemeralKey['@id'], role: 'chargingStationOperator', signer: 'DE*POI' } });

        accept({ id: 'customerConsentReceipt-emp-digest', kind: 'customerConsentReceipt', basis: B,
                 description: 'The EMSP-countersigned customer consent receipt of consent-vectors.json (DE-GDF contract roaming offer), read standalone with its canonical SHA-256 digest.',
                 ...empControl,
                 result: { digest: sha256(utf8(canonical(empDoc))), ephemeralKeyId: empDoc.consent.ephemeralKey['@id'], role: 'eMobilityProvider', signer: 'DE-GDF' } });

        const empVerifyBase = {
            trust:   bootstrapOf(VALID, provenance('POIPrices').evaluatedAt, 'historical'),
            proof:   ref(VALID, '/poiEvidence/priceEvidence/chargingStationProof'),
            receipt: ref(CV, '/empReceipt'),
            offer:   ref(CV, '/empOffer'),
            provider: ref(CV, '/empProvider'),
            request: { evseId: EVSE, chargingStarted: provenance('POIPrices').chargingStarted, chargingMode: 'contract', providerId: 'DE-GDF' },
        };

        accept({ id: 'customerConsentVerification-emp-offer', kind: 'customerConsentVerification', basis: B,
                 description: 'Standalone verification of an EMSP-countersigned (DE-GDF) contract roaming offer consent receipt against the verified station and EMSP keys.',
                 ...empVerifyBase,
                 result: { status: 'bilateral-receipt-verified', customerIdentity: 'ephemeral-unlinked', driverOrigin: 'unpinned',
                           role: 'eMobilityProvider', signer: 'DE-GDF', ephemeralKeyThumbprint: empDoc.consent.ephemeralKey['@id'], receiptDigest: sha256(utf8(canonical(empDoc))) } });

        accept({ id: 'customerConsentVerification-emp-offer-pinned', kind: 'customerConsentVerification', basis: B,
                 description: 'The same EMSP-countersigned roaming offer consent receipt verified with the driver-pinned ephemeral key policy.',
                 ...empVerifyBase, policy: { consentPolicy: ref(CV, '/driverPinPolicy') },
                 result: { status: 'driver-pinned-receipt-verified', customerIdentity: 'ephemeral-unlinked', driverOrigin: 'caller-pinned',
                           role: 'eMobilityProvider', signer: 'DE-GDF', ephemeralKeyThumbprint: empDoc.consent.ephemeralKey['@id'], receiptDigest: sha256(utf8(canonical(empDoc))) } });

        refuse({ id: 'customerConsentReceipt-window-too-long', kind: 'customerConsentReceipt', basis: B,
                 description: 'Customer consent with notAfter 901 seconds after consentedAt (above the 15-minute maximum): refused as read.',
                 receipt: ref(CV, '/windowTooLong'), control: cpoControl,
                 reason: 'Customer consent validity window must be positive and at most 15 minutes',
                 changes: [ '/receipt/file', '/receipt/pointer' ], documentChanges: [ '/consent/notAfter', '/consent/value', '/value' ] });

        refuse({ id: 'customerConsentReceipt-ephemeral-holder', kind: 'customerConsentReceipt', basis: B,
                 description: 'Customer consent whose ephemeralKey carries a holder property (violating schema-enforced session unlinkability): refused as read.',
                 receipt: ref(CV, '/ephemeralHolder'), control: cpoControl,
                 reason: 'Invalid ephemeral customer consent key',
                 changes: [ '/receipt/file', '/receipt/pointer' ], documentChanges: [ '/consent/ephemeralKey/holder', '/consent/value', '/value' ] });

        refuse({ id: 'customerConsentReceipt-short-nonce', kind: 'customerConsentReceipt', basis: B,
                 description: 'Customer consent with a 15-byte nonce (below the 16-byte / 128-bit minimum): refused as read.',
                 receipt: ref(CV, '/shortNonce'), control: cpoControl,
                 reason: 'Customer consent nonce must be 16 to 64 bytes of lowercase hex',
                 changes: [ '/receipt/file', '/receipt/pointer' ], documentChanges: [ '/consent/nonce', '/consent/value', '/value' ] });

        refuse({ id: 'customerConsentReceipt-adhoc-with-provider', kind: 'customerConsentReceipt', basis: B,
                 description: 'Ad-hoc customer consent naming an eMobilityProviderId: refused as read.',
                 receipt: ref(CV, '/adhocWithProvider'), control: cpoControl,
                 reason: 'Ad-hoc customer consent must not name an e-mobility provider',
                 changes: [ '/receipt/file', '/receipt/pointer' ], documentChanges: [ '/consent/eMobilityProviderId', '/consent/value', '/value' ] });

        refuse({ id: 'customerConsentReceipt-emp-wrong-signer', kind: 'customerConsentReceipt', basis: B,
                 description: 'Provider-countersigned consent receipt where signer (DE-GDF) differs from consent.eMobilityProviderId (NL-TNM): refused as read.',
                 receipt: ref(CV, '/empWrongSigner'), control: empControl,
                 reason: 'Provider-countersigned consent receipt requires contract mode naming that provider',
                 changes: [ '/receipt/pointer' ], documentChanges: [ '/consent/eMobilityProviderId', '/consent/value', '/value' ] });

        refuse({ id: 'customerConsentReceipt-countersigned-outside-window', kind: 'customerConsentReceipt', basis: B,
                 description: 'Customer consent receipt countersigned 1 second before consent.consentedAt: refused as read.',
                 receipt: ref(CV, '/countersignedOutsideWindow'), control: cpoControl,
                 reason: 'Customer consent receipt must be countersigned within the consent validity window',
                 changes: [ '/receipt/file', '/receipt/pointer' ], documentChanges: [ '/countersignedAt', '/value' ] });

        // Receipts changed one way each, read alone and verified for a session.
        const evidenceRef = (pointer) => ref(SESSION_PRICE_FILE, `/evidences/valid${pointer}`);
        customerConsentVectors({ accept, refuse, ref, basis, evidence: at(SESSION_PRICE_FILE, '/evidences/valid'), evidenceRef, trust: priceCase('POIPrices', 'session-with-price.chargy').trust, start: provenance('POIPrices').chargingStarted,
                                 sessionCase:   (evidence) => ({ ...priceCase('POIPrices', 'session-with-price.chargy'), evidence }),
                                 sessionResult: (customerConsent) => ({ signatures: 'valid', agreement: 'valid', applicability: 'bound', publication: 'valid', publicationBeforeStart: 'not-proven', customerConsent, witnessedBy: [], selected: ED(), organizations: [],
                                                                        requiredPublicationIncomplete: false }) });

        refuse({ id: 'sessionPrice-invalid-consent-policy', kind: 'sessionPrice', basis: B,
                 description: 'Session price verification called with a malformed local consentPolicy thumbprint: refused.',
                 ...priceCase('POIPrices', 'consent-valid.chargy'), policy: { consentPolicy: ref(CV, '/invalidHexPolicy') },
                 control: { ...priceCase('POIPrices', 'consent-valid.chargy'), policy: { consentPolicy: ref(CV, '/driverPinPolicy') } },
                 reason: 'Invalid customer consent evaluation context',
                 changes: [ '/policy/consentPolicy/pointer' ], documentChanges: [ '/expectedEphemeralKeyThumbprint' ] });
    }

    return vectorFile(
        `WWCP POI 3 SPECIFICATION.md, sections 13 and 14 (${SPEC}); WWCP_POI3/Verifier and WWCP_POI.TS; documents of test-vectors/runs/${CHARGY}`,
        'Local trust contexts, compact trust transitions and session, meter and price publication verification (SPECIFICATION.md, sections 13 and 14), run against WWCP_POI3 and WWCP_POI.TS. Each vector names a check ("kind"), its inputs as documents of the run (a file and a JSON pointer, read on into a string, which is a JSON document of its own) and what both implementations give of it ("result", normalized), or that it is refused: then its "control", the same check of what the refusal is about given otherwise, is taken first, and "reason" is what both name, where they word it alike. "changes" are the JSON pointers of the case in which it differs from its control, "documentChanges", where a document of the run is another one, prefixes of every pointer in which that document differs. "trust" is a trust anchor and a key statement, every identity key of the anchor trusted, current or historical, at a time.',
        { run: `runs/${CHARGY}`, vectors: ids(vectors, 'verifier') });

}

/** Every object within a value a predicate holds for. */
function all(value, predicate, found = []) {
    if (Array.isArray(value))
        value.forEach(item => all(item, predicate, found));
    else if (value !== null && typeof value === 'object' && value[RAW] === undefined) {
        if (predicate(value))
            found.push(value);
        Object.values(value).forEach(item => all(item, predicate, found));
    }
    return found;
}

/** Where two values differ, as JSON pointers: into objects and arrays both are, a number by its text. */
function differences(a, b, path = '', found = []) {
    const container = (value) => value !== null && typeof value === 'object' && value[RAW] === undefined;
    if (container(a) && container(b) && Array.isArray(a) === Array.isArray(b))
        for (const key of new Set([ ...Object.keys(a), ...Object.keys(b) ]))
            differences(a[key], b[key], `${path}/${key.replaceAll('~', '~0').replaceAll('/', '~1')}`, found);
    else if (a === undefined || b === undefined || canonical(a) !== canonical(b))
        found.push(path);
    return found;
}

/** The policy identity of a trust anchor (TrustTransition.PolicyIdOf): the SHA-256 of the canonical JSON of its policy. */
function policyIdOf(qrCode) {
    const { network, holders, minConsensus, urls } = policyOfQRCode(qrCode);
    if (typeof minConsensus !== 'number')
        fail('a trust anchor without its minConsensus: PolicyIdOf of it is not known to this script');
    return sha256(utf8(canonical({ network, holders, minConsensus, urls: urls.map(url => new URL(url).href.replace(/\/+$/, '')).sort() })));
}

/** The digest of a key statement (TrustTransition.DigestOf): the SHA-256 of its content, its @context first, no signatures. */
const keyStatementDigestOf = (statement) => sha256(utf8(canonical({ '@context': CONTEXTS.keyStatement, ...without(statement, 'signatures') })));


export { ownChargyFiles, verifierVectors };
