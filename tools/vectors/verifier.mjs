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

import { createHash, createPublicKey, verify, X509Certificate } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { join, relative, sep } from 'node:path';
import { CHARGY, CHARGY_DIR, CONTEXT, CONTEXTS, OWN_CHARGY, OWN_CHARGY_DIR, ROOT, SPEC, anchor, deviation, fail, without } from '../lib/config.mjs';
import { coseKeyOf, decodeCbor, ed25519, es256, fromBase45, sha256, utf8, verifiesWith } from '../lib/crypto.mjs';
import { CHILD_PARENTS, RAW, canonical, cborOf, childArrays, copyOf, eTagsOf, effectiveTreeOf, etagText, hashOf, mth, numberOf, parseRaw } from '../lib/encoding.mjs';
import { ids, quoted, serialize, source, vectorFile, walk } from '../lib/io.mjs';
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

/** The vector files WWCP_POI.TS 0.2.0 (tests/vectors) and WWCP_POI3 (WWCP_POI3_Tests/Vectors/TS) share, by their fixture. */
const SHARED_FIXTURES = {
    'history-session.json':        'POIHistory/archived-session.chargy',
    'history-witnesses.json':      'POIHistory/trusted-witnesses.json',
    'session-price-ed.json':       'POIPrices/session-with-price.chargy',
    'session-price-pqc.json':      'POIPrices/pqc-price.chargy',
    'session-price-decimal.json':  'POIPrices/decimal-price.chargy',
    'price-publication.json':      'POIPublication/vectors.json',
    'trust-transitions.json':      'POITrustTransitions/vectors.json',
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
    quoted(`${VERIFIER}/TrustTransition.cs`,       "new Uri(url.ToString()).AbsoluteUri.TrimEnd('/')).", 'the URLs of the policy identity');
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
    const publication = (key, statements, meterKey) => {

        const proof    = copyOf(baseProof);
        proof.roamingNetwork.chargingStationOperators[0].signingKeys = [ key.json ];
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
    const made = ({ usages, statements: editStatements, agreement: editAgreement, missingAgreement = false, rate = '35', missingProof = false, tamperedProof = false, fork = false, consentReceipt } = {},
                  readings) => {

        const key        = cpoKey(usages);
        const begin      = readings?.begin ?? reading(original.ocmfBegin, rate);
        const end        = readings?.end   ?? reading(original.ocmfEnd,   rate);
        const meterKey   = readings === undefined ? { '@id': sha256(Buffer.from(meterSPKI, 'base64')), key: meterSPKI } : undefined;
        const statements = editStatements === undefined ? [ price(key) ] : editStatements([ price(key) ], key);
        const published  = publication(key, statements, meterKey);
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

    return documents;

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
};

/** The files of chargy/ as text: each document, and the README and provenance of each set. */
function ownChargyFiles() {

    const files = {};
    for (const [ file, document ] of Object.entries(OWN_DOCUMENTS))
        files[`${OWN_CHARGY}/${file}`] = serializeRaw(document);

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
        'randomness. `flat-fee.chargy`, `contract-profile.chargy`, `adhoc-contract-profile.chargy` and',
        '`subscription-mode.chargy` are of no fixture, made here alone. What both WWCP_POI3 and WWCP_POI.TS give for each is',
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
    //      canonically, by its COSE thumbprint - both calculated here.
    {
        const session  = provenance('POISession');
        const meterKey = (id, file, description, request = {}) => {
            const proof = at(file, '/poiEvidence/chargingStationProof');
            const keys  = all(proof, value => value.serialNumber === SERIAL).flatMap(meter => meter.publicKeys);
            const key   = keys.find(candidate => request.keyId === undefined || candidate['@id'] === request.keyId) ?? fail(`${file}: no key of the meter`);
            anchor(`the identification of the meter key of ${file}`, sha256(Buffer.from(key.key, 'base64')), key['@id']);
            accept({ id, kind: 'meterKey', basis: basis('Meter-key association', 'VerifiedMeterKeyBinding.cs'), description,
                     trust: bootstrapOf(file, session.generatedAt), proof: ref(file, '/poiEvidence/chargingStationProof'),
                     request: { evseId: EVSE, meterSerialNumber: SERIAL, keyFormat: 'spki-der', ...request },
                     result: { evseId: EVSE, chargingStationId: 'DE*POI*S1', meterId: 'DE*POI*M1', meterSerialNumber: SERIAL, keyId: key['@id'], keyIdScheme: 'sha256-spki',
                               canonicalKeyId: coseThumbprintOfSPKI(key.key), association: 'current-snapshot' } });
        };
        anchor('the meter key of POISession', at('POISession/completed-session-with-evse-proof.chargy', '/publicKey') && sha256(Buffer.from(at('POISession/completed-session-with-evse-proof.chargy', '/publicKey'), 'base64')), session.meterKeyId);
        meterKey('meterKey-session', 'POISession/completed-session-with-evse-proof.chargy', 'The key of the meter of DE*POI*E1*1 its station proof gives, at the time the session was generated.');
        meterKey('meterKey-container-key-conflict', 'POISession/container-key-conflict.chargy', `${said('POISession', 'container-key-conflict.chargy')}: the proof gives the same key; the key of the container is no input of the binding.`);
        meterKey('meterKey-foreign-key', 'POISession/foreign-meter-key-proof.chargy', `${said('POISession', 'foreign-meter-key-proof.chargy')}: the binding is of the key the proof gives; that the readings do not verify with it is the app's check.`);
        meterKey('meterKey-tampered-end-reading', 'POISession/tampered-end-reading.chargy', `${said('POISession', 'tampered-end-reading.chargy')}: the binding is of the proof alone.`);
        meterKey('meterKey-ambiguous-by-id', 'POISession/ambiguous-meter-keys.chargy', `${said('POISession', 'ambiguous-meter-keys.chargy')}: asked for one by its identification, that one is bound.`,
                 { keyId: session.meterKeyId });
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
        historical('historical-expired-bootstrap', 'POIHistory/expired-bootstrap-session.chargy', `${said('POIHistory', 'expired-bootstrap-session.chargy')}: a historical trust context of it.`, [ 'rno-checkpoint' ], [ archived, archived ],
                   { trust: bootstrapOf('POIHistory/expired-bootstrap-session.chargy', history.evaluatedAt, 'historical') });
        historical('historical-missing-checkpoint', 'POIHistory/missing-checkpoint.chargy', `${said('POIHistory', 'missing-checkpoint.chargy')}.`, [ 'missing' ], [ archived, archived ]);
        historical('historical-key-rotation', 'POIHistory/key-rotation.chargy', `${said('POIHistory', 'key-rotation.chargy')}.`, [ 'missing', 'missing' ],
                   [ keyIdOf('POIHistory/key-rotation.chargy', 0), keyIdOf('POIHistory/key-rotation.chargy', 1) ]);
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
    const priceVector = (id, set, file, description, verdicts, selected, { policy, organizations = selected === null ? null : [], customerConsent = 'not-proven', request, specified, deviates, frozen = false } = {}) => {
        const [ signatures, agreement, applicability, publication, publicationBeforeStart ] = verdicts.split(' ');
        const evidence  = (frozen ? frozenAt : at)(`${set}/${file}`, '/poiEvidence/priceEvidence');
        if (selected !== null && !(evidence.priceStatements ?? []).some(statement => sha256(utf8(canonical({ '@context': CONTEXTS.priceStatement, ...without(statement, 'value') }))) === selected.digest))
            fail(`${set}/${file}: the selected digest ${selected.digest} is of no statement of the evidence`);
        const consentBasis = customerConsent !== 'not-proven' || policy?.consentPolicy !== undefined;
        accept({ id, kind: 'sessionPrice', basis: specified ?? basis(consentBasis ? 'Customer consent receipts' : policy === undefined ? 'Session-bound prices' : 'Independent price publication receipts',
                                                                     consentBasis ? 'CustomerConsentReceipt.cs' : policy === undefined ? 'SessionPriceEvidence.cs' : 'PricePublication.cs'),
                 description, ...priceCase(set, file, request, frozen),
                 ...(policy === undefined ? {} : { policy }),
                 result: { signatures, agreement, applicability, publication, publicationBeforeStart, customerConsent, witnessedBy: [], selected, organizations },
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
    transition('trustTransition-policy', 'POITrustTransitions/policy-transition.json', '', 'Old and new two-holder quorums sign a new anchor URL, identity keys, statement and certificates.', 1);
    transition('trustTransition-epoch', 'POITrustTransitions/epoch-transition.json', '', 'A transition opening epoch 2: the final checkpoint of epoch 1, the deterministic genesis of epoch 2 and its first checkpoint.', 2);
    transition('trustTransition-policy-of-vectors', TT, '/policy', 'The policy transition of vectors.json, which WWCP_POI.TS and WWCP_POI3 share.', 1);
    transition('trustTransition-epoch-of-vectors', TT, '/epoch', 'The epoch transition of vectors.json, which WWCP_POI.TS and WWCP_POI3 share.', 2);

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
    const REFUSAL_FIELDS = [ 'id', 'kind', 'basis', 'description', 'expected', 'control', 'reason', 'changes', 'documentChanges' ];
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
            refuse({ id, kind: 'meterKey', basis: B, description, ...refused, control, reason, changes, documentChanges });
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
        refuseKey('meterKey-cose-key', 'The key of the meter, a SubjectPublicKeyInfo, read as a COSE key. Both refuse it as no COSE key, worded otherwise: WWCP_POI3 names the COSE key, WWCP_POI.TS its CBOR decoder.',
                  meterCase(SESSION, { keyFormat: 'cose-key' }), meterCase(SESSION), undefined, [ '/request/keyFormat' ]);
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
        const BEFORE = '2026-05-01T10:00:00.000Z';
        refuseHistory('historical-before-statement', 'archived-session.chargy, its first reading at a time before the key statement its first version gives was signed.',
                      histCase(ARCHIVED, { request: { measurementTimes: [ BEFORE, history.end ] } }), histCase(ARCHIVED),
                      coverage(BEFORE, statementNotValid(BEFORE, at(ARCHIVED, '/poiEvidence/historicalEvidence/versions/0/chargingStationProof/roamingNetwork/operator/keyStatement'))), [ '/request/measurementTimes/0' ]);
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
        priceVector('sessionPrice-other-meter', 'POIPrices', PRICE, 'The price of session-with-price.chargy, asked for a meter of another serial number: the agreement binds the meter, so neither it nor the price holds.',
                    'valid invalid invalid missing not-proven', null, { request: { meterSerialNumber: 'CHARGY-POI-METER-002' } });
        priceVector('sessionPrice-other-start-document', 'POIPrices', PRICE, 'The price of session-with-price.chargy, with the SHA-256 of its end reading as the start document: the agreement binds the start, so neither it nor the price holds.',
                    'valid invalid invalid missing not-proven', null, { request: { startDocumentSHA256: sha256(utf8(at(`POIPrices/${PRICE}`, '/ocmfEnd'))) } });
    }

    // ---- Trust transitions: the counterexamples of POITrustTransitions against the transitions they change, a transition
    //      out of order or accepted before it was signed.
    {
        const B        = basis('CPO envelope authority and compact trust succession', 'TrustTransition.cs');
        const POLICY   = 'POITrustTransitions/policy-transition.json', EPOCH = 'POITrustTransitions/epoch-transition.json';
        const ttCase   = (file, pointer = '', { acceptedAt = NOW, sequence = 0 } = {}) => ({ trust: ttTrust, operator: ref(TT, '/operator'), transition: ref(file, pointer), acceptedAt, sequence });
        const refuseTransition = (id, description, refused, control, reason, changes, documentChanges) =>
            refuse({ id, kind: 'trustTransition', basis: B, description, ...refused, control, reason, changes, documentChanges });
        const QUORUMS  = 'Both old and new holder quorums must sign the trust transition';
        const INTERVAL = 'Transition is expired, out of order or not accepted within its signed interval';
        const INVALID_CERTIFICATE = `The certificate of the signing key '${at('POITrustTransitions/invalid-target-certificate.json', '/toOperator/signingKeyCertificates/0/signingKey/@id')}' is invalid: The signature is invalid`;

        refuseTransition('trustTransition-missing-old-quorum', 'policy-transition.json signed by the new holders alone.',
                         ttCase('POITrustTransitions/missing-old-quorum.json'), ttCase(POLICY), QUORUMS, [ '/transition/file' ], [ '/signatures' ]);
        refuseTransition('trustTransition-missing-new-quorum', 'policy-transition.json signed by the old holders alone.',
                         ttCase('POITrustTransitions/missing-new-quorum.json'), ttCase(POLICY), QUORUMS, [ '/transition/file' ], [ '/signatures' ]);
        refuseTransition('trustTransition-tampered-target-url', 'policy-transition.json, the trust anchor it delegates to changed after both quorums signed.',
                         ttCase('POITrustTransitions/tampered-target-url.json'), ttCase(POLICY), 'The signature is invalid!', [ '/transition/file' ], [ '/toAnchor' ]);
        refuseTransition('trustTransition-invalid-target-certificate', 'policy-transition.json, both quorums signing genuinely an invalid certificate of the next operator.',
                         ttCase('POITrustTransitions/invalid-target-certificate.json'), ttCase(POLICY), INVALID_CERTIFICATE, [ '/transition/file' ], [ '/toOperator/signingKeyCertificates/0/value', '/signatures' ]);
        refuseTransition('trustTransition-invalid-target-certificate-of-vectors', 'The same of vectors.json, which WWCP_POI.TS and WWCP_POI3 share.',
                         ttCase(TT, '/invalidCertificate'), ttCase(TT, '/policy'), INVALID_CERTIFICATE, [ '/transition/pointer' ], [ '/toOperator/signingKeyCertificates/0/value', '/signatures' ]);
        refuseTransition('trustTransition-wrong-genesis', 'epoch-transition.json, signed again with another genesis of epoch 2.',
                         ttCase('POITrustTransitions/wrong-genesis.json'), ttCase(EPOCH), 'The next epoch must start from the exact deterministic genesis and final checkpoint', [ '/transition/file' ], [ '/epochChange/genesis', '/signatures' ]);
        refuseTransition('trustTransition-out-of-order', 'policy-transition.json, its sequence 0, applied as the second transition.',
                         ttCase(POLICY, '', { sequence: 1 }), ttCase(POLICY), INTERVAL, [ '/sequence' ]);
        refuseTransition('trustTransition-accepted-before-signed', 'policy-transition.json, accepted a second before it was signed.',
                         ttCase(POLICY, '', { acceptedAt: new Date(Date.parse(at(POLICY, '/signedAt')) - 1000).toISOString() }), ttCase(POLICY), INTERVAL, [ '/acceptedAt' ]);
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
