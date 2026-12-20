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

import { createHash } from 'node:crypto';

import { AT, fail } from '../lib/config.mjs';
import { nodeKeyOf, verifiesWith } from '../lib/crypto.mjs';
import { at, quoted, readRun } from '../lib/io.mjs';
import { keyOf, seedOf } from '../lib/poi.mjs';
import { elementsOf, excC14n, isElement, parseXml, textOf } from '../lib/xml.mjs';


// =====================================================================================================================
//  8b. The calibration certificate of the PTB as XML (concepts/QIDigital.md 3.4): example A17, and signed anew
// =====================================================================================================================
//
// What example A17 published in the frozen run: the calibration certificate of the meter of DE*GEF*E2*1 as the XML
// schema of the PTB defines it, DCC 3.4.0-rc.4, signed by the software of EM-LAB with its ES256 key for XML certificates
// by DCC.NET - one enveloped signature, Exclusive XML Canonicalization, the key as the DER of its SubjectPublicKeyInfo.
// The generator canonicalizes it as tools/lib/xml.mjs does and verifies its signature with node:crypto first; where a
// vector needs a valid signature over other content, it signs anew with keys of its own (ES256 after RFC 6979, RSA,
// ML-DSA hedged), which QA patched gives EM-LAB. The texts of 3.4 are quoted as both reference implementations refuse.

const PROFILE_DOC = 'libs/WWCP_POI/concepts/QIDigital.md';
const EXAMPLE_A17 = 'libs/WWCP_POI/examples/exampleA17.md';

const DS          = 'http://www.w3.org/2000/09/xmldsig#';
const DSIG11      = 'http://www.w3.org/2009/xmldsig11#';
const EXC_C14N    = 'http://www.w3.org/2001/10/xml-exc-c14n#';
const ENVELOPED   = 'http://www.w3.org/2000/09/xmldsig#enveloped-signature';
const FILTER2     = 'http://www.w3.org/2002/06/xmldsig-filter2';
const ROOT_CLOSE  = '</dcc:digitalCalibrationCertificate>';

/** The table of 3.4: the signature method and the digest method of each algorithm, and the hash of the digest. */
const XML_ROWS = {
    'ES256':     { method: 'http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256', digest: 'http://www.w3.org/2001/04/xmlenc#sha256',     hash: 'sha256' },
    'RS256':     { method: 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256',   digest: 'http://www.w3.org/2001/04/xmlenc#sha256',     hash: 'sha256' },
    'RS384':     { method: 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha384',   digest: 'http://www.w3.org/2001/04/xmldsig-more#sha384', hash: 'sha384' },
    'RS512':     { method: 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha512',   digest: 'http://www.w3.org/2001/04/xmlenc#sha512',     hash: 'sha512' },
    'ML-DSA-44': { method: 'http://www.w3.org/2026/08/xmldsig-more#ml-dsa-44',    digest: 'http://www.w3.org/2001/04/xmlenc#sha256',     hash: 'sha256' },
    'ML-DSA-65': { method: 'http://www.w3.org/2026/08/xmldsig-more#ml-dsa-65',    digest: 'http://www.w3.org/2001/04/xmlenc#sha512',     hash: 'sha512' },
    'ML-DSA-87': { method: 'http://www.w3.org/2026/08/xmldsig-more#ml-dsa-87',    digest: 'http://www.w3.org/2001/04/xmlenc#sha512',     hash: 'sha512' },
};

/** The DER of the SubjectPublicKeyInfo of a key of POI, as a DEREncodedKeyValue gives it. */
const spkiOf = (coseKey) => (nodeKeyOf(coseKey) ?? fail('no SubjectPublicKeyInfo of the key')).export({ type: 'spki', format: 'der' }).toString('base64');

/** The signatures of a certificate: the ds:Signature children of its root element. */
const signaturesOf = (root) => root.children.filter(child => isElement(child, DS, 'Signature'));

/** The canonical document without its signatures, digested as the table says. */
const digestOf = (root, hash) => createHash(hash).update(excC14n(root, element => element.parent === root && isElement(element, DS, 'Signature')), 'utf8').digest('base64');

/** The canonical ds:SignedInfo of a signature: its namespaces declared within the signature, as DCC.NET writes it. */
const canonicalSignedInfoOf = (signature) => excC14n(signature.children.find(child => isElement(child, DS, 'SignedInfo')) ?? fail('XML: a signature without its SignedInfo'));

/**
 * A ds:Signature as DCC.NET writes it (BuildSignatureElement of DCCXmlSignature): one reference URI="" of the enveloped
 * signature transform, or of XPath Filter 2.0 subtracting /*\/ds:Signature for one of two, then Exclusive XML
 * Canonicalization; its key as DEREncodedKeyValue or, of an RSA key, as RSAKeyValue.
 */
function signatureXml(key, digest, { multi = false, keyInfo = 'der', method } = {}) {
    const row        = XML_ROWS[key.algorithm] ?? fail(`no XML signature method of ${key.algorithm}`);
    const transform  = multi ? `<Transform Algorithm="${FILTER2}"><dsig-xpath:XPath xmlns:ds="${DS}" Filter="subtract" xmlns:dsig-xpath="${FILTER2}">/*/ds:Signature</dsig-xpath:XPath></Transform>`
                             : `<Transform Algorithm="${ENVELOPED}" />`;
    const signedInfo = `<SignedInfo><CanonicalizationMethod Algorithm="${EXC_C14N}" /><SignatureMethod Algorithm="${method ?? row.method}" /><Reference URI=""><Transforms>${transform}<Transform Algorithm="${EXC_C14N}" /></Transforms><DigestMethod Algorithm="${row.digest}" /><DigestValue>${digest}</DigestValue></Reference></SignedInfo>`;
    const value      = key.sign(canonicalSignedInfoOf(parseXml(`<Signature xmlns="${DS}">${signedInfo}</Signature>`)));
    const map        = keyInfo === 'rsa' ? Object.fromEntries(Object.entries(nodeKeyOf(key.json.key).export({ format: 'jwk' })).map(([ name, part ]) => [ name, Buffer.from(part, 'base64url').toString('base64') ])) : undefined;
    const info       = keyInfo === 'rsa' ? `<KeyValue><RSAKeyValue><Modulus>${map.n}</Modulus><Exponent>${map.e}</Exponent></RSAKeyValue></KeyValue>`
                                         : `<dsig11:DEREncodedKeyValue xmlns:dsig11="${DSIG11}">${spkiOf(key.json.key)}</dsig11:DEREncodedKeyValue>`;
    return `<Signature xmlns="${DS}">${signedInfo}<SignatureValue>${value}</SignatureValue><KeyInfo>${info}</KeyInfo></Signature>`;
}

/** A certificate signed: its signatures, one enveloped or two of XPath Filter 2.0, appended to its root element. */
function signed(unsigned, signers) {
    const root   = parseXml(unsigned);
    if (signaturesOf(root).length > 0)
        fail('XML: a certificate to sign is signed already');
    const end    = unsigned.lastIndexOf(ROOT_CLOSE);
    const multi  = signers.length > 1;
    return unsigned.slice(0, end) + signers.map(({ key, ...more }) => signatureXml(key, digestOf(root, XML_ROWS[key.algorithm].hash), { multi, ...more })).join('') + unsigned.slice(end);
}

/**
 * The anchor of a signed certificate: each of its signatures verifies with one of the keys given, its key information
 * that key, its reference the digest of the canonical document without its signatures. The keys it was signed with.
 */
function verifiedKeysOf(text, keys, what) {
    const root = parseXml(text);
    return signaturesOf(root).map((signature, index) => {
        const method   = elementsOf(signature, element => isElement(element, DS, 'SignatureMethod'))[0]?.attributes.find(attribute => attribute.qname === 'Algorithm')?.value;
        const der      = elementsOf(signature, element => isElement(element, DSIG11, 'DEREncodedKeyValue')).map(textOf)[0]?.replace(/\s/gu, '');
        const modulus  = elementsOf(signature, element => isElement(element, DS, 'Modulus')).map(textOf)[0];
        const key      = keys.find(candidate => der !== undefined ? spkiOf(candidate.key) === der
                                                                  : modulus !== undefined && nodeKeyOf(candidate.key).export({ format: 'jwk' }).n === Buffer.from(modulus.trim(), 'base64').toString('base64url'))
                         ?? fail(`anchor: the signature ${index + 1} of ${what} is of no key given`);
        const [ algorithm, row ] = Object.entries(XML_ROWS).find(([ , candidate ]) => candidate.method === method) ?? fail(`anchor: the signature ${index + 1} of ${what} is of no method of the table`);
        const digest   = textOf(elementsOf(signature, element => isElement(element, DS, 'DigestValue'))[0]);
        if (digest !== digestOf(root, row.hash))
            fail(`anchor: the reference of the signature ${index + 1} of ${what} is not the digest of the canonical document`);
        if (verifiesWith(algorithm, key.key, canonicalSignedInfoOf(signature), textOf(signature.children.find(child => isElement(child, DS, 'SignatureValue')))) !== true)
            fail(`anchor: the signature ${index + 1} of ${what} (${algorithm}) does not verify over its canonical SignedInfo`);
        return key;
    });
}


/**
 * The vectors of the XML calibration certificate of the PTB, as verify of a ptbCalibrationCertificate against QA, and
 * its bundles; given what the vectors of the JSON-LD documents use.
 */
function ptbCalibrationVectors({ qa, emLab, network, takeBundle, refuseBundle, vectors, fullDocs, minChainValidUntil, s2TrustAnchor, buildS2StationProof, ATTEST_UNTIL }) {

    const XML     = 'published/EM-LAB-DCC-2026-0815.xml';
    const KIND    = 'ptbCalibrationCertificate';
    const BASIS   = `${PROFILE_DOC}, 3.4; ${EXAMPLE_A17}`;
    const ID      = 'DCC-2026-0815';
    const OF      = `of the XML calibration certificate '${ID}'`;

    const a17     = readRun(XML);
    const labKeys = at(qa, `${emLab}/signingKeys`);

    quoted(PROFILE_DOC, '### 3.4 Calibration Certificate of the PTB as XML (`ptbCalibrationCertificate`)', 'section 3.4 of concepts/QIDigital.md');
    quoted(PROFILE_DOC, 'and their checks run in the order given. Several errors at once\nare reported by the first one in that order', 'that the checks of a ptbCalibrationCertificate run in the order of 3.4');

    // The anchor: the signature of example A17 verifies with the key of EM-LAB for XML certificates, over the canonical
    // document as tools/lib/xml.mjs writes it.
    const [ a17Key ] = verifiedKeysOf(a17, labKeys.map(key => ({ id: key['@id'], key: key.key, json: key })), XML);
    const xmlKey     = `${emLab}/signingKeys/${labKeys.findIndex(key => key['@id'] === a17Key.id)}`;
    const keyId      = a17Key.id;
    const ISSUE_DATE = '2026-12-20';
    if (at(qa, `${xmlKey}/notAfter`) <= `${ISSUE_DATE}T23:59:59.999Z` || JSON.stringify(at(qa, `${xmlKey}/usages`)) !== '["calibrationCertificates"]' || !a17.includes(`<dcc:issueDate>${ISSUE_DATE}</dcc:issueDate>`))
        fail(`${XML}: no longer issued on ${ISSUE_DATE}, signed by a key of EM-LAB for calibration certificates valid beyond it`);

    const unsigned = (() => {
        const start = a17.indexOf(`<Signature xmlns="${DS}">`), end = a17.indexOf('</Signature>');
        if (start < 0 || end < start || a17.split('</Signature>').length !== 2)
            fail(`${XML}: not signed by one signature`);
        return a17.slice(0, start) + a17.slice(end + '</Signature>'.length);
    })();

    const ES256  = keyFor('ES256',     'ES256');
    const RS256  = keyFor('RS256',     'RSA');
    const RS512  = keyFor('RS512',     'RSA');
    const MLDSA  = keyFor('ML-DSA-65', 'ML-DSA-65');

    // ---- A case: the certificate as a text, QA patched, a time.

    const patchedText = (text, [ from, to ], what = XML) => {
        if (text.split(from).length !== 2)
            fail(`${what}: '${from.slice(0, 80)}' is not written once`);
        return text.replace(from, () => to);
    };
    const textOf_  = (edits = [], text = a17) => edits.reduce((result, edit) => patchedText(result, edit), text);
    const caseOf   = ({ text, network: patch = [], at: time = AT } = {}) => ({
        document: text === undefined || text === a17 ? { file: XML } : { text },
        network:  network(patch),
        at:       time,
    });

    const REQUIRES = [ KIND ];
    const control  = caseOf();
    const take     = (id, description, given = {}) =>
        vectors.push({ id, kind: KIND, check: 'verify', expected: 'accepted', basis: BASIS, description, requires: REQUIRES, ...caseOf(given) });
    // A refusal takes its control: the certificate of example A17 against QA as published, or the given one.
    const refuse   = (id, description, reason, given = {}, controlGiven = {}) => {
        const refused = caseOf(given);
        const against = caseOf(controlGiven);
        if (JSON.stringify(refused) === JSON.stringify(against))
            fail(`${id}: the refusal is its control`);
        vectors.push({ id, kind: KIND, check: 'verify', expected: 'refused', basis: BASIS, description, requires: REQUIRES, reason, ...refused, control: against });
    };

    // ---- Taken: example A17.

    take('ptb-calibration', 'The XML calibration certificate of the meter of DE*GEF*E2*1 of example A17, against QA: of the calibration laboratory EM-LAB, signed enveloped by its ES256 key for calibration certificates, valid on the whole issue date and at AT, accredited for energy meters on it under the code it names, its item the meter as QA names it at runtime.');
    take('ptb-calibration-encoding-in-upper-case', 'Its XML declaration naming the encoding UTF-8 in upper case, not utf-8: compared without case, and no part of what is signed.',
         { text: textOf_([ [ '<?xml version="1.0" encoding="utf-8"?>', '<?xml version="1.0" encoding="UTF-8"?>' ] ]) });
    take('ptb-calibration-without-declaration', 'Without its XML declaration: UTF-8 is the encoding of a document that names none.',
         { text: textOf_([ [ '<?xml version="1.0" encoding="utf-8"?>', '' ] ]) });

    // ---- Refused while it is read (3.4, 1. to 10.), before a key is looked at: the text as example A17 published it,
    //      changed - its signature no longer verifies, which is checked last.

    const IMAX = [ '<si:value>-0.21</si:value>', '<si:value>-0.12</si:value>' ];
    refuse('ptb-calibration-byte-order-mark', 'The text beginning with a byte order mark, U+FEFF: its bytes are its UTF-8 without one.',
           'The XML calibration certificate must not begin with a byte order mark!', { text: '﻿' + a17 });
    refuse('ptb-calibration-other-encoding', 'Its XML declaration naming the encoding ISO-8859-1.',
           'The XML calibration certificate must be encoded in UTF-8!', { text: textOf_([ [ 'encoding="utf-8"', 'encoding="ISO-8859-1"' ] ]) });
    refuse('ptb-calibration-document-type', 'A document type declaration before its root element: read without one, resolving nothing.',
           'The XML calibration certificate is no well-formed XML!', { text: textOf_([ [ '?><dcc:digitalCalibrationCertificate', '?><!DOCTYPE dcc:digitalCalibrationCertificate [ <!ENTITY lab "EM-LAB"> ]><dcc:digitalCalibrationCertificate' ] ]) });
    refuse('ptb-calibration-not-well-formed', 'Its root element without its end tag.',
           'The XML calibration certificate is no well-formed XML!', { text: a17.slice(0, a17.lastIndexOf(ROOT_CLOSE)) });
    refuse('ptb-calibration-processing-instruction', 'A processing instruction after its XML declaration, which a certificate must not have.',
           'The XML calibration certificate is no well-formed XML!', { text: textOf_([ [ '?><dcc:digitalCalibrationCertificate', '?><?xml-stylesheet href="dcc.xsl"?><dcc:digitalCalibrationCertificate' ] ]) });
    refuse('ptb-calibration-other-root', 'Its root element of another namespace, https://ptb.de/dcc/v2.',
           'The XML calibration certificate is no digital calibration certificate of the PTB!', { text: textOf_([ [ 'xmlns:dcc="https://ptb.de/dcc"', 'xmlns:dcc="https://ptb.de/dcc/v2"' ] ]) });
    refuse('ptb-calibration-other-schema-version', 'Its schemaVersion 3.3.0.',
           "The XML calibration certificate must have the schema version '3.4.0-rc.4'!", { text: textOf_([ [ 'schemaVersion="3.4.0-rc.4"', 'schemaVersion="3.3.0"' ] ]) });
    refuse('ptb-calibration-not-of-the-schema', 'An element dcc:remark in its core data, which the schema does not have there.',
           'The XML calibration certificate is not valid against the DCC 3.4.0-rc.4 schema!', { text: textOf_([ [ '<dcc:issueDate>', '<dcc:remark>A</dcc:remark><dcc:issueDate>' ] ]) });
    refuse('ptb-calibration-issue-date-missing', 'Without its dcc:issueDate, which the schema of DCC 3.4.0-rc.4 does not require: XML signatures have no time of signing, the issue date stands for it.',
           `The XML calibration certificate '${ID}' must give its issue date!`, { text: textOf_([ [ `<dcc:issueDate>${ISSUE_DATE}</dcc:issueDate>`, '' ] ]) });

    const LAB = '<dcc:identification refType="wwcp_calibrationLaboratoryId">\r\n                    <dcc:issuer>calibrationLaboratory</dcc:issuer>\r\n                    <dcc:value>EM-LAB</dcc:value>\r\n                </dcc:identification>';
    refuse('ptb-calibration-laboratory-twice', 'Naming its laboratory twice by the reference type wwcp_calibrationLaboratoryId.',
           `The XML calibration certificate '${ID}' must name its calibration laboratory exactly once by the reference type 'wwcp_calibrationLaboratoryId'!`, { text: textOf_([ [ LAB, LAB + LAB ] ]) });
    refuse('ptb-calibration-laboratory-not-named', 'Naming its laboratory by another reference type, wwcp_laboratoryId, alone.',
           `The XML calibration certificate '${ID}' must name its calibration laboratory exactly once by the reference type 'wwcp_calibrationLaboratoryId'!`, { text: textOf_([ [ 'refType="wwcp_calibrationLaboratoryId"', 'refType="wwcp_laboratoryId"' ] ]) });
    take('ptb-calibration-laboratory-among-tokens', 'Naming its laboratory by a reference type of two tokens, basic_issuer and wwcp_calibrationLaboratoryId: a refType contains the token.',
         { text: signedA17([ [ 'refType="wwcp_calibrationLaboratoryId"', 'refType="basic_issuer wwcp_calibrationLaboratoryId"' ] ]), network: withKeys() });

    const ITEM = /<dcc:item>[\s\S]*<\/dcc:item>/u.exec(a17)?.[0] ?? fail(`${XML}: no item`);
    refuse('ptb-calibration-two-items', 'Naming its item twice in dcc:items.',
           `The XML calibration certificate '${ID}' must name exactly one item!`, { text: textOf_([ [ ITEM, ITEM + ITEM ] ]) });
    const MODEL = '<dcc:identification refType="wwcp_modelId"><dcc:issuer>manufacturer</dcc:issuer><dcc:value>SM-3</dcc:value></dcc:identification>';
    refuse('ptb-calibration-model-twice', 'Naming the model of its item twice by wwcp_modelId.',
           `The XML calibration certificate '${ID}' names the reference type 'wwcp_modelId' more than once!`, { text: textOf_([ [ MODEL, MODEL + MODEL ] ]) });
    refuse('ptb-calibration-item-twice-identified', 'Naming its item by wwcp_energyMeterId and by wwcp_chargingStationId.',
           `The XML calibration certificate '${ID}' must name its item by exactly one of 'wwcp_energyMeterId' and 'wwcp_chargingStationId'!`,
           { text: textOf_([ [ MODEL, MODEL + '<dcc:identification refType="wwcp_chargingStationId"><dcc:issuer>owner</dcc:issuer><dcc:value>DE*GEF*S2</dcc:value></dcc:identification>' ] ]) });
    refuse('ptb-calibration-item-not-identified', 'Naming its item by neither, its wwcp_energyMeterId written wwcp_meterId.',
           `The XML calibration certificate '${ID}' must name its item by exactly one of 'wwcp_energyMeterId' and 'wwcp_chargingStationId'!`, { text: textOf_([ [ 'refType="wwcp_energyMeterId"', 'refType="wwcp_meterId"' ] ]) });

    refuse('ptb-calibration-issue-date-zoned', 'Its issue date written with a time zone, 2026-12-20Z, which the schema allows: written yyyy-MM-dd.',
           `The issue date of the XML calibration certificate '${ID}' must be written as yyyy-MM-dd!`, { text: textOf_([ [ `<dcc:issueDate>${ISSUE_DATE}</dcc:issueDate>`, `<dcc:issueDate>${ISSUE_DATE}Z</dcc:issueDate>` ] ]) });
    refuse('ptb-calibration-issue-date-before-performance', 'Its issue date a day before the end of its performance, 2026-12-19.',
           `The issue date of the XML calibration certificate '${ID}' must not be before its end performance date!`, { text: textOf_([ [ `<dcc:issueDate>${ISSUE_DATE}</dcc:issueDate>`, '<dcc:issueDate>2026-12-19</dcc:issueDate>' ] ]) });

    const DUE = '<dcc:date>2034-12-20</dcc:date>';
    const DUE_STATEMENT = /<dcc:statement refType="wwcp_recalibrationDue">[\s\S]*?<\/dcc:statement>/u.exec(a17)?.[0] ?? fail(`${XML}: no recalibration due statement`);
    refuse('ptb-calibration-due-twice', 'Naming when it is due again twice.',
           `The XML calibration certificate '${ID}' names more than one recalibration due date!`, { text: textOf_([ [ DUE_STATEMENT, DUE_STATEMENT + DUE_STATEMENT ] ]) });
    refuse('ptb-calibration-due-without-date', 'Naming when it is due again by a statement without its dcc:date.',
           `The recalibration due statement of the XML calibration certificate '${ID}' must give its date!`, { text: textOf_([ [ DUE, '' ] ]) });
    refuse('ptb-calibration-due-zoned', 'Its recalibration due date written with a time zone, 2034-12-20+01:00.',
           `The recalibration due date of the XML calibration certificate '${ID}' must be written as yyyy-MM-dd!`, { text: textOf_([ [ DUE, '<dcc:date>2034-12-20+01:00</dcc:date>' ] ]) });
    refuse('ptb-calibration-due-at-performance', 'Due again on the day its performance ended.',
           `The recalibration due date of the XML calibration certificate '${ID}' must be after its end performance date!`, { text: textOf_([ [ DUE, '<dcc:date>2026-12-20</dcc:date>' ] ]) });

    const SIGNATURE = a17.slice(a17.indexOf(`<Signature xmlns="${DS}">`), a17.indexOf('</Signature>') + '</Signature>'.length);
    refuse('ptb-calibration-not-signed', 'Without its signature.',
           `The XML calibration certificate '${ID}' must be signed by one or two signatures of its root element!`, { text: unsigned });
    refuse('ptb-calibration-three-signatures', 'Its signature three times.',
           `The XML calibration certificate '${ID}' must be signed by one or two signatures of its root element!`, { text: textOf_([ [ SIGNATURE, SIGNATURE + SIGNATURE + SIGNATURE ] ]) });
    refuse('ptb-calibration-signature-not-of-the-root', 'Its signature within dcc:administrativeData, not a child of its root element.',
           'The XML calibration certificate is not valid against the DCC 3.4.0-rc.4 schema!', { text: textOf_([ [ SIGNATURE, '' ], [ '</dcc:administrativeData>', SIGNATURE + '</dcc:administrativeData>' ] ]) });
    const DER = /<dsig11:DEREncodedKeyValue[^>]*>([^<]*)<\/dsig11:DEREncodedKeyValue>/u.exec(a17)?.[0] ?? fail(`${XML}: no DEREncodedKeyValue`);
    refuse('ptb-calibration-key-information-twice', 'Its key information giving its DEREncodedKeyValue twice.',
           `The signature 1 ${OF} must give exactly one DER encoded key value or RSA key value and no other key information!`, { text: textOf_([ [ DER, DER + DER ] ]) });
    refuse('ptb-calibration-key-name', 'Its key information giving a ds:KeyName besides its DEREncodedKeyValue.',
           `The signature 1 ${OF} must give exactly one DER encoded key value or RSA key value and no other key information!`, { text: textOf_([ [ DER, `<KeyName>${keyId}</KeyName>${DER}` ] ]) });
    refuse('ptb-calibration-method-eddsa', 'Its signature method EdDSA with Ed25519 (RFC 9231), refused until both reference libraries write and read it alike.',
           `The signature method 'http://www.w3.org/2021/04/xmldsig-more#eddsa-ed25519' of the signature 1 ${OF} is not supported!`, { text: textOf_([ [ XML_ROWS.ES256.method, 'http://www.w3.org/2021/04/xmldsig-more#eddsa-ed25519' ] ]) });
    refuse('ptb-calibration-method-pss', 'Its signature method RSASSA-PSS with SHA-256 (RFC 9231).',
           `The signature method 'http://www.w3.org/2007/05/xmldsig-more#sha256-rsa-MGF1' of the signature 1 ${OF} is not supported!`, { text: textOf_([ [ XML_ROWS.ES256.method, 'http://www.w3.org/2007/05/xmldsig-more#sha256-rsa-MGF1' ] ]) });
    const WHOLE = `The signature 1 ${OF} must sign the whole document by one reference in exclusive canonicalization!`;
    refuse('ptb-calibration-reference-of-an-id', 'Its reference URI="#DCC-2026-0815", not the whole document.', WHOLE, { text: textOf_([ [ '<Reference URI="">', '<Reference URI="#DCC-2026-0815">' ] ]) });
    refuse('ptb-calibration-inclusive-canonicalization', 'Its SignedInfo canonicalized by Canonical XML 1.0, not exclusively.', WHOLE,
           { text: textOf_([ [ `<CanonicalizationMethod Algorithm="${EXC_C14N}" />`, '<CanonicalizationMethod Algorithm="http://www.w3.org/TR/2001/REC-xml-c14n-20010315" />' ] ]) });
    refuse('ptb-calibration-without-enveloped-transform', 'Its reference of the exclusive canonicalization alone, without the enveloped signature transform.', WHOLE,
           { text: textOf_([ [ `<Transform Algorithm="${ENVELOPED}" />`, '' ] ]) });
    refuse('ptb-calibration-inclusive-namespaces', 'Its exclusive canonicalization naming inclusive namespaces, the prefix si.', WHOLE,
           { text: textOf_([ [ `<Transform Algorithm="${EXC_C14N}" /></Transforms>`, `<Transform Algorithm="${EXC_C14N}"><ec:InclusiveNamespaces xmlns:ec="${EXC_C14N}" PrefixList="si" /></Transform></Transforms>` ] ]) });
    refuse('ptb-calibration-other-digest-method', 'Its digest method SHA-512, not the SHA-256 of the table for ES256.', WHOLE,
           { text: textOf_([ [ `<DigestMethod Algorithm="${XML_ROWS.ES256.digest}" />`, '<DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha512" />' ] ]) });

    // ---- Refused against QA (3.4, 11. to 14.), in the order given: the certificate of example A17 as published,
    //      QA patched.

    const NOT_WHOLE_DAY = `The signing key '${keyId}' of the calibration laboratory 'EM-LAB' is not valid on the whole issue date ${ISSUE_DATE} ${OF}!`;
    refuse('ptb-calibration-without-laboratory', 'QA without its calibration laboratories.',
           `The calibration laboratory 'EM-LAB' ${OF} is not one of the roaming network 'QA'!`, { network: [ { op: 'remove', path: '/calibrationLaboratories' } ] });
    refuse('ptb-calibration-key-of-no-laboratory', 'QA without the key of EM-LAB for XML certificates: its public key is, byte for byte, no signing key of the laboratory.',
           `The public key of the signature 1 ${OF} is no signing key of the calibration laboratory 'EM-LAB'!`, { network: [ { op: 'remove', path: xmlKey } ] });
    refuse('ptb-calibration-method-of-another-key', 'Its signature method rsa-sha256 for its ES256 key: the method of the table for that key.',
           `The signature method '${XML_ROWS.RS256.method}' of the signature 1 ${OF} does not fit the key '${keyId}'!`, { text: textOf_([ [ XML_ROWS.ES256.method, XML_ROWS.RS256.method ] ]) });
    refuse('ptb-calibration-key-ends-on-issue-day', 'QA with the key ending at 23:59:59.998 of the issue date: valid at every instant of the UTC day of the issue date.', NOT_WHOLE_DAY,
           { network: [ { op: 'replace', path: `${xmlKey}/notAfter`, value: `${ISSUE_DATE}T23:59:59.998Z` } ] });
    take('ptb-calibration-key-ends-with-issue-day', 'QA with the key ending at 23:59:59.999 of the issue date, the last instant of its day: valid on all of it, and at AT.',
         { network: [ { op: 'replace', path: `${xmlKey}/notAfter`, value: `${ISSUE_DATE}T23:59:59.999Z` } ] });
    refuse('ptb-calibration-key-begins-on-issue-day', 'QA with the key beginning at 00:00:00.001 of the issue date.', NOT_WHOLE_DAY,
           { network: [ { op: 'add', path: `${xmlKey}/notBefore`, value: `${ISSUE_DATE}T00:00:00.001Z` } ] });
    take('ptb-calibration-key-begins-with-issue-day', 'QA with the key beginning at 00:00:00.000 of the issue date.',
         { network: [ { op: 'add', path: `${xmlKey}/notBefore`, value: `${ISSUE_DATE}T00:00:00.000Z` } ] });
    refuse('ptb-calibration-key-ended', 'After the key ended (notAfter, ten years): valid on the whole issue date, and at the time it is checked.',
           `The signing key '${keyId}' of the calibration laboratory 'EM-LAB' is not valid at 2037-01-01T00:00:00.000Z!`, { at: '2037-01-01T00:00:00.000Z' });
    refuse('ptb-calibration-key-for-party', 'QA with the key for the properties of EM-LAB only.',
           `The signing key '${keyId}' of the calibration laboratory 'EM-LAB' may not sign 'calibrationCertificates', only 'party'!`, { network: [ { op: 'replace', path: `${xmlKey}/usages`, value: [ 'party' ] } ] });
    refuse('ptb-calibration-changed', 'Another error at Imax, changed after it was signed (example A17): the digest of its reference is not the one of its content.',
           `The signature 1 ${OF} is invalid!`, { text: textOf_([ IMAX ]) });
    refuse('ptb-calibration-signature-value-changed', 'Its signature value of another r: its SignedInfo as signed, its signature not of it.',
           `The signature 1 ${OF} is invalid!`, { text: textOf_([ [ '<SignatureValue>hpgb', '<SignatureValue>Hpgb' ] ]) });

    const accreditation = `${emLab}/accreditations/0`;
    const NO_CODE = `The calibration laboratory code 'D-K-12345-01-00' ${OF} is no accreditation of the calibration laboratory 'EM-LAB' for an energy meter valid on ${ISSUE_DATE}!`;
    refuse('ptb-calibration-accreditation-other-item', 'QA with the accreditation of EM-LAB for charging stations alone.', NO_CODE,
           { network: [ { op: 'replace', path: `${accreditation}/itemTypes`, value: [ 'ChargingStation' ] } ] });
    refuse('ptb-calibration-accreditation-ends-on-issue-day', 'QA with the accreditation of EM-LAB ending at noon of the issue date: an XML certificate is accredited on the whole of it.', NO_CODE,
           { network: [ { op: 'replace', path: `${accreditation}/validUntil`, value: `${ISSUE_DATE}T12:00:00.000Z` } ] });
    refuse('ptb-calibration-accreditation-begins-on-issue-day', 'QA with the accreditation of EM-LAB beginning at 00:00:00.001 of the issue date.', NO_CODE,
           { network: [ { op: 'replace', path: `${accreditation}/validFrom`, value: `${ISSUE_DATE}T00:00:00.001Z` } ] });
    take('ptb-calibration-accreditation-of-the-issue-day', 'QA with the accreditation of EM-LAB from 00:00:00.000 to 23:59:59.999 of the issue date: the whole of it.',
         { network: [ { op: 'replace', path: `${accreditation}/validFrom`, value: `${ISSUE_DATE}T00:00:00.000Z` }, { op: 'replace', path: `${accreditation}/validUntil`, value: `${ISSUE_DATE}T23:59:59.999Z` } ] });
    refuse('ptb-calibration-accreditation-none', 'QA with EM-LAB without accreditations: its code names none, whatever the policy.', NO_CODE,
           { network: [ { op: 'remove', path: `${emLab}/accreditations` } ] });
    refuse('ptb-calibration-meter-updated', 'QA with the meter of DE*GEF*E2*1 on the firmware 1.0.8 since, a version of the SM-3 as well: a meter changed since is no longer the one calibrated.',
           "runs the firmware version '1.0.8', not '1.0.7'!", { network: meterUpdated() });

    // ---- Signed anew by keys of the generator, which QA patched gives EM-LAB: the same content, an ES256 key of RFC
    //      6979, an RSA key as DEREncodedKeyValue and as RSAKeyValue, and two signatures of XPath Filter 2.0.

    function keyFor(algorithm, label) {
        const key = keyOf(algorithm, seedOf(`EM-LAB, XML, ${label}`), { notAfter: at(qa, `${xmlKey}/notAfter`), usages: [ 'calibrationCertificates' ] });
        return { key: key.json.key, id: key.id, json: key.json, algorithm, sign: key.sign };
    }
    function withKeys(...keys) {
        const all = [ ...labKeys, ...(keys.length === 0 ? [ ES256 ] : keys).map(key => key.json) ].sort((left, right) => left['@id'] < right['@id'] ? -1 : 1);
        return [ { op: 'replace', path: `${emLab}/signingKeys`, value: all } ];
    }
    function signedA17(edits, signers = [ { key: ES256 } ]) {
        const text = signed(textOf_(edits, unsigned), signers);
        verifiedKeysOf(text, signers.map(({ key }) => key), 'a certificate signed anew');
        return text;
    }
    function lastConformityFailed(text) {
        const PASS = '<dcc:conformity>pass</dcc:conformity>', last = text.lastIndexOf(PASS);
        if (last < 0 || !text.slice(0, last).includes('Imax') || text.indexOf('Imax') > last)
            fail(`${XML}: the conformity at Imax is not the last one`);
        return text.slice(0, last) + '<dcc:conformity>fail</dcc:conformity>' + text.slice(last + PASS.length);
    }
    function meterUpdated() {
        const saale = qa.energyMeterManufacturers.findIndex(manufacturer => manufacturer['@id'] === 'SAALE');
        const sm3   = qa.energyMeterManufacturers[saale].energyMeterModels.findIndex(model => model['@id'] === 'SM-3');
        const acAt  = qa.chargingStationOperators[0].energyMeterTemplates.findIndex(template => template['@id'] === 'DE*GEF*EMT_AC');
        return [ { op: 'replace', path: `/energyMeterManufacturers/${saale}/energyMeterModels/${sm3}/firmwareVersions`, value: [ '1.0.7', '1.0.8' ] },
                 { op: 'replace', path: `/chargingStationOperators/0/energyMeterTemplates/${acAt}/firmwareVersion`, value: '1.0.8' } ];
    }

    const es256Signed = signedA17([]);
    const es256Case   = { text: es256Signed, network: withKeys(ES256) };
    take('ptb-calibration-signed-anew-es256', 'The certificate of example A17 signed anew by an ES256 key of the generator (RFC 6979), which QA patched gives EM-LAB for calibration certificates.', es256Case);
    take('ptb-calibration-signed-anew-rs256', 'Signed anew by an RSA key of 2048 bits, RSASSA-PKCS1-v1_5 with SHA-256, its key a DEREncodedKeyValue.',
         { text: signedA17([], [ { key: RS256 } ]), network: withKeys(RS256) });
    take('ptb-calibration-signed-anew-rsa-key-value', 'Signed anew by the RSA key, with SHA-512, its key an RSAKeyValue of its modulus and exponent: one and the same key, in two encodings.',
         { text: signedA17([], [ { key: RS512, keyInfo: 'rsa' } ]), network: withKeys(RS256) });
    take('ptb-calibration-signed-anew-ml-dsa-65', 'Signed anew by an ML-DSA-65 key, its digest SHA-512.',
         { text: signedA17([], [ { key: MLDSA } ]), network: withKeys(MLDSA) });
    const dual = signedA17([], [ { key: ES256 }, { key: MLDSA } ]);
    take('ptb-calibration-dual', 'Signed by two keys, ES256 and ML-DSA-65, the dual hybrid signature of DCC.NET: each of XPath Filter 2.0 subtracting /*/ds:Signature, so that neither signs the other.',
         { text: dual, network: withKeys(ES256, MLDSA) });
    refuse('ptb-calibration-dual-one-key', 'Signed twice by the ES256 key: two signatures are made by two different keys.',
           `The signatures ${OF} must be made by two different keys!`, { text: signedA17([], [ { key: ES256 }, { key: ES256 } ]), network: withKeys(ES256) }, es256Case);
    refuse('ptb-calibration-dual-second-of-no-laboratory', 'The dual signature against QA with the ES256 key alone: the public key of the second is no signing key of the laboratory.',
           `The public key of the signature 2 ${OF} is no signing key of the calibration laboratory 'EM-LAB'!`, { text: dual, network: withKeys(ES256) }, { text: dual, network: withKeys(ES256, MLDSA) });
    refuse('ptb-calibration-dual-enveloped', 'The second of two signatures of the enveloped signature transform: that is of a certificate of one signature alone.',
           `The signature 2 ${OF} must sign the whole document by one reference in exclusive canonicalization!`,
           { text: (() => {
                 const end  = unsigned.lastIndexOf(ROOT_CLOSE);
                 const root = parseXml(unsigned);
                 return unsigned.slice(0, end) + signatureXml(ES256, digestOf(root, 'sha256'), { multi: true }) + signatureXml(RS256, digestOf(root, 'sha256'), { multi: false }) + unsigned.slice(end);
             })(), network: withKeys(ES256, RS256) }, { text: signedA17([], [ { key: ES256 }, { key: RS256 } ]), network: withKeys(ES256, RS256) });
    refuse('ptb-calibration-signed-anew-changed', 'Signed anew, then its laboratory code changed: its signature not the one of its content.',
           `The signature 1 ${OF} is invalid!`, { text: patchedText(es256Signed, [ '<dcc:calibrationLaboratoryCode>D-K-12345-01-00', '<dcc:calibrationLaboratoryCode>D-K-99999-01-00' ]), network: withKeys(ES256) }, es256Case);
    refuse('ptb-calibration-other-code', 'Signed anew naming the code D-K-99999-01-00, which is no accreditation of EM-LAB.',
           `The calibration laboratory code 'D-K-99999-01-00' ${OF} is no accreditation of the calibration laboratory 'EM-LAB' for an energy meter valid on ${ISSUE_DATE}!`,
           { text: signedA17([ [ '<dcc:calibrationLaboratoryCode>D-K-12345-01-00', '<dcc:calibrationLaboratoryCode>D-K-99999-01-00' ] ]), network: withKeys(ES256) }, es256Case);
    take('ptb-calibration-code-in-lower-case', 'Signed anew naming its code in lower case, d-k-12345-01-00: compared without case.',
         { text: signedA17([ [ '<dcc:calibrationLaboratoryCode>D-K-12345-01-00', '<dcc:calibrationLaboratoryCode>d-k-12345-01-00' ] ]), network: withKeys(ES256) });
    const withoutCode = signedA17([ [ '<dcc:calibrationLaboratoryCode>D-K-12345-01-00</dcc:calibrationLaboratoryCode>', '' ] ]);
    take('ptb-calibration-without-code', 'Signed anew naming no code: EM-LAB accredited for energy meters on its issue date.', { text: withoutCode, network: withKeys(ES256) });
    refuse('ptb-calibration-without-code-unaccredited', 'Signed anew naming no code, against QA with EM-LAB without accreditations: an accredited calibration is required unless told otherwise.',
           `The calibration laboratory 'EM-LAB' names no accreditation for an energy meter valid on ${ISSUE_DATE}!`,
           { text: withoutCode, network: [ ...withKeys(ES256), { op: 'remove', path: `${emLab}/accreditations` } ] }, { text: withoutCode, network: withKeys(ES256) });
    refuse('ptb-calibration-serial-number-of-another-meter', 'Signed anew naming the serial number ACM-2026-002-2: its item not the meter of QA.',
           "has the serial number 'ACM-2026-002-1', not 'ACM-2026-002-2'!",
           { text: signedA17([ [ '<dcc:value>ACM-2026-002-1</dcc:value>', '<dcc:value>ACM-2026-002-2</dcc:value>' ] ]), network: withKeys(ES256) }, es256Case);

    // ---- Bundles: the XML certificate beside the JSON-LD documents (xmlDocuments), after them.

    const XML_DOCUMENT = { file: XML };
    const DUE_AT       = '2034-12-20T00:00:00.000Z';
    const xmlControl   = { network: network(), documents: [], xmlDocuments: [ XML_DOCUMENT ], at: AT, evseId: 'DE*GEF*E2*1' };
    const minimum      = (...instants) => instants.sort()[0];

    takeBundle('qid-bundle-ptb-network', 'The XML calibration certificate of example A17 alone, against QA for DE*GEF*E2*1: calibrated, valid until it is due again.',
               xmlControl,
               { trustSource: 'roaming-network', complianceLevel: 'calibrated', targetItemType: 'EnergyMeter', targetItemId: 'DE*GEF*M2*1', validUntil: DUE_AT,
                 documentIds: [ ID ], requiredBodyIds: [], requiredLaboratoryIds: [ 'EM-LAB' ] });
    takeBundle('qid-bundle-ptb-full-chain', 'The full metrological chain and the calibration in both forms, the JSON-LD documents first, then the XML certificate: one calibration, each checked on its own.',
               { network: network(), documents: fullDocs, xmlDocuments: [ XML_DOCUMENT ], at: AT, evseId: 'DE*GEF*E2*1' },
               { trustSource: 'roaming-network', complianceLevel: 'full-metrological-chain', targetItemType: 'EnergyMeter', targetItemId: 'DE*GEF*M2*1',
                 validUntil: minimum(minChainValidUntil, DUE_AT),
                 documentIds: [ 'DE-26-M-PTB-0108', 'DE-26-QS-PTB-0042', 'DoC-SM-3-2026-01', ID, ID ], requiredBodyIds: [ 'PTB' ], requiredLaboratoryIds: [ 'EM-LAB' ] });
    takeBundle('qid-bundle-ptb-proof', 'The XML certificate against a station proof asked for EM-LAB (?calibrationLaboratoryIds=EM-LAB) and its trust anchor.',
               { trustAnchor: s2TrustAnchor, stationProof: buildS2StationProof([], [ 'EM-LAB' ]), documents: [], xmlDocuments: [ XML_DOCUMENT ], at: AT, evseId: 'DE*GEF*E2*1' },
               { trustSource: 'station-proof', complianceLevel: 'calibrated', targetItemType: 'EnergyMeter', targetItemId: 'DE*GEF*M2*1', validUntil: ATTEST_UNTIL,
                 documentIds: [ ID ], requiredBodyIds: [], requiredLaboratoryIds: [ 'EM-LAB' ] });
    takeBundle('qid-bundle-ptb-not-accredited-allowed', 'The XML certificate naming no code, signed anew, against QA with EM-LAB without accreditations, where requireAccreditedCalibration is disabled.',
               { network: network([ ...withKeys(ES256), { op: 'remove', path: `${emLab}/accreditations` } ]), documents: [], xmlDocuments: [ { text: withoutCode } ], at: AT, evseId: 'DE*GEF*E2*1', policy: { requireAccreditedCalibration: false } },
               { trustSource: 'roaming-network', complianceLevel: 'calibrated', targetItemType: 'EnergyMeter', targetItemId: 'DE*GEF*M2*1', validUntil: DUE_AT,
                 documentIds: [ ID ], requiredBodyIds: [], requiredLaboratoryIds: [ 'EM-LAB' ] });

    refuseBundle('qid-bundle-ptb-duplicate', 'The XML certificate twice in one bundle.',
                 `Duplicate QI-Digital XML calibration certificate '${ID}' in bundle!`, { ...xmlControl, xmlDocuments: [ XML_DOCUMENT, XML_DOCUMENT ] }, xmlControl);
    refuseBundle('qid-bundle-ptb-due', 'At the day the XML certificate is due again, 2034-12-20T00:00:00.000Z (requireNotDueForRecalibration).',
                 `The XML calibration certificate '${ID}' is due for recalibration at ${DUE_AT}!`, { ...xmlControl, at: DUE_AT }, xmlControl);
    refuseBundle('qid-bundle-ptb-revoked', 'The key of the XML certificate revoked under caller policy.',
                 `The signing key '${keyId}' of the calibration laboratory 'EM-LAB' has been revoked!`, { ...xmlControl, policy: { revokedKeyIds: [ keyId ] } }, xmlControl);
    refuseBundle('qid-bundle-ptb-proof-missing-laboratory', 'The XML certificate against a station proof asked for no calibration laboratory.',
                 `The calibration laboratory 'EM-LAB' ${OF} is not one of the roaming network 'QA'!`,
                 { trustAnchor: s2TrustAnchor, stationProof: buildS2StationProof([]), documents: [], xmlDocuments: [ XML_DOCUMENT ], at: AT, evseId: 'DE*GEF*E2*1' },
                 { trustAnchor: s2TrustAnchor, stationProof: buildS2StationProof([], [ 'EM-LAB' ]), documents: [], xmlDocuments: [ XML_DOCUMENT ], at: AT, evseId: 'DE*GEF*E2*1' });
    refuseBundle('qid-bundle-ptb-other-meter', 'The XML certificate for DE*GEF*M2*1, the bundle asked for the EVSE DE*GEF*E1*1.',
                 `The XML calibration certificate '${ID}' is for the energy meter 'DE*GEF*M2*1', not for the energy meter 'DE*GEF*M1*1'!`, { ...xmlControl, evseId: 'DE*GEF*E1*1' }, xmlControl);
    refuseBundle('qid-bundle-ptb-failed-conformity', 'The XML certificate signed anew, its conformity at Imax fail (requirePassingCalibration).',
                 `The XML calibration certificate '${ID}' does not pass all stated conformity checks!`,
                 { ...xmlControl, network: network(withKeys(ES256)), xmlDocuments: [ { text: signed(lastConformityFailed(unsigned), [ { key: ES256 } ]) } ] },
                 { ...xmlControl, network: network(withKeys(ES256)), xmlDocuments: [ { text: es256Signed } ] });

}


export { ptbCalibrationVectors, XML_ROWS };
