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

import { AT, CONTEXT, CSHARP, RUN, SPEC, TYPESCRIPT, anchor, fail, without } from '../lib/config.mjs';
import { coseKeyOf, ed25519, sha256, utf8, verifiesWith } from '../lib/crypto.mjs';
import { CHILD_PARENTS, canonical, effectiveTreeOf, hashOf, mth, parseRaw, skeletonOf } from '../lib/encoding.mjs';
import { applyPatch, at, ids, jsonRun, quoted, readRun, vectorFile } from '../lib/io.mjs';
import { keyOf, seedOf } from '../lib/poi.mjs';
import { ptbCalibrationVectors } from './ptb-calibration.mjs';


// =====================================================================================================================
//  8. The QI-Digital documents of example A14: the papers of a meter, checked against QA
// =====================================================================================================================
//
// What example A14 published in the frozen run: the digital certificates of conformity of the PTB for the SM-3 (module B)
// and for the quality system of SAALE (module D), the digital declaration of conformity of SAALE and the digital
// calibration certificate of EM-LAB for the meter of DE*GEF*E2*1, each signed by its issuer with a key of QA. The keys of
// the run are private: what needs a valid signature over other content, QA patched gives instead - the roaming network
// is an input of the check - and the checks that look at no signature, a declaration against a certificate and a
// certificate covering a meter, take documents patched.

const EXAMPLE_A14  = 'libs/WWCP_POI/examples/exampleA14.md';
const QI_DIGITAL   = 'libs/WWCP_POI/WWCP_POI3/RoamingNetwork/QIDigital';


function qiDigitalVectors() {

    const QA    = 'published/QA.json';
    const B     = 'published/PTB-DE-26-M-PTB-0108.json';
    const D     = 'published/PTB-DE-26-QS-PTB-0042.json';
    const DDOC  = 'published/SAALE-DoC-SM-3-2026-01.json';
    const DCC   = 'published/EM-LAB-DCC-2026-0815.json';

    const KINDS    = { [B]: 'certificateOfConformity', [D]: 'certificateOfConformity', [DDOC]: 'declarationOfConformity', [DCC]: 'calibrationCertificate' };
    const ISSUERS  = { [B]: 'PTB', [D]: 'PTB', [DDOC]: 'SAALE', [DCC]: 'EM-LAB' };

    const qa        = jsonRun(QA);
    const documents = Object.fromEntries(Object.keys(KINDS).map(file => [ file, jsonRun(file) ]));

    // The anchor: each document signed by a key of its issuer in QA, over its signature input as WWCP_POI3 writes it
    // (AQIDigitalDocument): its JSON-LD context, its content and its signature without its value, in canonical JSON.
    const signingKeys = new Map([ ...qa.conformityAssessmentBodies, ...qa.calibrationLaboratories, ...qa.energyMeterManufacturers ].flatMap(party => (party.signingKeys ?? []).map(key => [ key['@id'], { party: party['@id'], key } ])));
    for (const file of Object.keys(KINDS)) {
        const document  = parseRaw(readRun(file));
        const signing   = signingKeys.get(document.signature?.keyId) ?? fail(`${file}: signed by no signing key of QA`);
        if (signing.party !== ISSUERS[file])
            fail(`${file}: signed by a key of ${signing.party}, not of its issuer ${ISSUERS[file]}`);
        if (verifiesWith(document.signature.algorithm, signing.key.key, canonical({ ...document, signature: without(document.signature, 'value') }), document.signature.value) !== true)
            fail(`anchor: the signature of ${file} (${document.signature.algorithm}) does not verify over its input as WWCP_POI3 writes it`);
    }

    quoted(EXAMPLE_A14, 'each of a conformity assessment body of `QA` with its number, notified for its', 'what a certificate of conformity is checked against');
    quoted(EXAMPLE_A14, 'signed by a key of the manufacturer of its model that may sign `models`; each notified body it names', 'what a declaration of conformity is checked against');
    quoted(EXAMPLE_A14, 'of a calibration laboratory of `QA`, signed by its key that may sign\n  `calibrationCertificates`; the laboratory accredited when it signed for the type of its item, an energy meter, and\n  its code, if it names one, the number of that accreditation', 'what a calibration certificate is checked against');
    quoted(EXAMPLE_A14, 'A certificate of module D, D1, E, E1, H or H1 names a manufacturer, one of module B, F, F1 or G a model:', 'which certificates name a manufacturer');

    // Where the vectors patch QA and the documents, each guarded: a pointer that names another thing fails here.
    const named   = (document, pointer, id, what) => at(document, `${pointer}/@id`) === id ? pointer : fail(`${what}#${pointer} is not ${id}`);
    const emLab   = named(qa, '/calibrationLaboratories/0', 'EM-LAB', QA);
    const ptb     = named(qa, '/conformityAssessmentBodies/1', 'PTB', QA);
    const saale   = named(qa, '/energyMeterManufacturers/1', 'SAALE', QA);
    const sm3     = named(qa, `${saale}/energyMeterModels/0`, 'SM-3', QA);
    const acMeter = named(qa, '/chargingStationOperators/0/energyMeterTemplates/0', 'DE*GEF*EMT_AC', QA);
    const keyOf_  = (party, keyId) => `${party}/signingKeys/${at(qa, `${party}/signingKeys`).findIndex(key => key['@id'] === keyId)}`;
    const labKey  = named(qa, keyOf_(emLab, documents[DCC].signature.keyId),  documents[DCC].signature.keyId,  QA);
    const ddocKey = named(qa, keyOf_(saale, documents[DDOC].signature.keyId), documents[DDOC].signature.keyId, QA);
    const imax    = '/measurementResults/0/results/3';

    if (at(documents[DCC], `${imax}/name/en`) !== 'Imax' || at(documents[DCC], `${imax}/quantities/1/refType`) !== 'basic_measurementError')
        fail(`${DCC}#${imax}: not the error at Imax`);
    if (at(qa, `${ptb}/notifiedBodyNumber`) !== '0102' || JSON.stringify(at(qa, `${ptb}/notifiedFor`)) !== '["MID"]')
        fail(`${QA}#${ptb}: not the notified body 0102 for the MID`);
    if (JSON.stringify(at(qa, `${sm3}/firmwareVersions`)) !== '["1.0.7"]' || at(qa, `${acMeter}/firmwareVersion`) !== '1.0.7')
        fail(`${QA}: the SM-3 and the template of the AC meter are no longer on the firmware 1.0.7`);

    // ---- A case: the document, and what the check takes besides it.

    const run      = (file, patch = []) => (applyPatch(jsonRun(file), patch, file), { file, pointer: '', patch });
    const network  = (patch = []) => run(QA, patch.length === 0 ? [] : [ { op: 'remove', path: '/eTags' }, ...patch ]);

    const caseOf = (check, file, { document = [], text, network: patch = [], at: time = AT, certificate, evseId = 'DE*GEF*E2*1' } = {}) => ({
        document: text === undefined ? run(file, document) : { text },
        ...(check === 'verify'       ? { network: network(patch), at: time }                                           : {}),
        ...(check === 'certificate'  ? { certificate: run(certificate.file, certificate.patch) }                       : {}),
        ...(check === 'cover'        ? { network: network(patch), chargingStationOperatorId: 'DE*GEF', evseId }        : {}),
    });

    const vectors  = [];
    const BASIS    = `${EXAMPLE_A14}, 5; ${QI_DIGITAL}`;

    const take = (id, check, file, description, given = {}) =>
        vectors.push({ id, kind: KINDS[file], check, expected: 'accepted', basis: BASIS, description, ...caseOf(check, file, given) });

    // A refusal takes its control: the same check of the documents of the run, against QA as published, at AT.
    const refuse = (id, check, file, description, reason, given, more = {}) => {
        const refused  = caseOf(check, file, given);
        const control  = caseOf(check, file, given.certificate === undefined ? {} : { certificate: { file: given.certificate.file } });
        if (JSON.stringify(refused) === JSON.stringify(control))
            fail(`${id}: the refusal is its control`);
        vectors.push({ id, kind: KINDS[file], check, expected: 'refused', basis: BASIS, description, ...(reason === undefined ? {} : { reason }), ...refused, control, ...more });
    };

    // ---- Taken: the papers of the meter, as example A14 checks them (5).

    take('qid-type-examination',                 'verify',       B,    'The EU-type examination certificate of the SM-3 (module B), against QA: of the PTB, the notified body 0102 for the MID, valid at AT, for a model of SAALE in revisions and versions it has, signed by the key of the PTB for certificates (ML-DSA-65).');
    take('qid-quality-system',                   'verify',       D,    'The approval of the quality system of SAALE (module D), against QA: for an energy meter manufacturer of QA, scope MI-003, signed by the key of the PTB for certificates.');
    take('qid-declaration',                      'verify',       DDOC, 'The EU declaration of conformity of the SM-3, against QA: signed by the key of SAALE for its models (ES256), each notified body it names one of QA with its number.');
    take('qid-calibration',                      'verify',       DCC,  'The calibration certificate of the meter of DE*GEF*E2*1, against QA: of EM-LAB, signed by its key for certificates, its item the meter as QA names it at runtime.');
    take('qid-declaration-type-examination',     'certificate',  DDOC, 'The declaration against the EU-type examination certificate it names: of the notified body and the module it names it with, under one of its legislations, for its model in all its revisions and versions.', { certificate: { file: B } });
    take('qid-declaration-quality-system',       'certificate',  DDOC, 'The declaration against the approval of the quality system it names: of the manufacturer of its model, of its kind, with energy meters in its scope.', { certificate: { file: D } });
    take('qid-type-examination-covers-meter',    'cover',        B,    'The EU-type examination certificate covers the meter of DE*GEF*E2*1 as QA names it at runtime: its model, hardware revision and firmware version.');
    take('qid-quality-system-covers-meter',      'cover',        D,    'The approval of the quality system covers the meter of DE*GEF*E2*1: an energy meter of SAALE, of MI-003.');
    take('qid-declaration-certificate-in-lower-case', 'certificate', DDOC, 'The declaration against the EU-type examination certificate, its @id written in lower case: identifications are compared without case (DigitalCertificateOfConformity_Id), the certificate is the one it names.', { certificate: { file: B, patch: [ { op: 'replace', path: '/@id', value: documents[B]['@id'].toLowerCase() } ] } });

    // ---- Refused: changed after it was signed, or not signed by its issuer as it must be.

    refuse('qid-calibration-changed',            'verify', DCC,  'Another error at Imax, changed after it was signed (example A14, 6a): its signature is not the one of its content.', "The signature of the digital calibration certificate 'DCC-2026-0815' is invalid", { document: [ { op: 'replace', path: `${imax}/quantities/1/value`, value: -0.12 } ] });
    refuse('qid-declaration-changed',            'verify', DDOC, 'Another place of issue, changed after it was signed.', "The signature of the digital declaration of conformity 'DoC-SM-3-2026-01' is invalid", { document: [ { op: 'replace', path: '/placeOfIssue', value: 'Halle' } ] });
    refuse('qid-type-examination-changed',       'verify', B,    'Valid a year longer, changed after it was signed.', "The signature of the digital certificate of conformity 'DE-26-M-PTB-0108' is invalid", { document: [ { op: 'replace', path: '/validUntil', value: '2037-10-27T17:20:56.787Z' } ] });
    refuse('qid-calibration-not-signed',         'verify', DCC,  'Without its signature.', "The digital calibration certificate 'DCC-2026-0815' is not signed", { document: [ { op: 'remove', path: '/signature' } ] });
    refuse('qid-calibration-key-of-another-party', 'verify', DCC, 'Naming the key of the PTB for certificates as its signing key: a calibration certificate is signed by a key of its laboratory.', "is no signing key of the calibration laboratory 'EM-LAB'", { document: [ { op: 'replace', path: '/signature/keyId', value: documents[B].signature.keyId } ] });

    // ---- Refused: what WWCP_POI3 refuses to read (QIDigitalJSON).

    refuse('qid-calibration-unknown-property',   'verify', DCC,  'A property a calibration certificate does not have: unsigned, it would travel with a signed document.', "Unknown property 'x' of a digital calibration certificate!", { document: [ { op: 'add', path: '/x', value: 1 } ] });
    refuse('qid-calibration-context',            'verify', DCC,  'Another JSON-LD context, which names another kind or version of document.', 'The JSON-LD context of a digital calibration certificate must be', { document: [ { op: 'replace', path: '/@context', value: 'https://open.charging.cloud/contexts/wwcp/qiDigital/digitalCalibrationCertificate/v2' } ] });
    refuse('qid-calibration-timestamp',          'verify', DCC,  'The end of the calibration written with an offset, the same instant: a timestamp of a QI-Digital document is written as it is signed, in UTC with milliseconds.', 'must be written as yyyy-MM-ddTHH:mm:ss.fffZ!', { document: [ { op: 'replace', path: '/endPerformanceDate', value: '2026-11-05T20:43:46.678+02:00' } ] });
    refuse('qid-type-examination-not-notified',  'verify', B,    'The EU-type examination certificate issued under the RED, for which QA does not notify the PTB: the body is checked before the signature, which no longer verifies.', "The conformity assessment body 'PTB' is not notified for the RED, the digital certificate of conformity 'DE-26-M-PTB-0108' is issued under!", { document: [ { op: 'replace', path: '/legislation', value: { name: 'RED', act: 'Directive 2014/53/EU' } } ] });
    refuse('qid-calibration-coverage-factor',    'verify', DCC,  'The error at Imax with a coverage factor and probability, but without the expanded uncertainty they are of.', 'is one of an expanded uncertainty', { document: [ { op: 'remove', path: `${imax}/quantities/1/expandedUncertainty` } ] });
    refuse('qid-calibration-location-lower-case', 'verify', DCC, 'The performance location written "customer", not as it is named: a name is read as it is written, without case only where it is compared.', "Invalid performance location 'customer'!", { document: [ { op: 'replace', path: '/performanceLocation', value: 'customer' } ] });
    refuse('qid-calibration-location-number',     'verify', DCC, 'The performance location written "1", the number Customer has in WWCP_POI3: a name is read by its name.', "Invalid performance location '1'!", { document: [ { op: 'replace', path: '/performanceLocation', value: '1' } ] });
    refuse('qid-quality-system-names-a-model',   'verify', D,    'The approval of a quality system (module D) naming the model SM-3 as well as its manufacturer: a certificate of module D names a manufacturer, not a model.', 'approves the quality system of a manufacturer and names it, not a model', { document: [ { op: 'add', path: '/model', value: documents[B].model } ] });
    refuse('qid-type-examination-names-a-manufacturer', 'verify', B, 'The EU-type examination certificate (module B) naming SAALE in place of its model: a certificate of module B names a model, not a manufacturer.', 'is for a model and names it, not a manufacturer', { document: [ { op: 'remove', path: '/model' }, { op: 'add', path: '/manufacturer', value: documents[D].manufacturer } ] });

    // ---- Refused: the documents as signed, against QA as it would be otherwise.

    refuse('qid-type-examination-other-number',  'verify', B,    'QA naming the PTB the notified body 0103: the certificate is of the notified body 0102.', "is the notified body '0103', not '0102'", { network: [ { op: 'replace', path: `${ptb}/notifiedBodyNumber`, value: '0103' } ] });
    refuse('qid-type-examination-firmware-of-no-model', 'verify', B, 'QA with the SM-3 on the firmware 1.0.8 alone, and the template of the AC meter with it: the certificate is for the firmware 1.0.7, which the model no longer has.', "The firmware version '1.0.7' is none of the model 'SM-3' of 'SAALE'!", { network: [ { op: 'replace', path: `${sm3}/firmwareVersions`, value: [ '1.0.8' ] }, { op: 'replace', path: `${acMeter}/firmwareVersion`, value: '1.0.8' } ] });
    refuse('qid-calibration-meter-updated',      'verify', DCC,  'QA with the meter of DE*GEF*E2*1 on the firmware 1.0.8 since, a version of the SM-3 as well: a meter changed since is no longer the one calibrated.', "runs the firmware version '1.0.8', not '1.0.7'!", { network: [ { op: 'replace', path: `${sm3}/firmwareVersions`, value: [ '1.0.7', '1.0.8' ] }, { op: 'replace', path: `${acMeter}/firmwareVersion`, value: '1.0.8' } ] });
    refuse('qid-calibration-without-laboratory', 'verify', DCC,  'QA without its calibration laboratories: the laboratory of a calibration certificate is a calibration laboratory of the roaming network.', "The calibration laboratory 'EM-LAB' of the digital calibration certificate 'DCC-2026-0815' is not one of the roaming network 'QA'!", { network: [ { op: 'remove', path: '/calibrationLaboratories' } ] });
    refuse('qid-calibration-key-for-party',      'verify', DCC,  'QA with the key EM-LAB signed with for its own properties only: a calibration certificate is signed by a key that may sign calibration certificates.', "may not sign 'calibrationCertificates', only 'party'", { network: [ { op: 'replace', path: `${labKey}/usages`, value: [ 'party' ] } ] });
    refuse('qid-calibration-key-ended-before',   'verify', DCC,  'QA with the key EM-LAB signed with ended before it signed.', ", when the digital calibration certificate 'DCC-2026-0815' was signed!", { network: [ { op: 'replace', path: `${labKey}/notAfter`, value: '2026-12-20T20:11:55.243Z' } ] });
    // ---- Refused: the laboratory not accredited for the item of the certificate when it signed (concepts/QIDigital.md
    //      3.3, SPECIFICATION.md 4.1 and 14.10): its code names no accreditation for an energy meter valid at signedAt.
    //      The accreditations are the roaming network operator's, the certificate stays as signed; each checked after
    //      its signature.

    const accreditation = `${emLab}/accreditations/0`;
    const dccSignedAt   = documents[DCC].signature.signedAt;
    const millisecond   = (instant, by) => new Date(Date.parse(instant) + by).toISOString();
    if (JSON.stringify(at(qa, emLab).accreditations?.map(a => [ a.accreditationBody, a.number, a.itemTypes.join() ])) !== JSON.stringify([ [ 'DAkkS', documents[DCC].calibrationLaboratoryCode, 'EnergyMeter' ] ]))
        fail(`${QA}#${emLab}: no longer accredited by the DAkkS for energy meters alone, under the code of the certificate`);
    const noAccreditation = `The calibration laboratory code '${documents[DCC].calibrationLaboratoryCode}' of the digital calibration certificate 'DCC-2026-0815' is no accreditation of the calibration laboratory 'EM-LAB' for an energy meter valid at ${dccSignedAt}!`;

    refuse('qid-calibration-accreditation-other-item',   'verify', DCC, 'QA with the accreditation of EM-LAB for charging stations alone: the certificate is of an energy meter.', noAccreditation,
           { network: [ { op: 'replace', path: `${accreditation}/itemTypes`, value: [ 'ChargingStation' ] } ] });
    refuse('qid-calibration-accreditation-ended-before', 'verify', DCC, 'QA with the accreditation of EM-LAB ended a millisecond before the certificate was signed.', noAccreditation,
           { network: [ { op: 'replace', path: `${accreditation}/validUntil`, value: millisecond(dccSignedAt, -1) } ] });
    refuse('qid-calibration-accreditation-not-yet',      'verify', DCC, 'QA with the accreditation of EM-LAB beginning a millisecond after the certificate was signed.', noAccreditation,
           { network: [ { op: 'replace', path: `${accreditation}/validFrom`, value: millisecond(dccSignedAt, 1) } ] });
    refuse('qid-calibration-accreditation-other-number', 'verify', DCC, 'QA with the accreditation of EM-LAB under another number, D-K-99999-01-00: the code of the certificate names none of its accreditations.', noAccreditation,
           { network: [ { op: 'replace', path: `${accreditation}/number`, value: 'D-K-99999-01-00' } ] });
    refuse('qid-calibration-accreditation-none',         'verify', DCC, 'QA with EM-LAB without accreditations: a laboratory without them is one, but the code of its certificate names none (checked whatever the policy).', noAccreditation,
           { network: [ { op: 'remove', path: `${emLab}/accreditations` } ] });
    take('qid-calibration-accreditation-ends-as-signed', 'verify', DCC, 'QA with the accreditation of EM-LAB ending at the very millisecond the certificate was signed: valid from validFrom to validUntil, both included.',
         { network: [ { op: 'replace', path: `${accreditation}/validUntil`, value: dccSignedAt } ] });
    take('qid-calibration-accreditation-begins-as-signed', 'verify', DCC, 'QA with the accreditation of EM-LAB beginning at the very millisecond the certificate was signed.',
         { network: [ { op: 'replace', path: `${accreditation}/validFrom`, value: dccSignedAt } ] });
    take('qid-calibration-accreditation-after-ended',    'verify', DCC, 'At a time after the accreditation of EM-LAB ended, but its key still valid: an accreditation that ended since does not withdraw a certificate signed while it held.',
         { network: [ { op: 'replace', path: `${accreditation}/validUntil`, value: millisecond(dccSignedAt, 1000) } ] });
    take('qid-calibration-accreditation-number-in-lower-case', 'verify', DCC, 'QA with the number of the accreditation of EM-LAB written in lower case, d-k-12345-01-00: the code is compared without case.',
         { network: [ { op: 'replace', path: `${accreditation}/number`, value: documents[DCC].calibrationLaboratoryCode.toLowerCase() } ] });

    refuse('qid-declaration-key-of-no-manufacturer', 'verify', DDOC, 'QA without the key SAALE signed with for its models: a declaration is signed by a key of the manufacturer of its model.', "is no signing key of the energy meter manufacturer 'SAALE'", { network: [ { op: 'remove', path: ddocKey } ] });

    // ---- Refused: at another time.

    refuse('qid-quality-system-expired',         'verify', D,    'After the approval of the quality system ended (validUntil, three years).', "'DE-26-QS-PTB-0042' is not valid at 2029-12-21T00:00:00.000Z!", { at: '2029-12-21T00:00:00.000Z' });
    refuse('qid-calibration-key-ended',          'verify', DCC,  'After the key EM-LAB signed with ended (notAfter, a year): the key is valid when it signed and when the certificate is checked.', "of the calibration laboratory 'EM-LAB' is not valid at 2027-12-21T00:00:00.000Z!", { at: '2027-12-21T00:00:00.000Z' });

    // ---- Refused: the declaration against a certificate it does not name as it is. No signature is looked at here, the
    //      certificate's own check tells whether it is valid.

    refuse('qid-declaration-no-such-certificate', 'certificate', DDOC, 'A certificate the declaration does not name: DE-26-M-PTB-0109.', "names no certificate 'DE-26-M-PTB-0109'", { certificate: { file: B, patch: [ { op: 'replace', path: '/@id', value: 'DE-26-M-PTB-0109' } ] } });
    refuse('qid-declaration-certificate-of-another-body', 'certificate', DDOC, 'The EU-type examination certificate as one of the BSI: the declaration names it as one of the notified body 0102, the PTB.', "is one of 'BSI', not of the notified body 0102 'PTB'", { certificate: { file: B, patch: [ { op: 'replace', path: '/conformityAssessmentBodyId', value: 'BSI' } ] } });
    refuse('qid-declaration-certificate-of-another-module', 'certificate', DDOC, 'The EU-type examination certificate as one of module F: the declaration names it with module B.', "is one of the module F, not B!", { certificate: { file: B, patch: [ { op: 'replace', path: '/module', value: 'F' } ] } });
    refuse('qid-declaration-certificate-under-another-legislation', 'certificate', DDOC, 'The EU-type examination certificate issued under the RED, none of the legislations of the declaration.', 'is issued under the RED, none of the legislations of', { certificate: { file: B, patch: [ { op: 'replace', path: '/legislation', value: { name: 'RED', act: 'Directive 2014/53/EU' } } ] } });
    refuse('qid-declaration-firmware-not-covered', 'certificate', DDOC, 'The EU-type examination certificate for the firmware 1.0.8 only: the declaration is for the firmware 1.0.7 as well.', "does not cover the firmware version '1.0.7'", { certificate: { file: B, patch: [ { op: 'replace', path: '/model/firmwareVersions', value: [ '1.0.8' ] } ] } });
    refuse('qid-declaration-quality-system-of-another-manufacturer', 'certificate', DDOC, 'The approval of the quality system of KERNBERG: the declaration is of a model of SAALE.', "approves the quality system of the energy meter manufacturer 'KERNBERG'", { certificate: { file: D, patch: [ { op: 'replace', path: '/manufacturer/manufacturerId', value: 'KERNBERG' } ] } });

    // ---- Refused: a meter the certificates do not cover (example A14, 6b).

    refuse('qid-type-examination-other-meter',   'cover', B, 'The meter of DE*GEF*E1*1, a KDM-500 of KERNBERG: the EU-type examination certificate covers the SM-3 only.', "The energy meter 'DE*GEF*M1*1' is no 'SM-3' of 'SAALE'!", { evseId: 'DE*GEF*E1*1' });
    refuse('qid-quality-system-other-meter',     'cover', D, 'The meter of DE*GEF*E1*1: the approval of the quality system covers the meters of SAALE only.', "The energy meter 'DE*GEF*M1*1' is none of 'SAALE'!", { evseId: 'DE*GEF*E1*1' });
    refuse('qid-type-examination-meter-updated', 'cover', B, 'The meter of DE*GEF*E2*1 in QA with it on the firmware 1.0.8, a version of the SM-3 as well: the certificate covers the SM-3 in the firmware 1.0.7.', "The firmware version '1.0.8' of the energy meter 'DE*GEF*M2*1' is none the model 'SM-3' is covered in!", { network: [ { op: 'replace', path: `${sm3}/firmwareVersions`, value: [ '1.0.7', '1.0.8' ] }, { op: 'replace', path: `${acMeter}/firmwareVersion`, value: '1.0.8' } ] });

    // ---- Refused: a whole number beyond what WWCP_POI3 holds as one (Int64).
    //      Given as JSON text: a patch would carry the number as JavaScript reads it, 9223372036854776000.

    const beyondInt64 = readRun(DCC).replaceAll('\r\n', '\n').replace('"coverageFactor": 2,', '"coverageFactor": 9223372036854775808,');
    if (!beyondInt64.includes('9223372036854775808') || beyondInt64.split('9223372036854775808').length !== 2)
        fail(`${DCC}: no coverage factor 2 to write beyond Int64`);
    refuse('qid-calibration-number-beyond-int64', 'verify', DCC, 'The coverage factor of the error at Imin written as 2^63, one beyond the whole numbers WWCP_POI3 holds as one (Int64), refused while it is read.',
           'The coverage factor 9223372036854775808 is beyond the whole numbers WWCP_POI holds (Int64)!', { text: beyondInt64 });

    // ---- Refused: a number no decimal holds as written, refused as the JSON text is read, before a property is looked
    //      at (SPECIFICATION.md section 1): in the words of Decimal.parse of WWCP_POI.TS, which POIJSON of WWCP_POI3 took
    //      in 07691c7. Each a value of the error at Imin, written once in it.

    const beyondDecimal = (id, description, anchor, written, reason) => {
        const text   = readRun(DCC).replaceAll('\r\n', '\n');
        const imin   = text.indexOf('"Imin"');
        const itr    = text.indexOf('"Itr"');
        const part   = text.slice(imin, itr);
        if (imin < 0 || itr < imin || part.split(anchor).length !== 2)
            fail(`${DCC}: '${anchor}' is not written once at Imin`);
        const value  = anchor.slice(0, anchor.indexOf(':') + 2);
        refuse(id, 'verify', DCC, description, reason,
               { text: text.slice(0, imin) + part.replace(anchor, `${value}${written}${anchor.endsWith(',') ? ',' : ''}`) + text.slice(itr) });
    };

    beyondDecimal('qid-calibration-number-mantissa-beyond-decimal', 'The coverage factor of the error at Imin written as 1e30: its mantissa, 10^30, is above the 96 bits of a decimal.',
                  '"coverageFactor": 2,',      '1e30',                              "The mantissa of the number '1e30' is above 96 bits, which a decimal can not hold!");
    beyondDecimal('qid-calibration-number-places-beyond-decimal', 'The error at Imin written with 30 decimal places, 0.42 and 28 zeros: a decimal holds 28 places, and a number is not rounded as it is read.',
                  '"value": 0.42,',            '0.420000000000000000000000000000',  "The number '0.420000000000000000000000000000' has more than 28 decimal places, which a decimal can not hold!");
    beyondDecimal('qid-calibration-number-exponent-beyond-decimal', 'The lower tolerance of the error at Imin written as -1.5e1002: an exponent no decimal can hold at all (its scale beyond 1000; -1.5e1001 would be a mantissa above 96 bits).',
                  '"toleranceLower": -1.5,',   '-1.5e1002',                         "The number '-1.5e1002' can not be held as a decimal!");

    // ---- Refused: a text of no language, or one that is no text. Left out while reading, it would be no part of what is
    //      signed, and the signature would still verify - unsigned, it would travel with a signed document (D10, fixed).

    refuse('qid-calibration-text-of-no-language', 'verify', DCC, 'The name of the measurement with a text in "xx", no language.', "JSON property 'name' (name of a measurement) could not be parsed: 'xx' is no language!", { document: [ { op: 'add', path: '/measurementResults/0/name/xx', value: 'Messfehler der Wirkenergie' } ] });
    refuse('qid-calibration-text-not-a-text',     'verify', DCC, 'The name of the measurement with a number for its text in "de".', "the text in 'de' must be a text!", { document: [ { op: 'add', path: '/measurementResults/0/name/de', value: 5 } ] });

    // ---- The calibration certificate of a charging station, signed anew (csharp-review 23). The run holds the one of a
    //      meter only, signed by a key of EM-LAB that is private. This one the generator signs with a key of its own for
    //      certificates, which QA patched gives EM-LAB besides its own: the meter's certificate of the run, of the station
    //      DE*GEF*S2 instead, as QA names it at runtime - the manufacturer, model and versions of its template, the serial
    //      number QA patched gives the station alone (no template gives it).

    const stationOf = named(qa, '/chargingStationOperators/0/chargingPools/0/chargingStations/1', 'DE*GEF*S2', QA);
    const stAC      = named(qa, '/chargingStationOperators/0/chargingStationTemplates/0', 'DE*GEF*ST_AC', QA);
    const station   = at(qa, stationOf);
    const template  = at(qa, stAC);

    if (JSON.stringify(station.templateIds) !== '["DE*GEF*ST_AC"]' || [ 'manufacturerId', 'modelId', 'serialNumber', 'hardwareRevision', 'firmwareVersion' ].some(property => property in station))
        fail(`${QA}#${stationOf}: not a station of the template DE*GEF*ST_AC alone`);

    const SERIAL    = 'GD-AC44-2026-0002';
    const labCerts  = keyOf('Ed25519', seedOf('EM-LAB, certificates'), { notAfter: at(qa, `${labKey}/notAfter`), usages: [ 'calibrationCertificates' ] });
    const labKeys   = at(qa, `${emLab}/signingKeys`);
    const keyAt     = labKeys.filter(key => key['@id'] < labCerts.id).length;

    const item      = { type: 'ChargingStation', id: station['@id'], manufacturerId: template.manufacturerId, modelId: template.modelId, serialNumber: SERIAL,
                        hardwareRevision: template.hardwareRevision, firmwareVersion: template.firmwareVersion };
    const raw       = parseRaw(readRun(DCC));
    const unsigned  = { signedAt: '2026-12-20T20:12:05.000Z', algorithm: labCerts.algorithm, keyId: labCerts.id };
    const signature = { ...unsigned, value: labCerts.sign(canonical({ ...raw, '@id': 'DCC-2026-0816', item, signature: unsigned })) };

    if (verifiesWith(signature.algorithm, labCerts.json.key, canonical({ ...raw, '@id': 'DCC-2026-0816', item, signature: unsigned }), signature.value) !== true)
        fail('anchor: the calibration certificate of the station does not verify');

    const ofStation   = [ { op: 'replace', path: '/@id', value: 'DCC-2026-0816' }, { op: 'replace', path: '/item', value: item }, { op: 'replace', path: '/signature', value: signature } ];
    const withKey     = { op: 'add', path: `${emLab}/signingKeys/${keyAt}`, value: labCerts.json };
    const serialOf    = (serialNumber) => ({ op: 'add', path: `${stationOf}/serialNumber`, value: serialNumber });
    // EM-LAB accredited for charging stations as well: QA names its accreditation for energy meters alone.
    const forStations = { op: 'replace', path: `${emLab}/accreditations/0/itemTypes`, value: [ 'ChargingStation', 'EnergyMeter' ] };
    const atStation   = caseOf('verify', DCC, { document: ofStation, network: [ withKey, serialOf(SERIAL), forStations ] });

    // Refused but for what it is about: its control the certificate against QA with the key and the serial number.
    const refuseOfStation = (id, description, reason, network, more = {}) =>
        vectors.push({ id, kind: KINDS[DCC], check: 'verify', expected: 'refused', basis: BASIS, description, reason, ...caseOf('verify', DCC, { document: ofStation, network }), control: atStation, ...more });

    vectors.push({ id: 'qid-calibration-station', kind: KINDS[DCC], check: 'verify', expected: 'accepted', basis: BASIS,
                   description: `A calibration certificate of the charging station DE*GEF*S2, signed by a key of EM-LAB for calibration certificates, against QA with that key, EM-LAB accredited for charging stations as well, and the station with the serial number ${SERIAL}: its item the station as QA names it at runtime, with its serial number.`,
                   ...atStation });

    refuseOfStation('qid-calibration-station-key-of-no-laboratory', 'The calibration certificate of the station against QA without the key it was signed with: a calibration certificate is signed by a key of its laboratory.',
                    "is no signing key of the calibration laboratory 'EM-LAB'", [ serialOf(SERIAL), forStations ]);
    refuseOfStation('qid-calibration-station-replaced', 'The calibration certificate of the station against QA with the station of another serial number, replaced by another one of the same model and versions: it is not the one calibrated.',
                    `has the serial number 'GD-AC44-2026-0003', not '${SERIAL}'!`, [ withKey, serialOf('GD-AC44-2026-0003'), forStations ]);
    refuseOfStation('qid-calibration-station-without-serial-number', 'The calibration certificate of the station against QA naming no serial number of the station: the station of the certificate is one of a serial number.',
                    `has the serial number '', not '${SERIAL}'!`, [ withKey, forStations ]);
    refuseOfStation('qid-calibration-station-not-accredited', 'The calibration certificate of the station against QA with EM-LAB accredited for energy meters alone, as published: its code names no accreditation for a charging station.',
                    `The calibration laboratory code '${documents[DCC].calibrationLaboratoryCode}' of the digital calibration certificate 'DCC-2026-0816' is no accreditation of the calibration laboratory 'EM-LAB' for a charging station valid at ${signature.signedAt}!`, [ withKey, serialOf(SERIAL) ]);

    const PROFILE_DOC = 'libs/WWCP_POI/concepts/QIDigital.md';
    quoted(SPEC,        '### 14.10 QI-Digital metrological documents and bundle verification', 'section 14.10 of SPECIFICATION.md');
    quoted(PROFILE_DOC, '## 5. Bundle Verification (`VerifiedQIDigitalBundle` / `verifyQIDigitalBundle`)', 'section 5 of concepts/QIDigital.md');

    // ---- Section 14.10 & concepts/QIDigital.md: bundle verification against QA and RNO-attested ChargingStationProofs.

    const auditPathOf = (hashes, index) => {
        const hash = hashOf('sha256');
        const nodeMth = (slice) => {
            if (slice.length === 0) return hash(Buffer.alloc(0));
            if (slice.length === 1) return slice[0];
            let k = 1;
            while (k * 2 < slice.length) k *= 2;
            return hash(Buffer.concat([ Buffer.of(1), nodeMth(slice.slice(0, k)), nodeMth(slice.slice(k)) ]));
        };
        const path = (list, i) => {
            if (list.length <= 1)
                return [];
            let k = 1;
            while (k * 2 < list.length)
                k *= 2;
            return i < k
                ? [ ...path(list.slice(0, k), i), nodeMth(list.slice(k)).toString('hex') ]
                : [ ...path(list.slice(k), i - k), nodeMth(list.slice(0, k)).toString('hex') ];
        };
        return path(hashes, index);
    };

    const leafHashesOf = (entities, parent) => {
        const hash = hashOf('sha256');
        return entities.map(entity => hash(Buffer.concat([ Buffer.of(0), utf8(canonical(skeletonOf(entity, parent, hash))) ])));
    };

    const partialLeaves = (entities, parent, indices, transform = (e) => skeletonOf(e, parent, hashOf('sha256'))) => {
        const hashes = leafHashesOf(entities, parent);
        return {
            '@size':   entities.length,
            '@leaves': [ ...indices ].sort((a, b) => a - b).map(index => ({
                '@index':     index,
                '@auditPath': auditPathOf(hashes, index),
                '@entity':    transform(entities[index]),
            })),
        };
    };

    // Deterministic RNO quorum (OCC: Alpha + Beta) over an effective network carrying QA's real SAALE, GraphDefined, BSI,
    // EM-LAB and PTB parties and the effective DE*GEF*S2 / DE*GEF*E2*1 / DE*GEF*M2*1 station & meter.
    const rnoKey = (label, more = {}) => {
        const pair = ed25519(seedOf(`qidigital-rno:${label}`));
        const cose = coseKeyOf(pair.publicKey);
        const id   = sha256(Buffer.from(cose, 'base64'));
        return { ...pair, id, json: { '@id': id, key: cose, ...more } };
    };
    const alphaId   = rnoKey('alpha-id',   { holder: 'Alpha' });
    const betaId    = rnoKey('beta-id',    { holder: 'Beta' });
    const alphaSign = rnoKey('alpha-sign', { notAfter: '2027-12-20T00:00:00.000Z', holder: 'Alpha', usages: [ 'party' ] });
    const betaSign  = rnoKey('beta-sign',  { notAfter: '2027-12-20T00:00:00.000Z', holder: 'Beta',  usages: [ 'party' ] });
    const idKeys    = [ alphaId, betaId ].sort((a, b) => a.id < b.id ? -1 : 1);

    const signRno = (signer, ctx, fields) => ({
        algorithm: 'Ed25519',
        keyId:     signer.id,
        value:     signer.sign(canonical({ '@context': ctx, algorithm: 'Ed25519', keyId: signer.id, ...fields })),
    });

    const stmtFields = {
        roamingNetworkId:         'QA',
        roamingNetworkOperatorId: 'OCC',
        identityKeys:             idKeys.map(k => k.json),
        minConsensus:             2,
        signedAt:                 '2026-10-20T00:00:00.000Z',
        validUntil:               '2027-01-20T00:00:00.000Z',
    };
    const rnoKeyStatement = {
        ...stmtFields,
        signatures: [ alphaId, betaId ].map(s => signRno(s, CONTEXT + 'keyStatement/v3', stmtFields)),
    };
    const rnoCert = (sk, ik) => {
        const fields = { roamingNetworkOperatorId: 'OCC', signedAt: '2026-10-20T00:00:00.000Z', signingKey: sk.json };
        return { ...fields, ...signRno(ik, CONTEXT + 'signingKeyCertificate/v2', fields) };
    };
    const rnoCerts = [ rnoCert(alphaSign, alphaId), rnoCert(betaSign, betaId) ]
                         .sort((a, b) => a.signingKey['@id'] < b.signingKey['@id'] ? -1 : 1);

    const rawQa       = parseRaw(readRun(QA));
    const emtAcObj    = at(rawQa, acMeter);
    const rawTemplate = at(rawQa, stAC);
    const s2Meta      = { created: '2026-12-20T20:11:43.646Z', lastChange: '2026-12-20T20:11:43.646Z' };
    const s2Meter1    = {
        '@id':              'DE*GEF*M2*1',
        role:               emtAcObj.role,
        manufacturerId:     emtAcObj.manufacturerId,
        modelId:            emtAcObj.modelId,
        serialNumber:       'ACM-2026-002-1',
        hardwareRevision:   emtAcObj.hardwareRevision,
        firmwareVersion:    emtAcObj.firmwareVersion,
        signatureMethods:   emtAcObj.signatureMethods,
        publicKeys:         at(rawQa, `${stationOf}/EVSEs/0/energyMeter/publicKeys`),
        ...s2Meta,
    };
    const effStationS2 = {
        '@id':             'DE*GEF*S2',
        name:              rawTemplate.name,
        manufacturerId:    rawTemplate.manufacturerId,
        modelId:           rawTemplate.modelId,
        hardwareRevision:  rawTemplate.hardwareRevision,
        firmwareVersion:   rawTemplate.firmwareVersion,
        maxPower:          rawTemplate.maxPower,
        EVSEs: [
            {
                '@id':         'DE*GEF*E2*1',
                currentTypes: [ 'AC_ThreePhases' ],
                maxPower:     22000,
                energyMeter:  s2Meter1,
                ...s2Meta,
            },
        ],
        ...s2Meta,
    };
    const effPoolP1 = {
        '@id':             'DE*GEF*P1',
        name:              { en: 'Jena Paradies' },
        chargingStations:  [
            { '@id': 'DE*GEF*S1', EVSEs: [ { '@id': 'DE*GEF*E1*1', maxPower: 150000, ...s2Meta } ], ...s2Meta },
            effStationS2,
        ],
        ...s2Meta,
    };
    const effNetwork = {
        '@context': CONTEXT + 'v1',
        '@id':      'QA',
        name:       rawQa.name,
        description: rawQa.description,
        operator: {
            '@id':                   'OCC',
            name:                    { en: 'Open Charging Cloud' },
            minConsensus:            2,
            keyStatement:            rnoKeyStatement,
            signingKeyCertificates:  rnoCerts,
            identityKeys:            idKeys.map(k => k.json),
            ...s2Meta,
        },
        chargingStationOperators: [
            { '@id': 'DE*GEF', name: { en: 'GraphDefined Charging' }, chargingPools: [ effPoolP1 ], ...s2Meta },
        ],
        chargingStationManufacturers: rawQa.chargingStationManufacturers,
        energyMeterManufacturers:     rawQa.energyMeterManufacturers,
        conformityAssessmentBodies:   rawQa.conformityAssessmentBodies,
        calibrationLaboratories:      rawQa.calibrationLaboratories,
        ...s2Meta,
    };

    const s2Root       = effectiveTreeOf(effNetwork, 'sha256');
    const s2CommitId   = sha256(utf8('qidigital-s2-proof-commit'));
    const ATTEST_UNTIL = '2026-12-20T20:18:45.000Z';
    const s2TrustAnchor = canonical({
        '@id':          'QA',
        '@context':     CONTEXT + 'trustAnchor/v2',
        urls:           [ 'https://hub.example/poi/RNs/QA' ],
        keys:           idKeys.map(k => k.id),
        minConsensus:   2,
    });

    const buildS2StationProof = (includeBodyIds, includeLaboratoryIds = []) => {
        const hash      = hashOf('sha256');
        const rootSkel  = skeletonOf(effNetwork, 'roaming network', hash);

        const op0       = effNetwork.chargingStationOperators[0];
        const pools     = op0.chargingPools;
        const p1        = pools[0];
        const stations  = p1.chargingStations;
        const poolSkel  = skeletonOf(p1, 'charging pool', hash);
        poolSkel.chargingStations = partialLeaves(stations, 'charging station', [ 1 ], st => st);

        const opSkel    = skeletonOf(op0, 'charging station operator', hash);
        opSkel.chargingPools = partialLeaves(pools, 'charging pool', [ 0 ], () => poolSkel);
        rootSkel.chargingStationOperators = partialLeaves(effNetwork.chargingStationOperators, 'charging station operator', [ 0 ], () => opSkel);

        const csMakers  = effNetwork.chargingStationManufacturers;
        const gdIdx     = csMakers.findIndex(m => m['@id'] === 'GraphDefined');
        const gd        = csMakers[gdIdx];
        const gdModels  = gd.chargingStationModels;
        const ac44Idx   = gdModels.findIndex(m => m['@id'] === 'GD-AC44');
        rootSkel.chargingStationManufacturers = partialLeaves(csMakers, 'charging station manufacturer', [ gdIdx ], maker => ({
            ...skeletonOf(maker, 'charging station manufacturer', hash),
            chargingStationModels: partialLeaves(gdModels, 'charging station model', [ ac44Idx ]),
        }));

        const emMakers  = effNetwork.energyMeterManufacturers;
        const saaleIdx  = emMakers.findIndex(m => m['@id'] === 'SAALE');
        const saaleObj  = emMakers[saaleIdx];
        const emModels  = saaleObj.energyMeterModels;
        const sm3Idx    = emModels.findIndex(m => m['@id'] === 'SM-3');
        rootSkel.energyMeterManufacturers = partialLeaves(emMakers, 'energy meter manufacturer', [ saaleIdx ], maker => ({
            ...skeletonOf(maker, 'energy meter manufacturer', hash),
            energyMeterModels: partialLeaves(emModels, 'energy meter model', [ sm3Idx ]),
        }));

        const bodies      = effNetwork.conformityAssessmentBodies;
        const bodyIndices = includeBodyIds.map(id => bodies.findIndex(b => b['@id'] === id)).filter(i => i >= 0);
        if (bodyIndices.length > 0)
            rootSkel.conformityAssessmentBodies = partialLeaves(bodies, 'conformity assessment body', bodyIndices);

        // The calibration laboratories asked for (?calibrationLaboratoryIds=), each completely: none has child arrays.
        const laboratories      = effNetwork.calibrationLaboratories;
        const laboratoryIndices = includeLaboratoryIds.map(id => laboratories.findIndex(l => l['@id'] === id)).filter(i => i >= 0);
        if (laboratoryIndices.length > 0)
            rootSkel.calibrationLaboratories = partialLeaves(laboratories, 'calibration laboratory', laboratoryIndices);

        const attestOf = (sk) => {
            const fields = {
                roamingNetworkId: 'QA',
                commitId:         s2CommitId,
                revision:         12,
                eTag:             [ 'effectiveTree', 'sha256', 'hex', s2Root ],
                role:             'roamingNetworkOperator',
                signer:           'OCC',
                signedAt:         '2026-12-20T20:04:00.000Z',
                validUntil:       ATTEST_UNTIL,
            };
            return { ...fields, ...signRno(sk, CONTEXT + 'attestation/v1', fields) };
        };

        return canonical({
            '@context':      CONTEXT + 'proof/v1',
            hashAlgorithm:   'sha256',
            commitId:        s2CommitId,
            revision:        12,
            roamingNetwork:  rootSkel,
            attestations:    [ attestOf(alphaSign), attestOf(betaSign) ],
        });
    };

    // Deterministic re-signed DCC variants (using labCerts added to EM-LAB) for conformity-fail and recalibration-due refusals.
    const resignDcc = (mutator) => {
        const cloneDcc = parseRaw(readRun(DCC));
        mutator(cloneDcc);
        const sigHead  = { signedAt: '2026-12-20T20:12:05.000Z', algorithm: labCerts.algorithm, keyId: labCerts.id };
        cloneDcc.signature = { ...sigHead, value: labCerts.sign(canonical({ ...cloneDcc, signature: sigHead })) };
        anchor('re-signed DCC variant', verifiesWith(sigHead.algorithm, labCerts.json.key, canonical({ ...cloneDcc, signature: sigHead }), cloneDcc.signature.value), true);
        return { text: canonical(cloneDcc) };
    };

    const failingDccDoc = resignDcc(doc => { doc.measurementResults[0].results[3].quantities[1].conformity = 'Fail'; });
    const dueDccDoc     = resignDcc(doc => { doc.recalibrationDue = AT; });
    const validLabCertsDccDoc = resignDcc(() => {});

    // ---- A calibration certificate naming no code, signed anew: accredited all the same where its laboratory names an
    //      accreditation for its item valid when it was signed (concepts/QIDigital.md 3.3, step 2), else refused unless the
    //      verifier does not require an accredited calibration (requireAccreditedCalibration, bundles below).
    const withoutCodeDoc  = resignDcc(doc => { delete doc.calibrationLaboratoryCode; });
    const withoutCode     = caseOf('verify', DCC, { text: withoutCodeDoc.text, network: [ withKey ] });
    const unaccredited    = [ withKey, { op: 'remove', path: `${emLab}/accreditations` } ];
    vectors.push({ id: 'qid-calibration-without-code', kind: KINDS[DCC], check: 'verify', expected: 'accepted', basis: BASIS,
                   description: 'The calibration certificate of the meter naming no calibration laboratory code, signed anew by a key of EM-LAB for calibration certificates: EM-LAB accredited for energy meters when it signed.',
                   ...withoutCode });
    vectors.push({ id: 'qid-calibration-without-code-unaccredited', kind: KINDS[DCC], check: 'verify', expected: 'refused', basis: BASIS,
                   description: 'The calibration certificate naming no code against QA with EM-LAB without accreditations: an accredited calibration is required unless told otherwise.',
                   reason: `The calibration laboratory 'EM-LAB' names no accreditation for an energy meter valid at ${JSON.parse(withoutCodeDoc.text).signature.signedAt}!`,
                   ...caseOf('verify', DCC, { text: withoutCodeDoc.text, network: unaccredited }), control: withoutCode });

    const BUNDLE_BASIS    = `${SPEC}, 14.10; ${PROFILE_DOC}`;
    const fullProof       = buildS2StationProof([ 'PTB' ], [ 'EM-LAB' ]);
    const ptbOnlyProof    = buildS2StationProof([ 'PTB' ]);
    const labOnlyProof    = buildS2StationProof([], [ 'EM-LAB' ]);
    const noBodiesProof   = buildS2StationProof([]);
    const fullDocs        = [ run(B), run(D), run(DDOC), run(DCC) ];
    const conformityDocs  = [ run(B), run(D), run(DDOC) ];

    const bundles = [];
    const takeBundle = (id, description, given, result) =>
        bundles.push({ id, expected: 'accepted', basis: BUNDLE_BASIS, description, ...given, result });
    const refuseBundle = (id, description, reason, given, control) => {
        if (JSON.stringify(given) === JSON.stringify(control))
            fail(`${id}: bundle refusal equals its control`);
        bundles.push({ id, expected: 'refused', basis: BUNDLE_BASIS, description, reason, ...given, control });
    };

    const fullProofControl = {
        trustAnchor:  s2TrustAnchor,
        stationProof: fullProof,
        documents:    fullDocs,
        at:           AT,
        evseId:       'DE*GEF*E2*1',
    };
    const fullNetControl = {
        network:      network(),
        documents:    fullDocs,
        at:           AT,
        evseId:       'DE*GEF*E2*1',
    };
    const labCertsNetControl = {
        network:      network([ withKey ]),
        documents:    [ run(B), run(D), run(DDOC), validLabCertsDccDoc ],
        at:           AT,
        evseId:       'DE*GEF*E2*1',
    };

    // Accepted bundle vectors (6)
    const minChainValidUntil = new Date(Math.min(...[ B, D, DDOC, DCC ].map(f => Date.parse(signingKeys.get(documents[f].signature.keyId).key.notAfter)))).toISOString();
    takeBundle('qid-bundle-network-full-chain',
               'Full metrological chain (Module B D-CoC, Module D D-CoC, DDoC, DCC) verified against QA for DE*GEF*E2*1 with all policy requirements enabled.',
               { ...fullNetControl,
                 policy: { requireTypeExamination: true, requireQualitySystemApproval: true, requireDeclarationOfConformity: true, requireCalibrationCertificate: true } },
               { trustSource:      'roaming-network',
                 complianceLevel:  'full-metrological-chain',
                 targetItemType:   'EnergyMeter',
                 targetItemId:     'DE*GEF*M2*1',
                 validUntil:       minChainValidUntil,
                 documentIds:      [ 'DE-26-M-PTB-0108', 'DE-26-QS-PTB-0042', 'DoC-SM-3-2026-01', 'DCC-2026-0815' ],
                 requiredBodyIds:  [ 'PTB' ],
                 requiredLaboratoryIds: [ 'EM-LAB' ] });

    takeBundle('qid-bundle-proof-full-chain',
               'Full metrological chain verified offline against an RNO-quorum-attested ChargingStationProof (?conformityAssessmentBodyIds=PTB&calibrationLaboratoryIds=EM-LAB) and TrustAnchor.',
               fullProofControl,
               { trustSource:      'station-proof',
                 complianceLevel:  'full-metrological-chain',
                 targetItemType:   'EnergyMeter',
                 targetItemId:     'DE*GEF*M2*1',
                 validUntil:       ATTEST_UNTIL,
                 documentIds:      [ 'DE-26-M-PTB-0108', 'DE-26-QS-PTB-0042', 'DoC-SM-3-2026-01', 'DCC-2026-0815' ],
                 requiredBodyIds:  [ 'PTB' ],
                 requiredLaboratoryIds: [ 'EM-LAB' ] });

    takeBundle('qid-bundle-proof-conformity-only',
               'Module B D-CoC, Module D D-CoC and DDoC (without a DCC) verified against a station proof including PTB -> conformity-assessed.',
               { trustAnchor: s2TrustAnchor, stationProof: ptbOnlyProof, documents: conformityDocs, at: AT, evseId: 'DE*GEF*E2*1' },
               { trustSource:      'station-proof',
                 complianceLevel:  'conformity-assessed',
                 targetItemType:   'EnergyMeter',
                 targetItemId:     'DE*GEF*M2*1',
                 validUntil:       ATTEST_UNTIL,
                 documentIds:      [ 'DE-26-M-PTB-0108', 'DE-26-QS-PTB-0042', 'DoC-SM-3-2026-01' ],
                 requiredBodyIds:  [ 'PTB' ],
                 requiredLaboratoryIds: [] });

    takeBundle('qid-bundle-proof-calibrated-only',
               'Standalone DCC verified against a station proof including the calibration laboratory EM-LAB (?calibrationLaboratoryIds=EM-LAB) without an explicit selector: target item resolves from DCC.item -> calibrated.',
               { trustAnchor: s2TrustAnchor, stationProof: labOnlyProof, documents: [ run(DCC) ], at: AT },
               { trustSource:      'station-proof',
                 complianceLevel:  'calibrated',
                 targetItemType:   'EnergyMeter',
                 targetItemId:     'DE*GEF*M2*1',
                 validUntil:       ATTEST_UNTIL,
                 documentIds:      [ 'DCC-2026-0815' ],
                 requiredBodyIds:  [],
                 requiredLaboratoryIds: [ 'EM-LAB' ] });

    takeBundle('qid-bundle-proof-incomplete-declaration-allowed',
               'Module B D-CoC and DDoC (omitting Module D D-CoC) accepted when requireCompleteDeclarationCertificates is explicitly disabled.',
               { trustAnchor:  s2TrustAnchor,
                 stationProof: ptbOnlyProof,
                 documents:    [ run(B), run(DDOC) ],
                 at:           AT,
                 evseId:       'DE*GEF*E2*1',
                 policy:       { requireCompleteDeclarationCertificates: false } },
               { trustSource:      'station-proof',
                 complianceLevel:  'conformity-assessed',
                 targetItemType:   'EnergyMeter',
                 targetItemId:     'DE*GEF*M2*1',
                 validUntil:       ATTEST_UNTIL,
                 documentIds:      [ 'DE-26-M-PTB-0108', 'DoC-SM-3-2026-01' ],
                 requiredBodyIds:  [ 'PTB' ],
                 requiredLaboratoryIds: [] });

    takeBundle('qid-bundle-station-calibration',
               'Charging-station DCC verified with meterSource "charging-station" against QA carrying station serial number GD-AC44-2026-0002, EM-LAB accredited for charging stations as well.',
               { network:           network([ withKey, serialOf(SERIAL), forStations ]),
                 documents:         [ run(DCC, ofStation) ],
                 at:                AT,
                 chargingStationId: 'DE*GEF*S2',
                 meterSource:       'charging-station' },
               { trustSource:      'roaming-network',
                 complianceLevel:  'calibrated',
                 targetItemType:   'ChargingStation',
                 targetItemId:     'DE*GEF*S2',
                 validUntil:       new Date(Date.parse(at(qa, `${labKey}/notAfter`))).toISOString(),
                 documentIds:      [ 'DCC-2026-0816' ],
                 requiredBodyIds:  [],
                 requiredLaboratoryIds: [ 'EM-LAB' ] });

    const unaccreditedControl = {
        network:      network(unaccredited),
        documents:    [ withoutCodeDoc ],
        at:           AT,
        policy:       { requireAccreditedCalibration: false },
    };
    takeBundle('qid-bundle-calibration-not-accredited-allowed',
               'A DCC naming no code of EM-LAB without accreditations, accepted where requireAccreditedCalibration is disabled: its laboratory a calibration laboratory of QA all the same.',
               unaccreditedControl,
               { trustSource:      'roaming-network',
                 complianceLevel:  'calibrated',
                 targetItemType:   'EnergyMeter',
                 targetItemId:     'DE*GEF*M2*1',
                 validUntil:       new Date(Date.parse(at(qa, `${labKey}/notAfter`))).toISOString(),
                 documentIds:      [ 'DCC-2026-0815' ],
                 requiredBodyIds:  [],
                 requiredLaboratoryIds: [ 'EM-LAB' ] });

    // Refused bundle vectors (10)
    refuseBundle('qid-bundle-empty',
                 'An empty QI-Digital document bundle is refused.',
                 'A QI-Digital bundle requires at least one document!',
                 { ...fullProofControl, documents: [] },
                 fullProofControl);

    refuseBundle('qid-bundle-duplicate-certificate',
                 'Giving the same certificate of conformity DE-26-M-PTB-0108 twice in one bundle is refused.',
                 "Duplicate QI-Digital certificate of conformity 'DE-26-M-PTB-0108' in bundle!",
                 { ...fullProofControl, documents: [ run(B), run(B), run(D), run(DDOC), run(DCC) ] },
                 fullProofControl);

    refuseBundle('qid-bundle-unknown-context',
                 'A document naming an unknown QI-Digital @context is refused by polymorphic bundle parsing.',
                 'Unknown or missing QI-Digital JSON-LD context',
                 { ...fullProofControl, documents: [ run(B, [ { op: 'replace', path: '/@context', value: 'https://open.charging.cloud/contexts/wwcp/qiDigital/unknown/v1' } ]) ] },
                 fullProofControl);

    refuseBundle('qid-bundle-proof-missing-bodies',
                 'A plain ChargingStationProof without ?conformityAssessmentBodyIds= and ?calibrationLaboratoryIds= omits PTB and EM-LAB, refusing the QI-Digital bundle.',
                 "The conformity assessment body 'PTB' of the digital certificate of conformity 'DE-26-M-PTB-0108' is none of the roaming network 'QA'!",
                 { ...fullProofControl, stationProof: noBodiesProof },
                 fullProofControl);

    refuseBundle('qid-bundle-missing-declared-certificate',
                 'Omitting DE-26-QS-PTB-0042 while DDoC DoC-SM-3-2026-01 names it is refused by default (requireCompleteDeclarationCertificates = true).',
                 "The certificate of conformity 'DE-26-QS-PTB-0042' named by the digital declaration of conformity 'DoC-SM-3-2026-01' is missing from the bundle!",
                 { ...fullProofControl, documents: [ run(B), run(DDOC), run(DCC) ] },
                 fullProofControl);

    refuseBundle('qid-bundle-calibration-failed-conformity',
                 'A validly signed DCC whose measurement error at Imax states conformity "Fail" is refused when requirePassingCalibration is true.',
                 "The digital calibration certificate 'DCC-2026-0815' does not pass all stated measurement conformity checks!",
                 { ...labCertsNetControl, documents: [ run(B), run(D), run(DDOC), failingDccDoc ] },
                 labCertsNetControl);

    refuseBundle('qid-bundle-recalibration-due',
                 'A validly signed DCC whose recalibrationDue equals the evaluation timestamp AT is refused when requireNotDueForRecalibration is true.',
                 "The digital calibration certificate 'DCC-2026-0815' is due for recalibration at 2026-12-20T20:12:45.000Z!",
                 { ...labCertsNetControl, documents: [ run(B), run(D), run(DDOC), dueDccDoc ] },
                 labCertsNetControl);

    refuseBundle('qid-bundle-wrong-evse-target',
                 'Bundle for DE*GEF*E2*1 (meter DE*GEF*M2*1) verified against QA while requesting EVSE DE*GEF*E1*1 (meter DE*GEF*M1*1) is refused.',
                 "The digital calibration certificate 'DCC-2026-0815' is for the energy meter 'DE*GEF*M2*1', not for the energy meter 'DE*GEF*M1*1'!",
                 { ...fullNetControl, evseId: 'DE*GEF*E1*1' },
                 fullNetControl);

    refuseBundle('qid-bundle-revoked-signing-key',
                 'A bundle whose DCC signing key was revoked under caller policy is refused.',
                 `The signing key '${documents[DCC].signature.keyId}' of the calibration laboratory 'EM-LAB' has been revoked!`,
                 { ...fullProofControl, policy: { revokedKeyIds: [ documents[DCC].signature.keyId ] } },
                 fullProofControl);

    refuseBundle('qid-bundle-missing-required-calibration',
                 'Conformity-only bundle [B, D, DDoC] is refused when policy.requireCalibrationCertificate is true.',
                 'Policy requires a digital calibration certificate!',
                 { trustAnchor: s2TrustAnchor, stationProof: ptbOnlyProof, documents: conformityDocs, at: AT, evseId: 'DE*GEF*E2*1',
                   policy: { requireCalibrationCertificate: true } },
                 { trustAnchor: s2TrustAnchor, stationProof: ptbOnlyProof, documents: conformityDocs, at: AT, evseId: 'DE*GEF*E2*1' });

    refuseBundle('qid-bundle-calibration-not-accredited',
                 'The DCC naming no code of EM-LAB without accreditations, refused by default (requireAccreditedCalibration = true).',
                 `The calibration laboratory 'EM-LAB' names no accreditation for an energy meter valid at ${JSON.parse(withoutCodeDoc.text).signature.signedAt}!`,
                 { ...unaccreditedControl, policy: {} },
                 unaccreditedControl);

    refuseBundle('qid-bundle-proof-missing-laboratory',
                 'A ChargingStationProof asked for the PTB alone (?conformityAssessmentBodyIds=PTB), without ?calibrationLaboratoryIds=EM-LAB: the laboratory of the DCC is not in it.',
                 "The calibration laboratory 'EM-LAB' of the digital calibration certificate 'DCC-2026-0815' is not one of the roaming network 'QA'!",
                 { ...fullProofControl, stationProof: ptbOnlyProof },
                 fullProofControl);

    // ---- The calibration certificate of the PTB as XML, example A17 (concepts/QIDigital.md 3.4).
    ptbCalibrationVectors({ qa, emLab, network, takeBundle, refuseBundle, vectors, fullDocs, minChainValidUntil, s2TrustAnchor, buildS2StationProof, ATTEST_UNTIL });

    return vectorFile(
        `WWCP POI 3: the QI-Digital companion profile (${PROFILE_DOC}; ${SPEC}, 14.10; ${QI_DIGITAL}), as example A14 (${EXAMPLE_A14}) published them in one run: test-vectors/runs/${RUN}`,
        'The papers of the meter of DE*GEF*E2*1 as their issuers signed them: the digital certificates of conformity of the PTB, the digital declaration of conformity of SAALE and the digital calibration certificate of EM-LAB. "vectors" checks individual documents ("verify", "certificate", "cover"); "bundles" checks complete and partial QI-Digital document bundles against both QA ("network") and RNO-quorum-attested ChargingStationProofs ("stationProof" + "trustAnchor", ?conformityAssessmentBodyIds= and ?calibrationLaboratoryIds=); the "result" of a bundle names the conformity assessment bodies and the calibration laboratories a verifier asks a station proof for. Every refusal verifies its positive "control" first and names its "reason" where both implementations word it alike.',
        { run: `runs/${RUN}`, at: AT, vectors: ids(vectors, 'poi-qidigital.json'), bundles: ids(bundles, 'poi-qidigital.json#bundles') });

}


export { qiDigitalVectors };
