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

import { DigitalCalibrationCertificate, DigitalCertificateOfConformity, DigitalDeclarationOfConformity, effectiveChargingStationOperator, isObject,
         parseJSON, PTBCalibrationCertificate, QIDigitalItem, qiDigitalBodyIds, qiDigitalLaboratoryIds, RoamingNetwork, verifyQIDigitalBundle,
         type JSONObject, type JSONValue, type QIDigitalBundlePolicy, type VerifiedQIDigitalBundle } from '../../../libs/WWCP_POI.TS/src/index.ts';

import { deviates, patched, qiDigital, qiDigitalDocument, qiDigitalText, skipReason,
         type QIDigitalBundleCase, type QIDigitalBundlePolicyCase, type QIDigitalCase, type QIDigitalVector,
    expectRefusal,
} from './vectors.ts';


/** The roaming network of a case, which must read: it is no document under test. */
function networkOf(check: QIDigitalCase): RoamingNetwork {
    if (check.network === undefined)
        throw new Error('The case names no roaming network');
    return RoamingNetwork.parse(patched(check.network));
}

/** The certificate of conformity a declaration is checked against, which must read: it is no document under test. */
function certificateOf(check: QIDigitalCase): DigitalCertificateOfConformity {
    if (check.certificate === undefined)
        throw new Error('The case names no certificate of conformity');
    return DigitalCertificateOfConformity.parse(patched(check.certificate));
}

/** The energy meter of the EVSE a case names, as its roaming network names it at runtime, as a QI-Digital item. */
function meterOf(check: QIDigitalCase): QIDigitalItem {

    const operator  = networkOf(check).chargingStationOperator(check.chargingStationOperatorId ?? '');
    const objects   = (value: JSONValue | undefined): JSONObject[] => Array.isArray(value) ? value.filter(isObject) : [];
    const evse      = operator === undefined ? undefined
                    : objects(effectiveChargingStationOperator(operator)['chargingPools']).
                          flatMap(pool    => objects(pool['chargingStations'])).
                          flatMap(station => objects(station['EVSEs'])).
                          find(candidate  => candidate['@id'] === check.evseId);
    const meter     = evse?.['energyMeter'];

    if (!isObject(meter))
        throw new Error(`The roaming network of the case has no energy meter of the EVSE '${check.evseId ?? ''}'`);

    return QIDigitalItem.ofEnergyMeter(meter);

}

/**
 * Check the document of the given case as the vector says (SPECIFICATION.md does not hold the QI-Digital documents;
 * example A14 and WWCP_POI3/RoamingNetwork/QIDigital do): read, then verified against the roaming network at the time of
 * the case, checked against the certificate of the case, or covering the meter of the case. A refusal throws.
 */
function check(vector: QIDigitalVector, given: QIDigitalCase): void {

    // The calibration certificate of the PTB as XML (concepts/QIDigital.md 3.4): a text, read as it is given.
    if (vector.kind === 'ptbCalibrationCertificate') {
        if (vector.check !== 'verify')
            throw new Error(`An XML calibration certificate is not checked by '${String(vector.check)}' in this harness: the vector files are newer than the harness!`);
        PTBCalibrationCertificate.parse(qiDigitalText(given.document)).verify(networkOf(given), given.at);
        return;
    }

    const document = qiDigitalDocument(given.document);

    switch (vector.check) {

        case 'verify': {
            const network  = networkOf(given);
            const parse    = { certificateOfConformity:  (json: JSONValue) => DigitalCertificateOfConformity.parse(json),
                               declarationOfConformity:  (json: JSONValue) => DigitalDeclarationOfConformity.parse(json),
                               calibrationCertificate:   (json: JSONValue) => DigitalCalibrationCertificate.parse(json) }[vector.kind];
            if (parse === undefined)
                throw new Error(`A QI-Digital document of the kind '${String(vector.kind)}' is not known to this harness: the vector files are newer than the harness!`);
            parse(document).verify(network, given.at);
            return;
        }

        // The declaration against a certificate it names: no signature is looked at, the certificate's own check tells
        // whether it is valid.
        case 'certificate':
            DigitalDeclarationOfConformity.parse(document).verifyCertificate(certificateOf(given));
            return;

        case 'cover':
            DigitalCertificateOfConformity.parse(document).cover(meterOf(given));
            return;

        default:
            throw new Error(`The QI-Digital check '${String(vector.check)}' is not known to this harness: the vector files are newer than the harness!`);

    }

}


type CachedOutcome = { readonly ok: true } | { readonly ok: false, readonly error: unknown };

/** Identical unpatched QI-Digital controls are verified once and memoized across all refusal vectors sharing them. */
const controlOutcomes = new Map<string, CachedOutcome>();

function checkControlOnce(vector: QIDigitalVector, control: QIDigitalCase): void {
    const key = JSON.stringify([ vector.kind, vector.check, control ]);
    let outcome = controlOutcomes.get(key);
    if (outcome === undefined) {
        try {
            check(vector, control);
            outcome = { ok: true };
        }
        catch (error) {
            outcome = { ok: false, error };
        }
        controlOutcomes.set(key, outcome);
    }
    if (!outcome.ok)
        throw outcome.error;
}


describe('poi-qidigital.json: the QI-Digital documents of example A14, checked as it checks them', () => {

    for (const vector of qiDigital.vectors) {

        it.skipIf(skipReason(vector) !== undefined)(`${vector.id} (${vector.expected}): ${vector.description}`, () => {

            if (vector.expected === 'accepted') {
                check(vector, vector);
                return;
            }

            if (vector.control === undefined)
                throw new Error(`The refusal ${vector.id} names no control`);

            // The control: the same check of the documents of the run, against QA as published, taken.
            checkControlOnce(vector, vector.control);

            if (deviates(vector)) {
                // Pinned: the known deviation still holds. Once it is refused, remove the marker in the generator.
                check(vector, vector);
                return;
            }

            // Refused for what the vector is about, where it names it.
            expectRefusal(() => { check(vector, vector); }, vector);

        });

    }

});


function bundlePolicyOf(policy: QIDigitalBundlePolicyCase | undefined): QIDigitalBundlePolicy | undefined {
    if (policy === undefined)
        return undefined;
    return {
        ...(policy.requireTypeExamination                 === undefined ? {} : { requireTypeExamination:                 policy.requireTypeExamination }),
        ...(policy.requireQualitySystemApproval           === undefined ? {} : { requireQualitySystemApproval:           policy.requireQualitySystemApproval }),
        ...(policy.requireDeclarationOfConformity         === undefined ? {} : { requireDeclarationOfConformity:         policy.requireDeclarationOfConformity }),
        ...(policy.requireCalibrationCertificate          === undefined ? {} : { requireCalibrationCertificate:          policy.requireCalibrationCertificate }),
        ...(policy.requireCompleteDeclarationCertificates === undefined ? {} : { requireCompleteDeclarationCertificates: policy.requireCompleteDeclarationCertificates }),
        ...(policy.requirePassingCalibration              === undefined ? {} : { requirePassingCalibration:              policy.requirePassingCalibration }),
        ...(policy.requireNotDueForRecalibration          === undefined ? {} : { requireNotDueForRecalibration:          policy.requireNotDueForRecalibration }),
        ...(policy.requireAccreditedCalibration           === undefined ? {} : { requireAccreditedCalibration:           policy.requireAccreditedCalibration }),
        ...(policy.revokedKeyIds === undefined ? {} : { revocations: policy.revokedKeyIds.map(keyId => ({ keyId, invalidFrom: 0 })) }),
    };
}

interface CheckedBundle {
    readonly bundle:                 VerifiedQIDigitalBundle;
    readonly requiredBodyIds:        readonly string[];
    readonly requiredLaboratoryIds:  readonly string[];
}

function checkBundle(given: QIDigitalBundleCase): CheckedBundle {
    const documents             = given.documents.map(ref => qiDigitalDocument(ref));
    const xmlDocuments          = (given.xmlDocuments ?? []).map(ref => qiDigitalText(ref));
    const requiredBodyIds       = qiDigitalBodyIds(documents);
    const requiredLaboratoryIds = qiDigitalLaboratoryIds(documents, xmlDocuments);
    const policy                = bundlePolicyOf(given.policy);
    const common                = {
        documents,
        ...(xmlDocuments.length === 0 ? {} : { xmlDocuments }),
        at: given.at,
        ...(given.chargingStationOperatorId === undefined ? {} : { chargingStationOperatorId: given.chargingStationOperatorId }),
        ...(given.chargingStationId         === undefined ? {} : { chargingStationId:         given.chargingStationId }),
        ...(given.evseId                    === undefined ? {} : { evseId:                    given.evseId }),
        ...(given.meterSource               === undefined ? {} : { meterSource:               given.meterSource }),
        ...(given.meterId                   === undefined ? {} : { meterId:                   given.meterId }),
        ...(policy                          === undefined ? {} : { policy }),
    };

    if (given.network !== undefined)
        return { bundle: verifyQIDigitalBundle({ ...common, network: RoamingNetwork.parse(patched(given.network)) }), requiredBodyIds, requiredLaboratoryIds };

    if (given.trustAnchor === undefined || given.stationProof === undefined)
        throw new Error('The QI-Digital bundle case names neither network nor trustAnchor + stationProof');

    return {
        bundle: verifyQIDigitalBundle({ ...common, trust: parseJSON(given.trustAnchor), stationProof: parseJSON(given.stationProof) }),
        requiredBodyIds,
        requiredLaboratoryIds,
    };
}

const bundleControlOutcomes = new Map<string, CachedOutcome>();

function checkBundleControlOnce(control: QIDigitalBundleCase): void {
    const key = JSON.stringify(control);
    let outcome = bundleControlOutcomes.get(key);
    if (outcome === undefined) {
        try {
            checkBundle(control);
            outcome = { ok: true };
        }
        catch (error) {
            outcome = { ok: false, error };
        }
        bundleControlOutcomes.set(key, outcome);
    }
    if (!outcome.ok)
        throw outcome.error;
}


describe('poi-qidigital.json: QI-Digital document bundles (14.10)', () => {

    for (const vector of qiDigital.bundles) {

        it.skipIf(skipReason(vector) !== undefined)(`${vector.id} (${vector.expected}): ${vector.description}`, () => {

            if (vector.expected === 'accepted') {
                const { bundle, requiredBodyIds, requiredLaboratoryIds } = checkBundle(vector);
                expect({
                    trustSource:      bundle.trustSource,
                    complianceLevel:  bundle.complianceLevel,
                    targetItemType:   bundle.targetItem?.type,
                    targetItemId:     bundle.targetItem?.id,
                    validUntil:       bundle.validUntil === undefined ? undefined : new Date(bundle.validUntil).toISOString(),
                    documentIds:      bundle.documents.map(doc => doc.id),
                    requiredBodyIds,
                    requiredLaboratoryIds,
                }).toEqual(vector.result);
                return;
            }

            if (vector.control === undefined)
                throw new Error(`The bundle refusal ${vector.id} names no control`);

            checkBundleControlOnce(vector.control);

            if (deviates(vector)) {
                checkBundle(vector);
                return;
            }

            expectRefusal(() => { checkBundle(vector); }, vector);

        });

    }

});
