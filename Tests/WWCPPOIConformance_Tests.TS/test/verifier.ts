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

import { readFileSync } from 'node:fs';

import { ChargingStationProof, CustomerConsentReceipt, historicalOperatorContext, HistoricalTrustContext, initialTrustEpoch, isArray, isObject, KeyStatement,
         parseCustomerConsentPolicy, parseJSON, parseTrustedWitnesses, parseWitnessPublicationPolicy, pricePublicationOfferHashes, PricePublicationReceipt,
         PriceStatement, TrustAnchor, TrustContext, TrustTransition, trustPolicyId, trustStatementDigest, verifyChargingDocumentKeys, verifyChargingStation,
         verifyCustomerConsentReceipt, verifyHistoricalMeterEvidence, verifyMeterKey, assessSessionPriceEvidence, VerifiedTrustTransition,
         type CustomerConsentPolicy, type HistoricalMeterPolicy, type JSONObject, type JSONValue, type MeasurementKeySource, type WitnessPublicationPolicy } from '../../../libs/WWCP_POI.TS/src/index.ts';

import { assertDiagnosis, assertLoaded, type Applicability } from './vectors.ts';


// ---- poi-verifier.json: the verifier extensions of WWCP_POI.TS 0.2.0, of the fixtures of ChargyWebApp ---------------

/**
 * A document of the fixtures: a file of the run and a JSON pointer (RFC 6901) into it, "" for the whole file. Where the
 * pointer goes on into a string, the string is a JSON document of its own (a fixture keeps signed decimals so). A file of
 * the documents the generator makes is named with their directory, `documents` (e.g. "chargy", test-vectors/chargy).
 */
export interface ChargyRef { readonly documents?: string, readonly file: string, readonly pointer: string }

/** The local trust a verification starts from: every identity key of the trust anchor, at a time. */
export interface TrustCase {
    /** The QR code of the trust anchor. */
    readonly anchor:        ChargyRef;
    /** The key statement of the roaming network operator. */
    readonly keyStatement:  ChargyRef;
    readonly at:            string;
    /** A context of now, or a historical one of a key statement saved before (HistoricalTrustContext). */
    readonly context:       'current' | 'historical';
    /** The clock of the operation a historical context bounds to 60 s from `at`: `at` where not given. */
    readonly clock?:        string;
}

export interface VerifierRequest {
    readonly evseId?:                   string;
    readonly meterSerialNumber?:        string;
    readonly meterId?:                  string;
    readonly keyId?:                    string;
    readonly keyFormat?:                'spki-der' | 'cose-key';
    readonly meterSource?:              MeasurementKeySource;
    readonly signatureMethod?:          string;
    readonly trustedCertificates?:      readonly string[];
    readonly requireCertificateChain?:  boolean;
    readonly acceptedCertificateAlgorithms?: readonly string[];
    readonly measurementTimes?:         readonly string[];
    readonly chargingStarted?:          string;
    readonly startDocumentSHA256?:      string;
    readonly chargingMode?:             string;
    readonly providerId?:               string;
    readonly operatorId?:               string;
    /** The thumbprints of further keys that can not be the key of a customer. */
    readonly excludedKeyMaterial?:      readonly string[];
    readonly at?:                       string;
}

export interface VerifierPolicy {
    readonly witnesses?:          ChargyRef;
    readonly requiredWitnesses?:  number;
    readonly requirePublication?: boolean;
    /** The keys the verifier was told are compromised, since when each. */
    readonly revocations?:        readonly { readonly keyId: string; readonly invalidFrom: string }[];
    readonly publicationPolicy?:  ChargyRef;
    readonly consentPolicy?:      ChargyRef;
}

export interface VerifierCase {
    readonly trust?:           TrustCase;
    readonly proof?:           ChargyRef;
    readonly evidence?:        ChargyRef;
    readonly request?:         VerifierRequest;
    readonly policy?:          VerifierPolicy;
    readonly operator?:        ChargyRef;
    readonly transition?:      ChargyRef;
    readonly acceptedAt?:      string;
    readonly sequence?:        number;
    /** Of a trust transition from sequence 1 on: the digest of the one before it. */
    readonly previous?:        string;
    readonly trustAnchor?:     ChargyRef;
    readonly keyStatement?:    ChargyRef;
    readonly priceStatement?:  ChargyRef;
    readonly tariff?:          ChargyRef;
    readonly offer?:           ChargyRef;
    readonly provider?:        ChargyRef;
    readonly receipt?:         ChargyRef;
    /** What the diagnostics of a price judged name, as both implementations word it, or each. */
    readonly diagnosis?:       string;
    readonly diagnoses?:       Readonly<Record<string, string>>;
}

export interface VerifierVector extends Applicability, VerifierCase {
    readonly id:           string;
    readonly kind:         'meterKey' | 'meterKeyValidity' | 'historicalMeterEvidence' | 'sessionPrice' | 'trustTransition' | 'chargingDocumentKeys' | 'trustPolicyId' | 'keyStatementDigest' | 'offerHashes'
                         | 'publicationReceipt' | 'customerConsentReceipt' | 'customerConsentVerification';
    readonly basis:        string;
    readonly description:  string;
    readonly expected:     'accepted' | 'refused';
    /** Of an accepted vector: what both implementations give, normalized (see results()). */
    readonly result?:      JSONObject;
    /** Of a refusal: the same check, of what the vector is about given otherwise, taken. */
    readonly control?:     VerifierCase;
    /** What the refusal names, as both implementations word it. */
    readonly reason?:      string;
}


export const verifier = JSON.parse(readFileSync(new URL('../../../test-vectors/poi-verifier.json', import.meta.url), 'utf8')) as { run: string, vectors: VerifierVector[] };

assertLoaded('poi-verifier.json', 'vectors', verifier.vectors, 350);

const RUN = new URL(`../../../test-vectors/${verifier.run}/`, import.meta.url);

const parsedFiles = new Map<string, JSONValue>();

/** A document of the fixtures, read once as POI reads JSON; a pointer into a string reads the string as JSON. */
export function chargyDocument(ref: ChargyRef): JSONValue {

    const where = ref.documents === undefined ? RUN : new URL(`../../../test-vectors/${ref.documents}/`, import.meta.url);
    const key   = `${where.href}${ref.file}`;

    let value = parsedFiles.get(key);
    if (value === undefined) {
        value = parseJSON(readFileSync(new URL(ref.file, where), 'utf8'));
        parsedFiles.set(key, value);
    }

    for (const token of ref.pointer === '' ? [] : ref.pointer.slice(1).split('/').map(item => item.replaceAll('~1', '/').replaceAll('~0', '~'))) {
        if (typeof value === 'string')
            value = parseJSON(value);
        const next: JSONValue | undefined = isArray(value) ? value[Number(token)] : isObject(value) ? value[token] : undefined;
        if (next === undefined)
            throw new Error(`${ref.file}: the pointer '${ref.pointer}' names nothing`);
        value = next;
    }
    return typeof value === 'string' && value.startsWith('{') ? parseJSON(value) : value;

}

const text  = (ref: ChargyRef): string     => { const value = chargyDocument(ref); if (typeof value !== 'string') throw new Error(`${ref.file}#${ref.pointer} is no text`); return value; };
const time  = (iso: string | undefined): number => { if (iso === undefined) throw new Error('The vector names no time'); return Date.parse(iso); };
const given = <T>(value: T | undefined, what: string): T => { if (value === undefined) throw new Error(`The vector names no ${what}`); return value; };

/** The local trust of a case: every identity key of its trust anchor trusted. */
function trustOf(trust: TrustCase | undefined): TrustContext | HistoricalTrustContext {
    const { anchor, keyStatement, at, context, clock } = given(trust, 'trust');
    const trustAnchor  = TrustAnchor.parse(text(anchor));
    const statement    = KeyStatement.parse(chargyDocument(keyStatement));
    return context === 'historical'
               ? HistoricalTrustContext.create(trustAnchor, statement, { trustedIdentityKeyIds: trustAnchor.keys, now: time(at), clock: () => time(clock ?? at) })
               : TrustContext.create(trustAnchor, statement, { trustedIdentityKeyIds: trustAnchor.keys, at: time(at) });
}

const policyOf = (policy: VerifierPolicy | undefined): HistoricalMeterPolicy & { readonly publicationPolicy?: WitnessPublicationPolicy; readonly consentPolicy?: CustomerConsentPolicy } => ({
    ...(policy?.witnesses          === undefined ? {} : { witnesses: parseTrustedWitnesses(chargyDocument(policy.witnesses)) }),
    ...(policy?.requiredWitnesses  === undefined ? {} : { requiredWitnesses: policy.requiredWitnesses }),
    ...(policy?.requirePublication === undefined ? {} : { requirePublication: policy.requirePublication }),
    ...(policy?.revocations        === undefined ? {} : { revocations: policy.revocations.map(item => ({ keyId: item.keyId, invalidFrom: time(item.invalidFrom) })) }),
    ...(policy?.publicationPolicy  === undefined ? {} : { publicationPolicy: parseWitnessPublicationPolicy(chargyDocument(policy.publicationPolicy)) }),
    ...(policy?.consentPolicy      === undefined ? {} : { consentPolicy: parseCustomerConsentPolicy(chargyDocument(policy.consentPolicy)) }),
});

/**
 * Check a case as the vector says, with the API of WWCP_POI.TS, and give what both implementations give of it,
 * normalized: identifications, the words of the verdicts, counts, times in ISO 8601. A refusal throws.
 */
export function results(kind: VerifierVector['kind'], check: VerifierCase): JSONObject {

    const request = check.request ?? {};

    switch (kind) {

        case 'meterKey':
        case 'meterKeyValidity': {
            const current = trustOf(check.trust);
            if (!(current instanceof TrustContext))
                throw new Error('A meter key is bound with a current trust context');
            const binding = verifyMeterKey(current, chargyDocument(given(check.proof, 'proof')), {
                evseId: given(request.evseId, 'EVSE'),
                meterSerialNumber: given(request.meterSerialNumber, 'serial number'),
                keyFormat: given(request.keyFormat, 'key format'),
                ...(request.meterId                 === undefined ? {} : { meterId: request.meterId }),
                ...(request.keyId                   === undefined ? {} : { keyId: request.keyId }),
                ...(request.meterSource             === undefined ? {} : { meterSource: request.meterSource }),
                ...(request.signatureMethod         === undefined ? {} : { signatureMethod: request.signatureMethod }),
                ...(request.trustedCertificates     === undefined ? {} : { trustedCertificates: request.trustedCertificates }),
                ...(request.requireCertificateChain === undefined ? {} : { requireCertificateChain: request.requireCertificateChain }),
                ...(request.acceptedCertificateAlgorithms === undefined ? {} : { acceptedCertificateAlgorithms: request.acceptedCertificateAlgorithms }),
            });
            // The validity of the certificates of the key, the anchor issuing the chain within it (14.1).
            if (kind === 'meterKeyValidity')
                return {
                    certificateTrust:     binding.certificateTrust,
                    certificateNotBefore: binding.key.certificateNotBefore === undefined ? null : new Date(binding.key.certificateNotBefore).toISOString(),
                    certificateNotAfter:  binding.key.certificateNotAfter  === undefined ? null : new Date(binding.key.certificateNotAfter).toISOString(),
                };
            return {
                evseId:            binding.evseId,
                chargingStationId: binding.chargingStationId,
                meterSource:       binding.meterSource,
                meterId:           binding.meterId,
                meterSerialNumber: binding.meterSerialNumber,
                signatureMethods:  [ ...binding.signatureMethods ],
                signatureMethod:   binding.signatureMethod ?? null,
                certificateTrust:  binding.certificateTrust,
                keyId:             binding.key.id,
                keyIdScheme:       binding.key.idScheme,
                canonicalKeyId:    binding.key.canonicalId,
                algorithm:         binding.key.algorithm,
                encodings:         [ ...binding.key.encodings ],
                association:       binding.evidence.association,
            };
        }

        case 'historicalMeterEvidence': {
            const result = verifyHistoricalMeterEvidence(trustOf(check.trust), chargyDocument(given(check.evidence, 'evidence')), {
                evseId: given(request.evseId, 'EVSE'),
                meterSerialNumber: given(request.meterSerialNumber, 'serial number'),
                measurementTimes: given(request.measurementTimes, 'measurement times').map(item => time(item)),
                keyFormat: given(request.keyFormat, 'key format'),
                ...(request.meterId                 === undefined ? {} : { meterId: request.meterId }),
                ...(request.keyId                   === undefined ? {} : { keyId: request.keyId }),
                ...(request.meterSource             === undefined ? {} : { meterSource: request.meterSource }),
                ...(request.signatureMethod         === undefined ? {} : { signatureMethod: request.signatureMethod }),
                ...(request.trustedCertificates     === undefined ? {} : { trustedCertificates: request.trustedCertificates }),
                ...(request.requireCertificateChain === undefined ? {} : { requireCertificateChain: request.requireCertificateChain }),
                ...(request.acceptedCertificateAlgorithms === undefined ? {} : { acceptedCertificateAlgorithms: request.acceptedCertificateAlgorithms }),
            }, policyOf(check.policy));
            return { bindings:      result.bindings.map(binding => ({ meterId: binding.meterId, keyId: binding.key.id, association: binding.evidence.association })),
                     publications:  result.versions.map(version => version.publication),
                     independentTime: result.independentTime };
        }

        case 'sessionPrice': {
            // The report, as WWCP_POI3 gives it: assessSessionPriceEvidence, which does not refuse a publication required
            // and not given, but names it in its diagnostics (P11).
            const result = assessSessionPriceEvidence(trustOf(check.trust), chargyDocument(given(check.evidence, 'evidence')), {
                               evseId: given(request.evseId, 'EVSE'), meterSerialNumber: given(request.meterSerialNumber, 'serial number'),
                               chargingStarted: time(request.chargingStarted), startDocumentSHA256: given(request.startDocumentSHA256, 'start document') },
                               policyOf(check.policy));
            assertDiagnosis(check, result.diagnostics);
            return { signatures: result.signatures, agreement: result.agreement, applicability: result.applicability, publication: result.publication,
                     publicationBeforeStart: result.publicationBeforeStart, customerConsent: result.customerConsent, witnessedBy: [ ...result.witnessedBy ],
                     selected: result.selected === undefined ? null : { digest: result.selected.digest, algorithm: String(result.selected.statement['algorithm']),
                                                                         energyPerKWh: result.selected.rates?.energyPerKWh ?? null },
                     organizations: result.publicationWitnesses === undefined ? null : [ ...result.publicationWitnesses.organizations ],
                     requiredPublicationIncomplete: result.diagnostics.includes('Required price publication evidence is incomplete') };
        }

        case 'trustTransition': {
            const basis = trustOf(check.trust);
            if (!(basis instanceof TrustContext))
                throw new Error('A trust transition continues a current trust context');
            const verified = VerifiedTrustTransition.verify(basis, chargyDocument(given(check.operator, 'operator')), TrustTransition.parse(chargyDocument(given(check.transition, 'transition'))),
                                                            { acceptedAt: time(check.acceptedAt), epoch: initialTrustEpoch(), sequence: given(check.sequence, 'sequence'), previous: check.previous });
            return { requiredConsensus: verified.context.requiredConsensus, signedByOld: verified.signedBy.old.length, signedByNext: verified.signedBy.next.length,
                     policyId: trustPolicyId(verified.context.anchor), epoch: verified.epoch.number };
        }

        case 'chargingDocumentKeys': {
            const keys = verifyChargingDocumentKeys(trustOf(check.trust), chargyDocument(given(check.proof, 'proof')),
                                                    { evseId: given(request.evseId, 'EVSE'), operatorId: given(request.operatorId, 'operator'), at: time(request.at) });
            return { chargingStationId: keys.chargingStationId, keys: keys.keys.map(key => ({ id: key.id, algorithm: key.algorithm })) };
        }

        case 'trustPolicyId':
            return { policyId: trustPolicyId(TrustAnchor.parse(text(given(check.trustAnchor, 'trust anchor')))) };

        case 'keyStatementDigest':
            return { digest: trustStatementDigest(KeyStatement.parse(chargyDocument(given(check.keyStatement, 'key statement')))) };

        case 'offerHashes': {
            const tariff = chargyDocument(given(check.tariff, 'tariff'));
            if (!isObject(tariff))
                throw new Error('The tariff is no object');
            const hashes = pricePublicationOfferHashes(PriceStatement.parse(chargyDocument(given(check.priceStatement, 'price statement'))), tariff);
            return { priceStatementSHA256: hashes.priceStatementSHA256, tariffSHA256: hashes.tariffSHA256 };
        }

        case 'publicationReceipt':
            return { digest: PricePublicationReceipt.parse(chargyDocument(given(check.receipt, 'receipt'))).digest() };

        case 'customerConsentReceipt': {
            const r = CustomerConsentReceipt.parse(chargyDocument(given(check.receipt, 'receipt')));
            return { digest: r.digest(), ephemeralKeyId: r.consent.ephemeralKey.id, role: r.role, signer: r.signer };
        }

        case 'customerConsentVerification': {
            const current         = trustOf(check.trust);
            const rawProof        = chargyDocument(given(check.proof, 'proof'));
            const parsedProof     = ChargingStationProof.parse(rawProof);
            const chargingStarted = time(request.chargingStarted);
            const evseId          = given(request.evseId, 'EVSE');
            const opContext       = historicalOperatorContext(current, parsedProof.roamingNetwork['operator'] ?? null, chargingStarted);
            const station         = verifyChargingStation(opContext, rawProof, { evseId });
            const pol             = policyOf(check.policy);
            const obj             = (ref: ChargyRef | undefined, label: string): JSONObject | undefined => {
                if (ref === undefined) return undefined;
                const d = chargyDocument(ref);
                if (!isObject(d)) throw new Error(`${label} is no JSON object`);
                return d;
            };
            const tariff         = obj(check.tariff,         'tariff');
            const priceStatement = obj(check.priceStatement, 'priceStatement');
            const offer          = obj(check.offer,          'offer');
            const provider       = obj(check.provider,       'provider');
            const verified       = verifyCustomerConsentReceipt(chargyDocument(given(check.receipt, 'receipt')), station, {
                evseId,
                chargingStarted,
                now: current.evaluatedAt,
                ...(request.chargingMode  === undefined ? {} : { chargingMode: request.chargingMode }),
                ...(tariff                === undefined ? {} : { tariff }),
                ...(priceStatement        === undefined ? {} : { statement: priceStatement }),
                ...(offer                 === undefined ? {} : { offer }),
                ...(request.providerId    === undefined ? {} : { providerId: request.providerId }),
                ...(provider              === undefined ? {} : { provider }),
                ...(request.excludedKeyMaterial === undefined ? {} : { excludedKeyMaterial: request.excludedKeyMaterial }),
                ...(pol.revocations       === undefined ? {} : { revocations: pol.revocations }),
                ...(pol.consentPolicy     === undefined ? {} : { policy: pol.consentPolicy }),
            });
            assertDiagnosis(check, [ verified.detail ]);
            return {
                status:                 verified.status,
                customerIdentity:       verified.customerIdentity,
                driverOrigin:           verified.driverOrigin,
                role:                   verified.role                   ?? null,
                signer:                 verified.signer                 ?? null,
                ephemeralKeyThumbprint: verified.ephemeralKeyThumbprint ?? null,
                receiptDigest:          verified.receiptDigest          ?? null,
            };
        }

        default:
            throw new Error(`A verifier vector of the kind '${String(kind)}' is not known to this harness: the vector files are newer than the harness!`);

    }

}
