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

import { appendFileSync, readFileSync } from 'node:fs';

import { expect } from 'vitest';

import { clone, isArray, isObject, parseJSON, type JSONObject, type JSONValue } from '../../../libs/WWCP_POI.TS/src/index.ts';


/**
 * The name this harness (and its implementation under test) is known by within the vector files
 * ("knownDeviations", "notApplicable").
 */
export const IMPLEMENTATION_NAME = 'wwcp-poi.ts';

/**
 * The optional capabilities WWCP_POI.TS provides ("requires" of vectors). It verifies, it does not sign: vectors that
 * ask an implementation to produce a signature are the C# implementation's. Long-term checkpoint evidence chains and
 * trusted archive segments (P9 and P10 of its parity decisions 0.8.0) it verifies, as WWCP_POI3 does since `aa474ac`.
 */
export const CAPABILITIES: ReadonlySet<string> = new Set([
    'evidenceChain',
    'trustedArchive',
    'ptbCalibrationCertificate',
]);

/**
 * Every capability name the vector format knows. A vector requiring anything else means the vector files are newer
 * than this harness: fail, never skip silently.
 */
export const KNOWN_CAPABILITIES: ReadonlySet<string> = new Set([
    'signing',
    'evidenceChain',
    'trustedArchive',
    'ptbCalibrationCertificate',
]);


const VECTORS = new URL('../../../test-vectors/', import.meta.url);

function load<T>(fileName: string): T {
    return JSON.parse(readFileSync(new URL(fileName, VECTORS), 'utf8')) as T;
}

/** Guard against empty or truncated vector files (mirrors the C# harness's VectorsAreLoaded tests). */
export function assertLoaded(fileName: string, listName: string, list: readonly unknown[] | undefined, minCount: number): void {
    if (!Array.isArray(list) || list.length < minCount)
        throw new Error(`${fileName}: expected at least ${minCount} entries in '${listName}', found ${list?.length ?? 0}`);
}


// ---- What every vector may say about who it applies to ---------------------------------------------------------------

export interface Applicability {
    readonly knownDeviations?:  readonly string[];
    readonly notApplicable?:    readonly string[];
    readonly requires?:         readonly string[];
}

/** Whether this implementation is known to deviate from the vector: it is then held to its deviation, not the vector. */
export const deviates = (vector: Applicability): boolean =>
    vector.knownDeviations?.includes(IMPLEMENTATION_NAME) ?? false;

/** What this implementation refuses the vector for: its reason of its own, or the one both share. */
export function reasonOf(vector: { readonly reason?: string | undefined, readonly reasons?: Readonly<Record<string, string>> | undefined }): string | undefined {
    return vector.reasons?.[IMPLEMENTATION_NAME] ?? vector.reason;
}

/**
 * A refusal names its reason, and the implementation gives it, as written (case and all): the one of its `reasons`
 * where the implementations word it otherwise, else the `reason` both give. With the environment variable
 * POI_REASON_DUMP naming a file, every error is written there as a JSON line, to compare what both implementations say.
 */
export function expectRefusal(run: () => unknown, vector: { readonly id: string, readonly reason?: string | undefined, readonly reasons?: Readonly<Record<string, string>> | undefined }): void {

    let message: string | undefined;
    try {
        run();
    }
    catch (error) {
        message = error instanceof Error ? error.message : String(error);
    }

    const reason = reasonOf(vector);

    const dump = process.env['POI_REASON_DUMP'];
    if (dump !== undefined && dump !== '')
        appendFileSync(dump, JSON.stringify({ implementation: IMPLEMENTATION_NAME, id: vector.id, reason: reason ?? null, error: message ?? null }) + '\n');

    expect(reason, `${vector.id}: a refusal names its reason`).toBeTypeOf('string');
    expect(reason, `${vector.id}: a refusal names its reason`).not.toBe('');
    expect(message, `${vector.id}: taken instead of refused`).toBeDefined();
    expect(message, `${vector.id}: refused, but not for what it is about`).toContain(reason);

}

/**
 * What fails is not always refused: a price is judged, and the diagnostics say why. Where a vector names what they say,
 * its `diagnosis` or that of its `diagnoses` of this implementation, one of them says it, as written - so that a verdict
 * is the one of what the vector is about. Of a known deviation nothing is asked: it is pinned by its verdict.
 */
export function assertDiagnosis(vector: Applicability & { readonly diagnosis?: string | undefined, readonly diagnoses?: Readonly<Record<string, string>> | undefined }, diagnostics: readonly string[]): void {
    const diagnosis = vector.diagnoses?.[IMPLEMENTATION_NAME] ?? vector.diagnosis;
    if (diagnosis !== undefined && !deviates(vector) && !diagnostics.some(diagnostic => diagnostic.includes(diagnosis)))
        throw new Error(`judged, but not for what it is about, '${diagnosis}': '${diagnostics.join("', '")}'`);
}

/** Why this harness skips a vector, or undefined when it runs it. */
export function skipReason(vector: Applicability): string | undefined {

    for (const capability of vector.requires ?? [])
        if (!KNOWN_CAPABILITIES.has(capability))
            throw new Error(`The vector requires the capability '${capability}' this harness does not know: the vector files are newer than the harness!`);

    const missing = (vector.requires ?? []).filter(capability => !CAPABILITIES.has(capability));

    if (missing.length > 0)
        return `requires ${missing.join(', ')}, which ${IMPLEMENTATION_NAME} does not provide`;

    if (vector.notApplicable?.includes(IMPLEMENTATION_NAME))
        return `not applicable to ${IMPLEMENTATION_NAME}`;

    return undefined;

}


// ---- poi-canonical-json.json -------------------------------------------------------------------------------------

export interface CanonicalVector extends Applicability {
    readonly id:           string;
    readonly description:  string;
    readonly input:        string;
    readonly expected:     { readonly canonical: string, readonly cborHex?: string };
}

export interface InvalidJSONVector extends Applicability {
    readonly id:             string;
    readonly description:    string;
    readonly input:          string;
    readonly expectedError:  string;
    readonly reason?:        string;
    readonly reasons?:       Readonly<Record<string, string>>;
}

export interface InvalidUTF8Vector extends Applicability {
    readonly id:             string;
    readonly description:    string;
    readonly inputHex:       string;
    readonly expectedError:  string;
    readonly reason?:        string;
    readonly reasons?:       Readonly<Record<string, string>>;
}

export const canonical = load<{ vectors: CanonicalVector[], invalidInputs: InvalidJSONVector[], invalidUTF8Inputs: InvalidUTF8Vector[] }>('poi-canonical-json.json');


// ---- poi-encodings.json -------------------------------------------------------------------------------------------

export interface EncodingVector       extends Applicability { readonly id: string, readonly description: string, readonly text: string, readonly hex: string }
export interface InvalidEncodingVector extends Applicability { readonly id: string, readonly description: string, readonly text: string }

export const encodings = load<{ base64: EncodingVector[], base64Invalid: InvalidEncodingVector[], base45: EncodingVector[], base45Invalid: InvalidEncodingVector[] }>('poi-encodings.json');


// ---- poi-specification.json -----------------------------------------------------------------------------------------

export interface PublicKeyOf { readonly coseKey: string, readonly keyId: string, readonly rawPublicKey: string }

export interface SpecificationVectors {
    readonly contents:           ReadonlyArray<Applicability & { id: string, description: string, content: string, eTags: string[] }>;
    readonly skeletons:          ReadonlyArray<Applicability & { id: string, description: string, skeleton: string, hashAlgorithm: string, digest: string }>;
    readonly commits:            ReadonlyArray<Applicability & { id: string, description: string, commit: JSONValue, content: string, hashAlgorithm: string, commitId: string }>;
    readonly keys:               ReadonlyArray<Applicability & { id: string, description: string, coseKey: string, keyId: string, algorithm: string, rawPublicKey: string }>;
    readonly signatures:         ReadonlyArray<Applicability & PublicKeyOf & { id: string, description: string, algorithm: string, privateSeed: string, input: string, value: string }>;
    readonly invalidSignatures:  ReadonlyArray<Applicability & PublicKeyOf & { id: string, description: string, algorithm: string, input: string, value: string }>;
    readonly priceStatements:    ReadonlyArray<Applicability & { id: string, description: string, statement: string, digest: string }>;
    readonly trustAnchors:       ReadonlyArray<Applicability & { id: string, description: string, json: string, qrCode: string, roamingNetworkId: string, urls: string[], keys: string[], minConsensus: number }>;
}

export const specification = load<SpecificationVectors>('poi-specification.json');


// ---- poi-trust.json ---------------------------------------------------------------------------------------------

export interface TrustVector extends Applicability {
    readonly id:           string;
    readonly description:  string;
    readonly basis:        string;
    readonly expected:     'accepted' | 'refused';
    /** JSON text of the trust anchor and the proof, read as POI reads JSON. */
    readonly trustAnchor:  string;
    readonly proof:        string;
    readonly at:           string;
    readonly evseId:       string;
    readonly root:         string;
    readonly reason?:      string;
}

/** Key statements of an operator one after the other, against the identity keys trusted per holder (8.6, Succession). */
export interface KeyStatementChainVector extends Applicability {
    readonly id:                  string;
    readonly description:         string;
    readonly basis:               string;
    readonly expected:            'accepted' | 'refused';
    /** What both implementations say of a chain refused. */
    readonly reason?:             string;
    /** JSON text of `{ "keyStatements": [ ... ] }`, the oldest first, read as POI reads JSON. */
    readonly keyStatements:       string;
    readonly trustedHolders:      string[][];
    readonly minConsensus?:       number;
    readonly at:                  string;
    /** JSON texts of other identity keys the verifier was given. */
    readonly otherIdentityKeys?:  string[];
    /** The holder of every identity key of the last statement, by its `@id`. */
    readonly holderOf?:           Record<string, string>;
}

export interface OfferProofResult {
    readonly timeZone?:                   string;
    readonly regularTariffIds:            string[];
    readonly providerPresent:             boolean;
    readonly operatorCoveringOfferIds:    string[];
    readonly operatorApplicableOfferIds:  string[];
    readonly providerCoveringOfferIds:    string[];
    readonly providerApplicableOfferId?:  string;
    readonly applicableOfferIds:          string[];
}

export interface OfferProofVector extends Applicability {
    readonly id:                    string;
    readonly description:           string;
    readonly basis:                 string;
    readonly expected:              'accepted' | 'refused';
    readonly reason?:               string;
    readonly reasons?:              Readonly<Record<string, string>>;
    readonly trustAnchor:           string;
    readonly proof:                 string;
    readonly control?:              string;
    /** What the control is asked for, where it is not the same. */
    readonly controlQuery?:         { readonly evseId: string, readonly eMobilityProviderId?: string };
    readonly at:                    string;
    readonly evseId:                string;
    readonly eMobilityProviderId?:  string;
    readonly root:                  string;
    readonly result?:               OfferProofResult;
}

/**
 * A trust anchor by itself (8.6), its JSON text or what is scanned, the text of its QR code or its URL: taken, with its
 * canonical JSON and its QR code, or refused as it is read, next to its control.
 */
export interface TrustAnchorVector extends Applicability {
    readonly id:           string;
    readonly description:  string;
    readonly basis:        string;
    readonly expected:     'accepted' | 'refused';
    readonly form:         'json' | 'text';
    readonly trustAnchor:  string;
    readonly json?:        string;
    readonly qrCode?:      string;
    readonly control?:     string;
    readonly reason?:      string;
    readonly reasons?:     Readonly<Record<string, string>>;
}

export const trust = load<{ stationProofs: TrustVector[], keyStatementChains: KeyStatementChainVector[], offerProofs: OfferProofVector[], trustAnchors: TrustAnchorVector[] }>('poi-trust.json');


// ---- poi-history.json -------------------------------------------------------------------------------------------

/** A document of the frozen run: a file and a JSON pointer (RFC 6901) into it, "" for the whole file. */
export interface DocumentRef { readonly file: string, readonly pointer: string }

export interface HistoryVectors {
    readonly run:               string;
    readonly at:                string;
    readonly versions:          ReadonlyArray<Applicability & DocumentRef & { id: string, roamingNetworkId: string, commitId?: string, epoch?: number, revision?: number, eTags: string[] }>;
    readonly commits:           ReadonlyArray<Applicability & DocumentRef & { id: string, commitId: string, roamingNetworkId: string, epoch: number, revision: number, hashAlgorithm: string, eTags: string[] }>;
    readonly checkpoints:       ReadonlyArray<Applicability & DocumentRef & { id: string, checkpointId: string, roamingNetworkId: string, epoch: number, sequence: number, revision: number, commitId: string, final: boolean }>;
    readonly checkpointProofs:  ReadonlyArray<Applicability & DocumentRef & { id: string, checkpoint: DocumentRef, checkpointId: string, commitId: string, revision: number, index: number, size: number }>;
    readonly priceStatements:   ReadonlyArray<Applicability & DocumentRef & { id: string, roamingNetworkId: string, entityType: string, entityId: string, sequence: number, algorithm: string, keyId: string, digest: string, previous?: string }>;
    readonly trustAnchors:      ReadonlyArray<Applicability & { id: string, file: string, roamingNetworkId: string, urls: string[], keys: string[], minConsensus: number, json: string }>;
    readonly stationProofs:     ReadonlyArray<Applicability & DocumentRef & { id: string, trustAnchor: string, at: string, commitId: string, revision: number, hashAlgorithm: string, root: string, chargingStations: Array<{ chargingStationId: string | null, evseIds: string[] }>, expected: 'accepted' }>;
    readonly keyStatementChains: ReadonlyArray<Applicability & DocumentRef & { id: string, description: string, basis: string, expected: 'accepted' | 'refused', reason?: string, trustAnchor: string, at: string, holderOf?: Record<string, string> }>;
    readonly replays:           ReadonlyArray<Applicability & { id: string, description: string, commitAndCheckpointSignatures: 'unchecked', steps: ReplayStep[] }>;
}

/** A step of a replay: its document a file of the frozen run (poi-history.json), or one of its history (poi-histories.json). */
export type ReplayStep =
    | { op: 'fromSnapshot',    file?: string, document?: string }
    | { op: 'append',          file?: string, document?: string }
    | { op: 'takeCheckpoint',  file?: string, document?: string, priceStatements?: string, statusStatements?: string }
    | { op: 'startNextEpoch',  genesisCommitId: string }
    | { op: 'expectHead',      epoch: number, revision: number, commitId: string, eTags?: string[] };

/** A step of a replay that takes a document. */
export type DocumentStep = Extract<ReplayStep, { file?: string }>;

export const history = load<HistoryVectors>('poi-history.json');


// ---- poi-refusals.json ------------------------------------------------------------------------------------------

export interface PatchOperation { readonly op: 'add' | 'replace' | 'remove', readonly path: string, readonly value?: unknown }

export interface RefusalVector extends Applicability {
    readonly id:           string;
    readonly kind:         'commit' | 'checkpoint' | 'version' | 'checkpointProof' | 'stationProof' | 'priceStatement' | 'entityPriceStatement' | 'checkpointPriceStatements' | 'trustAnchor';
    readonly basis:        string;
    readonly description:  string;
    readonly expected:     'refused';
    readonly document?:    DocumentRef & { patch: PatchOperation[] };
    readonly checkpoint?:  DocumentRef;
    readonly trustAnchor?: string;
    readonly at?:          string;
    readonly evseId?:      string;
    readonly keysFrom?:    DocumentRef;
    /** Of an entityPriceStatement: the proof of the station of the entity (a client), the snapshot of its version (a server). */
    readonly stationProof?: DocumentRef;
    readonly snapshot?:    DocumentRef;
    /** Of a checkpointPriceStatements: the statements the checkpoint names, patched as the checkpoint is. */
    readonly priceStatements?: DocumentRef & { patch: PatchOperation[] };
    readonly text?:        string;
    /** What the refusal names, as both implementations word it. */
    readonly reason?:      string;
}

export const refusals = load<{ run: string, vectors: RefusalVector[] }>('poi-refusals.json');


// ---- poi-histories.json -----------------------------------------------------------------------------------------

/** A history the generator made and signed: its documents, JSON text by name. */
export interface GeneratedHistory {
    readonly id:           string;
    readonly description:  string;
    readonly documents:    Readonly<Record<string, string>>;
}

export interface HistoryReplayVector extends Applicability {
    readonly id:           string;
    readonly description:  string;
    readonly basis:        string;
    readonly history:      string;
    readonly commitAndCheckpointSignatures: 'unchecked';
    readonly expected:     'accepted' | 'refused';
    /** Every one taken; of a refused replay every one but the last, which is refused. */
    readonly steps:        ReplayStep[];
    /** The roles every commit appended must be signed in, by a key the version it leads to lets sign in it (S24). */
    readonly requiredSignatureRoles?: readonly string[];
    /**
     * Of a refused replay: the document taken in place of the last one, refused but for what the replay is about; or
     * the fields of the last step it gives otherwise, e.g. a checkpoint and the price statements it names (12.3).
     */
    readonly control?:     string | { readonly document?: string, readonly priceStatements?: string, readonly statusStatements?: string };
    /** What the refusal names, as both implementations word it. */
    readonly reason?:      string;
}

/** What a history is started from: a snapshot of a history of poi-histories.json, a trust anchor, a time. */
export interface AnchoredSnapshotCase {
    /** The name of the snapshot among the documents of the history. */
    readonly document:     string;
    /** JSON text of the trust anchor, read as POI reads JSON. */
    readonly trustAnchor:  string;
    readonly at:           string;
}

export interface AnchoredSnapshotVector extends Applicability, AnchoredSnapshotCase {
    readonly id:           string;
    readonly description:  string;
    readonly basis:        string;
    readonly history:      string;
    /** A snapshot of the head, with the attestations of its head, or of a checkpoint (10.5). */
    readonly snapshot:     'head' | 'checkpoint';
    readonly commitAndCheckpointSignatures: 'unchecked';
    readonly expected:     'accepted' | 'refused';
    /** Of a refusal: the snapshot, the trust anchor and the time, what the vector is about given otherwise, taken. */
    readonly control?:     AnchoredSnapshotCase;
    /** What the refusal names, as both implementations word it. */
    readonly reason?:      string;
}

export interface HeadSelectionTipExpected {
    readonly commitId:                string;
    readonly revision:                number;
    readonly quorumAnchoredRevision:  number | null;
}

export interface HeadSelectionVector extends Applicability {
    readonly id:            string;
    readonly description:   string;
    readonly basis:         string;
    readonly history:       string;
    readonly expected:      'accepted' | 'refused';
    readonly root:          string;
    readonly commits:       readonly string[];
    readonly checkpoints?:  readonly string[];
    readonly attestations?: string;
    readonly at:            string;
    /** Of a head selection taken: the head and the tips, ranked. */
    readonly result?: {
        readonly headCommitId:                string;
        readonly headRevision:                number;
        readonly headQuorumAnchoredRevision:  number | null;
        readonly tips:                        readonly HeadSelectionTipExpected[];
    };
    /** Of one refused: what the vector is about given otherwise, taken. */
    readonly control?:      { readonly root?: string, readonly commits?: readonly string[], readonly checkpoints?: readonly string[] };
    /** What the refusal names, as both implementations word it. */
    readonly reason?:       string;
}

export const histories = load<{ histories: GeneratedHistory[], replays: HistoryReplayVector[], anchoredSnapshots: AnchoredSnapshotVector[], headSelections: HeadSelectionVector[] }>('poi-histories.json');

const historiesById     = new Map<string, GeneratedHistory>(histories.histories.map(item => [ item.id, item ]));
const parsedHistoryDocs = new Map<string, JSONValue>();

/** A document of a history of poi-histories.json, read once as POI reads JSON (callers must not mutate it). */
export function historyDocument(historyId: string, name: string | undefined): JSONValue {

    const key = `${historyId}\0${name ?? ''}`;
    let parsed = parsedHistoryDocs.get(key);

    if (parsed === undefined) {
        const text = historiesById.get(historyId)?.documents[name ?? ''];
        if (text === undefined)
            throw new Error(`The history '${historyId}' has no document '${name ?? ''}'`);
        parsed = parseJSON(text);
        parsedHistoryDocs.set(key, parsed);
    }

    return parsed;

}


// ---- poi-qidigital.json -----------------------------------------------------------------------------------------

/** A document of a QI-Digital vector: of the run with a JSON patch, or JSON text where the text of a number matters. */
export type QIDigitalDocumentRef = (DocumentRef & { readonly patch: PatchOperation[] }) | { readonly text: string };

/** An XML calibration certificate of the PTB (concepts/QIDigital.md 3.4): a file of the run as it is, or a text. */
export type QIDigitalTextRef = { readonly file: string } | { readonly text: string };

/** What a QI-Digital document is checked with: the document, and what its check takes besides it. */
export interface QIDigitalCase {
    /** A JSON-LD document, or the text of an XML calibration certificate of the PTB (ptbCalibrationCertificate). */
    readonly document:                    QIDigitalDocumentRef | QIDigitalTextRef;
    /** verify, cover: the roaming network, QA of the run, patched. */
    readonly network?:                    DocumentRef & { readonly patch: PatchOperation[] };
    /** verify: when. */
    readonly at?:                         string;
    /** certificate: the certificate of conformity the declaration is checked against. */
    readonly certificate?:                DocumentRef & { readonly patch: PatchOperation[] };
    /** cover: the EVSE whose energy meter, as the network names it at runtime, the certificate covers. */
    readonly chargingStationOperatorId?:  string;
    readonly evseId?:                     string;
}

export interface QIDigitalVector extends Applicability, QIDigitalCase {
    readonly id:           string;
    readonly description:  string;
    readonly basis:        string;
    readonly kind:         'certificateOfConformity' | 'declarationOfConformity' | 'calibrationCertificate' | 'ptbCalibrationCertificate';
    readonly check:        'verify' | 'certificate' | 'cover';
    readonly expected:     'accepted' | 'refused';
    /** Of a refusal: the same check of the documents of the run, against QA as published, taken. */
    readonly control?:     QIDigitalCase;
    /** What the refusal names, as both implementations word it. */
    readonly reason?:      string;
}

export interface QIDigitalBundlePolicyCase {
    readonly requireTypeExamination?:                  boolean;
    readonly requireQualitySystemApproval?:            boolean;
    readonly requireDeclarationOfConformity?:          boolean;
    readonly requireCalibrationCertificate?:           boolean;
    readonly requireCompleteDeclarationCertificates?:  boolean;
    readonly requirePassingCalibration?:               boolean;
    readonly requireNotDueForRecalibration?:           boolean;
    readonly requireAccreditedCalibration?:            boolean;
    readonly revokedKeyIds?:                           readonly string[];
}

export interface QIDigitalBundleResult {
    readonly trustSource:      string;
    readonly complianceLevel:  string;
    readonly targetItemType?:  string;
    readonly targetItemId?:    string;
    readonly validUntil?:      string;
    readonly documentIds:      readonly string[];
    readonly requiredBodyIds:  readonly string[];
    readonly requiredLaboratoryIds: readonly string[];
}

export interface QIDigitalBundleCase {
    readonly documents:                   readonly QIDigitalDocumentRef[];
    /** The XML calibration certificates of the PTB, checked after the JSON-LD documents. */
    readonly xmlDocuments?:               readonly QIDigitalTextRef[];
    readonly network?:                    DocumentRef & { readonly patch: PatchOperation[] };
    readonly trustAnchor?:                string;
    readonly stationProof?:               string;
    readonly at:                          string;
    readonly chargingStationOperatorId?:  string;
    readonly chargingStationId?:          string;
    readonly evseId?:                     string;
    readonly meterSource?:                'evse-meter' | 'station-meter' | 'charging-station';
    readonly meterId?:                    string;
    readonly policy?:                     QIDigitalBundlePolicyCase;
}

export interface QIDigitalBundleVector extends Applicability, QIDigitalBundleCase {
    readonly id:           string;
    readonly description:  string;
    readonly basis:        string;
    readonly expected:     'accepted' | 'refused';
    readonly result?:      QIDigitalBundleResult;
    readonly control?:     QIDigitalBundleCase;
    readonly reason?:      string;
}

export const qiDigital = load<{ run: string, at: string, vectors: QIDigitalVector[], bundles: QIDigitalBundleVector[] }>('poi-qidigital.json');

/** A document of a QI-Digital case, read as POI reads JSON. */
export const qiDigitalDocument = (ref: QIDigitalDocumentRef | QIDigitalTextRef): JSONValue =>
    'text' in ref ? parseJSON(ref.text) : 'patch' in ref ? patched(ref) : runDocument(ref.file);

/** The text of an XML calibration certificate of the PTB, as it is given: its digest is the one of its bytes. */
export const qiDigitalText = (ref: QIDigitalDocumentRef | QIDigitalTextRef): string =>
    'text' in ref ? ref.text : runText(ref.file);


// ---- poi-evtaler.json -------------------------------------------------------------------------------------------

/** The gross rates of the simple profile of a charging tariff, decimals as texts without trailing zeros, each where the tariff has it. */
export interface EVTalerRatesGiven {
    readonly energyPerKWh?:     string;
    readonly energyStepWh?:     string;
    readonly timePerHour?:      string;
    readonly timeStepSeconds?:  string;
    readonly flatFee?:          string;
}

export interface EVTalerVector extends Applicability {
    readonly id:           string;
    readonly description:  string;
    readonly basis:        string;
    readonly check:        'rates' | 'step' | 'session';
    readonly currency:     string;
    /** The charging tariff with the elements that price it, as JSON text: the text of its numbers matters. */
    readonly tariff:       string;
    readonly expected:     'priced' | 'notPriced';
    /** rates, priced. */
    readonly rates?:       EVTalerRatesGiven;
    /** step: what it covers, its decimals as texts. */
    readonly covers?:      { readonly from: string, readonly to: string, readonly unit: string };
    /** session: its energy in kWh, a decimal as a text, and its duration. */
    readonly energy?:      string;
    readonly durationMs?:  number;
    /** step, session, priced: the amount, with the digits of the minor unit of the currency. */
    readonly price?:       string;
    /** notPriced: why, as both implementations word it. */
    readonly reason?:      string;
}

export interface EVTalerPayURIVector extends Applicability {
    readonly id:                string;
    readonly description:       string;
    readonly basis:             string;
    readonly uri:               string;
    readonly merchantBaseURL?:  string;
    readonly expected:          'accepted' | 'refused';
    readonly parsed?: {
        readonly merchantBaseURL:  string;
        readonly orderId:          string;
        readonly sessionId?:       string;
        readonly claimToken?:      string;
    };
    readonly reason?:           string;
}

export interface EVTalerStepDocVector extends Applicability {
    readonly id:           string;
    readonly description:  string;
    readonly basis:        string;
    readonly document:     DocumentRef & { readonly patch: readonly PatchOperation[] };
    readonly expected:     'accepted' | 'refused';
    readonly canonical?:   string;
    readonly reason?:      string;
}

export interface EVTalerSignedMeterValueVector extends Applicability {
    readonly id:            string;
    readonly description:   string;
    readonly basis:         string;
    readonly evidenceFile:  string;
    readonly trustAnchor:   string;
    readonly at:            string;
    readonly evseId:        string;
    readonly document:      DocumentRef & { readonly patch: readonly PatchOperation[] };
    readonly expected:      'accepted' | 'refused';
    readonly verified?: {
        readonly keyId:              string;
        readonly signedBy:           string;
        readonly meterSerialNumber:  string;
        readonly timestamp:          string;
        readonly energy:             string;
    };
    readonly reason?:       string;
}

export interface EVTalerContractTermsVector extends Applicability {
    readonly id:            string;
    readonly description:   string;
    readonly basis:         string;
    readonly evidenceFile:  string;
    readonly trustAnchor:   string;
    readonly at:            string;
    readonly evseId:        string;
    readonly stepIndex:     number;
    readonly payURI?:       string;
    readonly document:      DocumentRef & { readonly patch: readonly PatchOperation[] };
    readonly expected:      'accepted' | 'refused';
    readonly verified?: {
        readonly orderId:       string;
        readonly currency:      string;
        readonly amount:        string;
        readonly amountCheck:   string;
        readonly stepPrice:     string;
        readonly flatFee?:      string;
        readonly reserve?:      string;
        readonly startEnergy?:  string;
    };
    readonly reason?:       string;
    readonly reasons?:      Readonly<Record<string, string>>;
}

export interface EVTalerSettlementVector extends Applicability {
    readonly id:            string;
    readonly description:   string;
    readonly basis:         string;
    readonly evidenceFile:  string;
    readonly trustAnchor:   string;
    readonly at:            string;
    readonly evseId:        string;
    readonly stepCount:     number;
    readonly document:      DocumentRef & { readonly patch: readonly PatchOperation[] };
    readonly expected:      'accepted' | 'refused';
    readonly verified?: {
        readonly energy:         string;
        readonly computedPrice:  string;
        readonly priceCheck:     string;
        readonly paid:           string;
        readonly refunded:       string;
        readonly startEnergy:    string;
        readonly endEnergy:      string;
    };
    readonly reason?:       string;
    readonly reasons?:      Readonly<Record<string, string>>;
}

export const evTaler = load<{
    run:                string;
    vectors:            EVTalerVector[];
    payURIs:            EVTalerPayURIVector[];
    steps:              EVTalerStepDocVector[];
    signedMeterValues:  EVTalerSignedMeterValueVector[];
    contractTerms:      EVTalerContractTermsVector[];
    settlements:        EVTalerSettlementVector[];
}>('poi-evtaler.json');

assertLoaded('poi-canonical-json.json', 'vectors',           canonical.vectors,             50);
assertLoaded('poi-canonical-json.json', 'invalidInputs',     canonical.invalidInputs,       20);
assertLoaded('poi-canonical-json.json', 'invalidUTF8Inputs', canonical.invalidUTF8Inputs,    9);
assertLoaded('poi-encodings.json',      'base64',            encodings.base64,               1);
assertLoaded('poi-encodings.json',      'base64Invalid',     encodings.base64Invalid,        1);
assertLoaded('poi-encodings.json',      'base45',            encodings.base45,               1);
assertLoaded('poi-encodings.json',      'base45Invalid',     encodings.base45Invalid,        1);
assertLoaded('poi-specification.json',  'contents',          specification.contents,         1);
assertLoaded('poi-specification.json',  'skeletons',         specification.skeletons,        1);
assertLoaded('poi-specification.json',  'commits',           specification.commits,          1);
assertLoaded('poi-specification.json',  'keys',              specification.keys,             1);
assertLoaded('poi-specification.json',  'signatures',        specification.signatures,       7);
assertLoaded('poi-specification.json',  'invalidSignatures', specification.invalidSignatures, 1);
assertLoaded('poi-specification.json',  'priceStatements',   specification.priceStatements,  1);
assertLoaded('poi-specification.json',  'trustAnchors',      specification.trustAnchors,     1);
assertLoaded('poi-trust.json',          'stationProofs',     trust.stationProofs,           15);
assertLoaded('poi-trust.json',          'keyStatementChains', trust.keyStatementChains,     25);
assertLoaded('poi-trust.json',          'trustAnchors',       trust.trustAnchors,           8);
assertLoaded('poi-trust.json',          'offerProofs',       trust.offerProofs,             15);
assertLoaded('poi-history.json',        'versions',          history.versions,              10);
assertLoaded('poi-history.json',        'commits',           history.commits,               40);
assertLoaded('poi-history.json',        'stationProofs',     history.stationProofs,          4);
assertLoaded('poi-refusals.json',       'vectors',           refusals.vectors,              30);
assertLoaded('poi-histories.json',      'replays',           histories.replays,            300);
assertLoaded('poi-histories.json',      'anchoredSnapshots', histories.anchoredSnapshots,    1);
assertLoaded('poi-histories.json',      'headSelections',    histories.headSelections,       8);
assertLoaded('poi-qidigital.json',      'vectors',           qiDigital.vectors,              1);
assertLoaded('poi-qidigital.json',      'bundles',           qiDigital.bundles,             12);
assertLoaded('poi-evtaler.json',        'vectors',           evTaler.vectors,               50);
assertLoaded('poi-evtaler.json',        'payURIs',           evTaler.payURIs,               10);
assertLoaded('poi-evtaler.json',        'steps',             evTaler.steps,                 10);
assertLoaded('poi-evtaler.json',        'signedMeterValues', evTaler.signedMeterValues,      6);
assertLoaded('poi-evtaler.json',        'contractTerms',     evTaler.contractTerms,         10);
assertLoaded('poi-evtaler.json',        'settlements',       evTaler.settlements,            8);


// ---- Documents of the frozen run ----------------------------------------------------------------------------------

const RUN = new URL(`${history.run}/`, VECTORS);

const texts      = new Map<string, string>();
const parsedRuns = new Map<string, JSONValue>();

/** A file of the run as text, read once. */
export function runText(file: string): string {
    let text = texts.get(file);
    if (text === undefined) {
        text = readFileSync(new URL(file, RUN), 'utf8');
        texts.set(file, text);
    }
    return text;
}

/** A document of the run, read once as POI reads JSON (decimals as decimals, strings as strings); a copy of its own. */
export function runDocument(ref: DocumentRef | string): JSONValue {
    const { file, pointer } = typeof ref === 'string' ? { file: ref, pointer: '' } : ref;
    let parsed = parsedRuns.get(file);
    if (parsed === undefined) {
        parsed = parseJSON(runText(file));
        parsedRuns.set(file, parsed);
    }
    return clone(resolve(parsed, pointer, file));
}

function tokens(pointer: string): string[] {
    if (pointer === '')
        return [];
    if (!pointer.startsWith('/'))
        throw new Error(`No JSON pointer: '${pointer}'`);
    return pointer.slice(1).split('/').map(token => token.replaceAll('~1', '/').replaceAll('~0', '~'));
}

function resolve(document: JSONValue, pointer: string, where: string): JSONValue {
    let value = document;
    for (const token of tokens(pointer)) {
        const next = isArray(value) ? value[Number(token)] : isObject(value) ? value[token] : undefined;
        if (next === undefined)
            throw new Error(`${where}: the pointer '${pointer}' names nothing`);
        value = next;
    }
    return value;
}

/**
 * A document with a JSON patch applied (RFC 6902: add, replace, remove). The values of a patch are read as POI reads
 * JSON, so that a decimal stays a decimal.
 */
export function patched(ref: DocumentRef & { patch: readonly PatchOperation[] }): JSONValue {

    const document = runDocument(ref);

    for (const operation of ref.patch) {

        const path    = tokens(operation.path);
        const last    = path.pop();

        if (last === undefined)
            throw new Error('A patch of the whole document is not needed by any vector');

        const parent  = resolve(document, path.length === 0 ? '' : '/' + path.map(token => token.replaceAll('~', '~0').replaceAll('/', '~1')).join('/'), ref.file);
        const value   = operation.value === undefined ? undefined : parseJSON(JSON.stringify(operation.value));

        if (isArray(parent)) {
            const index = last === '-' ? parent.length : Number(last);
            if      (operation.op === 'remove')   parent.splice(index, 1);
            else if (operation.op === 'add')      parent.splice(index, 0, value as JSONValue);
            else                                  parent[index] = value as JSONValue;
        }
        else if (isObject(parent)) {
            if (operation.op === 'remove') delete parent[last];
            else                           parent[last] = value as JSONValue;
        }
        else
            throw new Error(`${ref.file}: the patch path '${operation.path}' names no container`);

    }

        return document;

}


// ---- poi-tariffs.json -------------------------------------------------------------------------------------------

export interface TariffVector extends Applicability {
    readonly id:           string;
    readonly description:  string;
    readonly basis:        string;
    readonly expected:     'accepted' | 'refused';
    readonly reason?:      string;
    readonly request:      string;
    readonly control?:     string;
    readonly result?:      JSONObject;
}

export const tariffs = load<{ vectors: TariffVector[] }>('poi-tariffs.json');

assertLoaded('poi-tariffs.json', 'vectors', tariffs.vectors, 80);


// ---- poi-status.json --------------------------------------------------------------------------------------------

export interface StatusStatementCase {
    readonly roamingNetworkId:  string;
    readonly operatorId:        string;
    readonly statement:         string;
    readonly signingKeys:       readonly string[];
}

export interface StatusStatementVector extends Applicability, StatusStatementCase {
    readonly id:           string;
    readonly description:  string;
    readonly basis:        string;
    readonly expected:     'accepted' | 'refused';
    readonly reason?:      string;
    readonly control?:     StatusStatementCase;
    readonly result?:      JSONObject;
}

export interface StatusPointInTimeCase {
    readonly trustAnchor:        string;
    readonly stationProof:       string;
    readonly evseId:             string;
    readonly stationVerifiedAt:  string;
    readonly at:                 string;
    readonly statements:         string;
}

export interface StatusPointInTimeVector extends Applicability, StatusPointInTimeCase {
    readonly id:           string;
    readonly description:  string;
    readonly basis:        string;
    readonly expected:     'accepted' | 'refused';
    readonly reason?:      string;
    readonly control?:     StatusPointInTimeCase;
    readonly result?:      readonly JSONObject[];
}

export interface StatusAvailabilityPolicyCase {
    readonly minimumAvailabilityBasisPoints?:  number;
    readonly requireCompleteCoverage?:         boolean;
    readonly requireCheckpoints?:              boolean;
    readonly requiredWitnesses?:               number;
    readonly witnesses?:                       readonly { readonly id: string, readonly publicKey: string }[];
    readonly revocations?:                     readonly { readonly keyId: string, readonly invalidFrom: string }[];
}

export interface StatusAvailabilityCase {
    readonly trustAnchor:        string;
    readonly stationProof:       string;
    readonly evseId:             string;
    readonly stationVerifiedAt:  string;
    readonly entityType:         string;
    readonly entityId:           string;
    readonly windowStart:        string;
    readonly windowEnd:          string;
    readonly statements:         string;
    readonly checkpoints?:       string;
    readonly proofs?:            string;
    readonly policy?:            StatusAvailabilityPolicyCase;
}

export interface StatusAvailabilityVector extends Applicability, StatusAvailabilityCase {
    readonly id:           string;
    readonly description:  string;
    readonly basis:        string;
    readonly expected:     'accepted' | 'refused';
    readonly reason?:      string;
    readonly control?:     StatusAvailabilityCase;
    readonly result?:      JSONObject;
}

export const status = load<{
    statements:   StatusStatementVector[];
    pointInTime:  StatusPointInTimeVector[];
    availability: StatusAvailabilityVector[];
}>('poi-status.json');


// ---- poi-discovery.json -----------------------------------------------------------------------------------------

export interface DiscoveryPreviousState {
    readonly issuerId:  string;
    readonly sequence:  number;
    readonly digest:    string;
    readonly signedAt:  string;
}

export interface DiscoveryTrustListCase {
    readonly curator:    string;
    readonly trustList:  string;
    readonly at?:        string;
    readonly previous?:  DiscoveryPreviousState;
}

export interface DiscoveryTrustListVector extends Applicability, DiscoveryTrustListCase {
    readonly id:           string;
    readonly description:  string;
    readonly basis:        string;
    readonly expected:     'accepted' | 'refused';
    readonly reason?:      string;
    readonly control?:     DiscoveryTrustListCase;
    readonly result?:      JSONObject;
}

export interface DiscoveryLocalWitnessCase {
    readonly id:             string;
    readonly organization?:  string;
    readonly keyIds:         readonly string[];
    readonly fingerprint?:   string;
}

export interface DiscoverySelectionCase {
    readonly approvedNetworkIds?:  readonly string[];
    readonly approvedWitnessIds?:  readonly string[];
    readonly allowWarnings?:       boolean;
}

export interface DiscoveryReviewCase extends DiscoveryTrustListCase {
    readonly localAnchors?:    readonly string[];
    readonly localWitnesses?:  readonly DiscoveryLocalWitnessCase[];
    readonly selection?:       DiscoverySelectionCase;
}

export interface DiscoveryReviewVector extends Applicability, DiscoveryReviewCase {
    readonly id:           string;
    readonly description:  string;
    readonly basis:        string;
    readonly expected:     'accepted' | 'refused';
    readonly reason?:      string;
    readonly control?:     DiscoveryReviewCase;
    readonly result?:      JSONObject;
}

export const discovery = load<{
    trustLists:  DiscoveryTrustListVector[];
    reviews:     DiscoveryReviewVector[];
}>('poi-discovery.json');


// ---- poi-lifecycle.json -----------------------------------------------------------------------------------------

export interface LifecycleAbsenceCase {
    readonly roamingNetworkId: string;
    readonly trustAnchor?:     string;
    readonly expectedETag?:    string;
    readonly proof:            string;
    readonly path?:            readonly { readonly childArray: string; readonly id: string }[];
    readonly childArray:       string;
    readonly targetIds:        readonly string[];
    readonly at?:              string;
}

export interface LifecycleAbsenceVector extends Applicability, LifecycleAbsenceCase {
    readonly id:          string;
    readonly description: string;
    readonly basis:       string;
    readonly expected:    'accepted' | 'refused';
    readonly reason?:     string;
    readonly reasons?:    Readonly<Record<string, string>>;
    readonly control?:    LifecycleAbsenceCase;
    readonly result?:     JSONObject;
}

export interface LifecycleArchiveCase {
    readonly segment:        string;
    readonly checkpoints?:   readonly string[];
    readonly redactTargets?: readonly { readonly entityType: string; readonly entityId: string }[];
    readonly erasedAt?:      string;
    readonly reasonText?:    string;
    /** The archived statements of the segment once redacted, as canonical JSON. */
    readonly redactedStatements?: string;
}

export interface LifecycleArchiveVector extends Applicability, LifecycleArchiveCase {
    readonly id:          string;
    readonly description: string;
    readonly basis:       string;
    readonly expected:    'accepted' | 'refused';
    readonly reason?:     string;
    readonly reasons?:    Readonly<Record<string, string>>;
    readonly control?:    LifecycleArchiveCase;
    readonly result?:     JSONObject;
}

export interface LifecycleEvidenceCase {
    readonly trustAnchor:            string;
    readonly operator:               string;
    readonly record:                 string;
    readonly checkpoints:            readonly string[];
    readonly previousRecord?:        string;
    readonly witnesses?:             readonly { readonly witness: string; readonly key: string }[];
    readonly requiredWitnesses?:     number;
    readonly requireOperatorQuorum?: boolean;
    readonly at?:                    string;
    /** Keys the verifier was told are compromised from `invalidFrom` on. */
    readonly revocations?:           readonly { readonly keyId: string; readonly invalidFrom: string }[];
    /** false: the verifier is given no target operator (the operator still makes the trust context). */
    readonly targetOperator?:        false;
    /** The algorithms the verifier counts signatures of, its default (ML-DSA-65, ML-DSA-87) unless given (14.13). */
    readonly acceptedAlgorithms?:    readonly string[];
}

export interface LifecycleEvidenceVector extends Applicability, LifecycleEvidenceCase {
    readonly id:          string;
    readonly description: string;
    readonly basis:       string;
    readonly expected:    'accepted' | 'refused';
    readonly reason?:     string;
    readonly control?:    LifecycleEvidenceCase;
    readonly result?:     JSONObject;
}

export interface LifecycleRecoveryCase {
    readonly oldAnchor:                  string;
    readonly recovery:                   string;
    readonly anchorCheckpoint:           string;
    readonly witnesses:                  readonly { readonly witness: string; readonly key: string; readonly organization?: string }[];
    readonly oldIdentityKeys:            readonly string[];
    readonly requiredAnchorWitnesses:    number;
    readonly requiredRecoveryWitnesses:  number;
    readonly requiredSurvivingHolders:   number;
    readonly allowZeroSurvivingHolders?: boolean;
    readonly at?:                        string;
    readonly anchorVersion?:             string;
    readonly recoveryVersion?:           string;
}

export interface LifecycleRecoveryVector extends Applicability, LifecycleRecoveryCase {
    readonly id:          string;
    readonly description: string;
    readonly basis:       string;
    readonly expected:    'accepted' | 'refused';
    readonly reason?:     string;
    readonly control?:    LifecycleRecoveryCase;
    readonly result?:     JSONObject;
}

export const lifecycle = load<{
    absenceProofs:   LifecycleAbsenceVector[];
    archiveSegments: LifecycleArchiveVector[];
    evidenceRecords: LifecycleEvidenceVector[];
    epochRecoveries: LifecycleRecoveryVector[];
}>('poi-lifecycle.json');
