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

import { createPublicKey, verify as cryptoVerify } from 'node:crypto';
import { describe, expect, it } from 'vitest';

import {
    canonicalJSON,
    Decimal,
    EVTalerContractTerms,
    EVTalerCovers,
    EVTalerPayURI,
    EVTalerRates,
    EVTalerSettlement,
    EVTalerSignedMeterValue,
    EVTalerStep,
    isArray,
    isObject,
    NetDecimal,
    parseJSON,
    TrustAnchor,
    verifyChargingStation,
    verifyMeterValue,
    writeAmount,
    writeDecimal,
    type EVTalerMeasurementKey,
    type EVTalerMerchant,
    type EVTalerMeterReading,
    type EVTalerVerifiedStep,
    type JSONObject,
    type JSONValue,
    type VerifiedChargingStation,
} from '../../../libs/WWCP_POI.TS/src/index.ts';

import { deviates, evTaler, expectRefusal, patched, reasonOf, runDocument, runText, skipReason, type EVTalerRatesGiven, type EVTalerVector } from './vectors.ts';


/** The rates of the charging tariff of a vector, priced by its own elements, or why it has none. */
function ratesOf(vector: EVTalerVector): EVTalerRates | { readonly reason: string } {

    // Read as POI reads JSON: the tariff is given as text, for the text of its numbers matters.
    const tariff = parseJSON(vector.tariff);

    if (!isObject(tariff))
        throw new Error('The charging tariff of the vector is no JSON object');

    const elements = tariff['elements'];

    return EVTalerRates.of(vector.currency, tariff, isArray(elements) ? elements.filter(isObject) : []);

}

function pricedBy(vector: EVTalerVector): EVTalerRates {
    const rates = ratesOf(vector);
    if (!(rates instanceof EVTalerRates))
        throw new Error(`The charging tariff of the vector has no rates: ${rates.reason}`);
    return rates;
}

/** What a calculation gives, or the message it refuses with, returned or thrown. */
function outcomeOf(calculate: () => NetDecimal | string): NetDecimal | string {
    try {
        return calculate();
    }
    catch (error) {
        return error instanceof Error ? error.message : String(error);
    }
}

function decimalOf(text: string | undefined): NetDecimal {
    const value = text === undefined ? undefined : NetDecimal.parse(text);
    if (value === undefined)
        throw new Error(`The vector gives no decimal: '${text ?? ''}'`);
    return value;
}

/** The rates as a vector gives them: decimals as texts without trailing zeros, each where the tariff has it. */
function given(rates: EVTalerRates): EVTalerRatesGiven {
    const written = (value: NetDecimal | undefined) => value === undefined ? undefined : writeDecimal(value);
    return JSON.parse(JSON.stringify({ energyPerKWh:     written(rates.energyPerKWh),
                                       energyStepWh:     written(rates.energyStepWh),
                                       timePerHour:      written(rates.timePerHour),
                                       timeStepSeconds:  written(rates.timeStepSeconds),
                                       flatFee:          written(rates.flatFee) })) as EVTalerRatesGiven;
}


describe('poi-evtaler.json: the amounts of EV Taler, what a step and a session cost', () => {

    for (const vector of evTaler.vectors) {

        it.skipIf(skipReason(vector) !== undefined)(`${vector.id} (${vector.check}, ${vector.expected}): ${vector.description}`, () => {

            if (vector.expected !== 'priced' && vector.expected !== 'notPriced')
                throw new Error(`A vector expecting '${String(vector.expected)}' is not known to this harness: the vector files are newer than the harness!`);

            switch (vector.check) {

                case 'rates': {

                    const rates = ratesOf(vector);

                    if (vector.expected === 'notPriced') {
                        // Pinned: the known deviation still holds. Once it has none, remove the marker in the generator.
                        if (deviates(vector)) { expect(rates).toBeInstanceOf(EVTalerRates); return; }
                        expect(rates).toEqual({ reason: vector.reason });
                        return;
                    }

                    if (!(rates instanceof EVTalerRates))
                        throw new Error(`The charging tariff has no rates: ${rates.reason}`);

                    expect(rates.currency).toBe(vector.currency);

                    if (deviates(vector)) { expect(given(rates)).not.toEqual(vector.rates); return; }

                    expect(given(rates)).toEqual(vector.rates);
                    return;

                }

                case 'step': {

                    const covers = EVTalerCovers.parse(vector.covers);
                    const rates  = pricedBy(vector);

                    // Priced, or thrown instead of refused: a deviation as well.
                    if (vector.expected === 'notPriced' && deviates(vector)) {
                        expect(outcomeOf(() => rates.stepPrice(covers))).not.toBe(vector.reason);
                        return;
                    }

                    const price = rates.stepPrice(covers);

                    if (vector.expected === 'notPriced') {
                        expect(price).toBe(vector.reason);
                        return;
                    }

                    if (typeof price === 'string')
                        throw new Error(price);

                    if (deviates(vector)) { expect(writeAmount(price, vector.currency)).not.toBe(vector.price); return; }

                    expect(writeAmount(price, vector.currency)).toBe(vector.price);
                    return;

                }

                case 'session': {

                    if (vector.durationMs === undefined)
                        throw new Error('The price of a session is calculated of its duration: the vector files are newer than the harness!');

                    const rates      = pricedBy(vector);
                    const energy     = decimalOf(vector.energy);
                    const durationMs = vector.durationMs;

                    if (vector.expected === 'notPriced') {
                        const outcome = outcomeOf(() => rates.sessionPrice(energy, durationMs));
                        if (deviates(vector))
                            expect(outcome).not.toBe(vector.reason);
                        else
                            expect(outcome).toBe(vector.reason);
                        return;
                    }

                    const price = writeAmount(rates.sessionPrice(energy, durationMs), vector.currency);

                    if (deviates(vector)) { expect(price).not.toBe(vector.price); return; }

                    expect(price).toBe(vector.price);
                    return;

                }

                default:
                    throw new Error(`A check '${String(vector.check)}' is not known to this harness: the vector files are newer than the harness!`);

            }

        });

    }

});


// ---- Helpers for EV Taler documents (payURIs, steps, signedMeterValues, contractTerms, settlements) --------------

/** The reason of the vector is the whole message, or, ending with a colon, its beginning. */
function expectRefusalReason(actual: string, vector: { readonly id: string, readonly reason?: string | undefined, readonly reasons?: Readonly<Record<string, string>> | undefined }): void {
    expectRefusal(() => { throw new Error(actual); }, vector);
    const expected = reasonOf(vector)!;
    if (expected.endsWith(':'))
        expect(actual.startsWith(expected), `Expected reason starting with "${expected}", got "${actual}"`).toBe(true);
    else
        expect(actual).toBe(expected);
}

function runCheck<T>(fn: () => T): { ok: true, value: T } | { ok: false, reason: string } {
    try {
        return { ok: true, value: fn() };
    }
    catch (error) {
        return { ok: false, reason: error instanceof Error ? error.message : String(error) };
    }
}

function merchantOf(merchantBaseURL: string): EVTalerMerchant {
    return {
        merchantBaseURL,
        merchantPublicKey: 'ESMBKNR5CMZPAYH9AD0QNKCPYSJSE0EN5MH4FMPKN683R63HMD3G',
        exchanges: [{
            masterPublicKey: 'F80MFRG8HVH6R9CQ47KRFQSJP3T6DBJ4K1D9B703RJY3Z39TBMJ0',
            baseURL:         'https://exchange.demo.taler.net/',
            currency:        'EUR',
            name:            [['en', 'Demo']],
        }],
    };
}

interface VerifiedEvidence {
    readonly station:          VerifiedChargingStation;
    readonly priceStatements:  JSONValue;
    readonly contractTerms:    readonly JSONValue[];
}

const evidenceCache  = new Map<string, VerifiedEvidence>();
const stepCache      = new Map<string, readonly EVTalerVerifiedStep[]>();
const controlChecked = new Set<string>();

function evidenceKeyOf(vector: { evidenceFile: string, trustAnchor: string, at: string, evseId: string }): string {
    return `${vector.evidenceFile}\0${vector.trustAnchor}\0${vector.at}\0${vector.evseId}`;
}

function evidenceOf(vector: { evidenceFile: string, trustAnchor: string, at: string, evseId: string }): VerifiedEvidence {
    const key = evidenceKeyOf(vector);
    let cached = evidenceCache.get(key);
    if (cached === undefined) {
        const evidence = runDocument(vector.evidenceFile);
        if (!isObject(evidence))
            throw new Error(`Evidence '${vector.evidenceFile}' is no JSON object`);

        const anchor  = TrustAnchor.parse(runText(vector.trustAnchor));
        const station = verifyChargingStation(anchor, evidence['stationProof'] ?? null, { at: vector.at, evseId: vector.evseId });
        const terms   = evidence['contractTerms'];

        cached = {
            station,
            priceStatements: evidence['priceStatements'] ?? [],
            contractTerms:   isArray(terms) ? terms : [],
        };
        evidenceCache.set(key, cached);
    }
    return cached;
}

function checkControlOnce(key: string, fn: () => void): void {
    if (controlChecked.has(key))
        return;
    fn();
    controlChecked.add(key);
}

function verifyOCMF(value: EVTalerSignedMeterValue, key: EVTalerMeasurementKey): EVTalerMeterReading {

    if (value.encodingMethod !== 'OCMF')
        throw new Error(`Unsupported encoding method '${value.encodingMethod}'!`);

    const text  = Buffer.from(value.signedMeterData, 'base64').toString('utf8');
    const parts = text.split('|');

    if (parts.length !== 3 || parts[0] !== 'OCMF')
        throw new Error('Malformed OCMF frame!');

    const sig = JSON.parse(parts[2]!) as { SD?: string };
    if (!sig.SD)
        throw new Error('Missing OCMF signature!');

    const pub = createPublicKey({ key: Buffer.from(key.key), format: 'der', type: 'spki' });
    if (!cryptoVerify('sha256', Buffer.from(parts[1]!, 'utf8'), pub, Buffer.from(sig.SD, 'hex')))
        throw new Error('Invalid OCMF signature!');

    const payload = parseJSON(parts[1]!);
    if (!isObject(payload))
        throw new Error('OCMF payload is no JSON object!');

    const serial = payload['MS'];
    const rdList = payload['RD'];
    const rd     = isArray(rdList) && isObject(rdList[0]) ? rdList[0] : undefined;
    const tmRaw  = rd?.['TM'];
    const rv     = rd?.['RV'];

    if (typeof serial !== 'string' || typeof tmRaw !== 'string' || !(rv instanceof Decimal))
        throw new Error('Malformed OCMF reading!');

    const tmIso = tmRaw.split(' ')[0]!.replace(',', '.').replace('+0000', 'Z');
    return {
        meterSerialNumber: serial,
        timestamp:         Date.parse(tmIso),
        energy:            NetDecimal.of(rv),
    };

}

function verifyFixtureSteps(evidenceKey: string, station: VerifiedChargingStation, priceStatements: JSONValue, contractTerms: readonly JSONValue[], count: number): readonly EVTalerVerifiedStep[] {
    const key = `${evidenceKey}\0${count}`;
    let cached = stepCache.get(key);
    if (cached === undefined) {
        const result: EVTalerVerifiedStep[] = [];
        for (let i = 0; i < count; i++) {
            const terms = EVTalerContractTerms.parse(contractTerms[i]);
            result.push(terms.verify(station, priceStatements, i === 0 ? undefined : result[i - 1], verifyOCMF));
        }
        cached = result;
        stepCache.set(key, cached);
    }
    return cached;
}


describe('poi-evtaler.json: taler://pay URIs (EVTalerPayURI)', () => {

    for (const vector of evTaler.payURIs) {

        it.skipIf(skipReason(vector) !== undefined)(`${vector.id} (${vector.expected}): ${vector.description}`, () => {

            const result = runCheck(() => {
                const payURI = EVTalerPayURI.parse(vector.uri);
                if (vector.merchantBaseURL !== undefined)
                    payURI.verify(merchantOf(vector.merchantBaseURL));
                return payURI;
            });

            if (vector.expected === 'refused') {
                if (deviates(vector)) { expect(result.ok).toBe(true); return; }
                expect(result.ok).toBe(false);
                if (!result.ok)
                    expectRefusalReason(result.reason, vector);
                return;
            }

            if (deviates(vector)) { expect(result.ok).toBe(false); return; }

            if (!result.ok)
                throw new Error(result.reason);

            expect(result.value.merchantBaseURL).toBe(vector.parsed!.merchantBaseURL);
            expect(result.value.orderId).toBe(vector.parsed!.orderId);
            expect(result.value.sessionId).toBe(vector.parsed!.sessionId);
            expect(result.value.claimToken).toBe(vector.parsed!.claimToken);

        });

    }

});


describe('poi-evtaler.json: EV Taler steps (EVTalerStep)', () => {

    for (const vector of evTaler.steps) {

        it.skipIf(skipReason(vector) !== undefined)(`${vector.id} (${vector.expected}): ${vector.description}`, () => {

            // The control: the unpatched document passes the same check, so the refusal is the patch's doing.
            if (vector.expected === 'refused' && vector.document.patch.length > 0)
                checkControlOnce(`step\0${vector.document.file}\0${vector.document.pointer}`, () => {
                    EVTalerStep.parse(runDocument(vector.document));
                });

            const doc    = patched(vector.document);
            const result = runCheck(() => EVTalerStep.parse(doc));

            if (vector.expected === 'refused') {
                if (deviates(vector)) { expect(result.ok).toBe(true); return; }
                expect(result.ok).toBe(false);
                if (!result.ok)
                    expectRefusalReason(result.reason, vector);
                return;
            }

            if (deviates(vector)) { expect(result.ok).toBe(false); return; }

            if (!result.ok)
                throw new Error(result.reason);

            expect(canonicalJSON(result.value.toJSON())).toBe(vector.canonical);

        });

    }

});


describe('poi-evtaler.json: EV Taler signed meter values (EVTalerSignedMeterValue)', () => {

    for (const vector of evTaler.signedMeterValues) {

        it.skipIf(skipReason(vector) !== undefined)(`${vector.id} (${vector.expected}): ${vector.description}`, () => {

            const { station } = evidenceOf(vector);

            // The control: the unpatched document passes the same check, so the refusal is the patch's doing.
            if (vector.expected === 'refused' && vector.document.patch.length > 0)
                checkControlOnce(`meter\0${evidenceKeyOf(vector)}\0${vector.document.file}\0${vector.document.pointer}`, () => {
                    verifyMeterValue(station, vector.evseId, EVTalerSignedMeterValue.parse(runDocument(vector.document)), verifyOCMF);
                });

            const doc         = patched(vector.document);
            const result      = runCheck(() => verifyMeterValue(station, vector.evseId, EVTalerSignedMeterValue.parse(doc), verifyOCMF));

            if (vector.expected === 'refused') {
                if (deviates(vector)) { expect(result.ok).toBe(true); return; }
                expect(result.ok).toBe(false);
                if (!result.ok)
                    expectRefusalReason(result.reason, vector);
                return;
            }

            if (deviates(vector)) { expect(result.ok).toBe(false); return; }

            if (!result.ok)
                throw new Error(result.reason);

            expect({
                keyId:             result.value.keyId,
                signedBy:          result.value.signedBy,
                meterSerialNumber: result.value.reading.meterSerialNumber,
                timestamp:         new Date(result.value.reading.timestamp).toISOString(),
                energy:            writeDecimal(result.value.reading.energy),
            }).toEqual(vector.verified);

        });

    }

});


describe('poi-evtaler.json: EV Taler contract terms (EVTalerContractTerms)', () => {

    for (const vector of evTaler.contractTerms) {

        it.skipIf(skipReason(vector) !== undefined)(`${vector.id} (${vector.expected}): ${vector.description}`, () => {

            const { station, priceStatements, contractTerms } = evidenceOf(vector);
            const evKey    = evidenceKeyOf(vector);
            const previous = vector.stepIndex > 0
                                 ? verifyFixtureSteps(evKey, station, priceStatements, contractTerms, vector.stepIndex).at(-1)
                                 : undefined;
            const payURI   = vector.payURI !== undefined ? EVTalerPayURI.parse(vector.payURI) : undefined;

            // The control: the unpatched document passes the same check, so the refusal is the patch's doing.
            if (vector.expected === 'refused' && vector.document.patch.length > 0)
                checkControlOnce(`terms\0${evKey}\0${vector.stepIndex}\0${vector.payURI ?? ''}\0${vector.document.file}\0${vector.document.pointer}`, () => {
                    EVTalerContractTerms.parse(runDocument(vector.document)).verify(station, priceStatements, previous, verifyOCMF, payURI);
                });

            const doc      = patched(vector.document);
            const result   = runCheck(() => EVTalerContractTerms.parse(doc).verify(station, priceStatements, previous, verifyOCMF, payURI));

            if (vector.expected === 'refused') {
                if (deviates(vector)) { expect(result.ok).toBe(true); return; }
                expect(result.ok).toBe(false);
                if (!result.ok)
                    expectRefusalReason(result.reason, vector);
                return;
            }

            if (deviates(vector)) { expect(result.ok).toBe(false); return; }

            if (!result.ok)
                throw new Error(result.reason);

            const v = result.value;
            const actual: Record<string, string> = {
                orderId:     v.terms.orderId,
                currency:    v.currency,
                amount:      writeAmount(v.terms.amount, v.currency),
                amountCheck: v.amountCheck,
                stepPrice:   writeAmount(v.stepPrice!, v.currency),
            };
            if (vector.verified?.flatFee !== undefined)
                actual['flatFee'] = writeAmount(v.flatFee!, v.currency);
            if (vector.verified?.reserve !== undefined)
                actual['reserve'] = writeAmount(v.reserve!, v.currency);
            if (vector.verified?.startEnergy !== undefined)
                actual['startEnergy'] = writeDecimal(v.start!.reading.energy);

            expect(actual).toEqual(vector.verified);

        });

    }

});


describe('poi-evtaler.json: EV Taler settlement statements (EVTalerSettlement)', () => {

    for (const vector of evTaler.settlements) {

        it.skipIf(skipReason(vector) !== undefined)(`${vector.id} (${vector.expected}): ${vector.description}`, () => {

            const { station, priceStatements, contractTerms } = evidenceOf(vector);
            const evKey  = evidenceKeyOf(vector);
            const steps  = verifyFixtureSteps(evKey, station, priceStatements, contractTerms, vector.stepCount);

            // The control: the unpatched document passes the same check, so the refusal is the patch's doing.
            if (vector.expected === 'refused' && vector.document.patch.length > 0)
                checkControlOnce(`settlement\0${evKey}\0${vector.stepCount}\0${vector.document.file}\0${vector.document.pointer}`, () => {
                    EVTalerSettlement.parse(runDocument(vector.document)).verify(station, steps, verifyOCMF);
                });

            const doc    = patched(vector.document);
            const result = runCheck(() => EVTalerSettlement.parse(doc).verify(station, steps, verifyOCMF));

            if (vector.expected === 'refused') {
                // Taken, or thrown for something else than what it is about (D65).
                if (deviates(vector)) { expect(result.ok || result.reason !== reasonOf(vector)).toBe(true); return; }
                expect(result.ok).toBe(false);
                if (!result.ok)
                    expectRefusalReason(result.reason, vector);
                return;
            }

            if (deviates(vector)) { expect(result.ok).toBe(false); return; }

            if (!result.ok)
                throw new Error(result.reason);

            const v        = result.value;
            const currency = v.settlement.currency;

            expect({
                energy:        writeDecimal(v.energy),
                computedPrice: writeAmount(v.computedPrice!, currency),
                priceCheck:    v.priceCheck,
                paid:          writeAmount(v.settlement.paid, currency),
                refunded:      writeAmount(v.settlement.refunded, currency),
                startEnergy:   writeDecimal(v.start.reading.energy),
                endEnergy:     writeDecimal(v.end.reading.energy),
            }).toEqual(vector.verified);

        });

    }

});
