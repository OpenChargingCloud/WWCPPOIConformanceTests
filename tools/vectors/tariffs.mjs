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

import { SPEC, anchor, deviation, fail, without } from '../lib/config.mjs';
import { RAW, canonical } from '../lib/encoding.mjs';
import { ids, quoted, rawRun, vectorFile } from '../lib/io.mjs';


// =====================================================================================================================
//  11. Deterministic session cost calculation (SPECIFICATION.md, section 14.8, "wwcp-poi-tariff-calculation/v1")
// =====================================================================================================================
//
// Every expected amount below is derived here with exact BigInt fractions, independent of System.Decimal and NetDecimal,
// and anchored first on the settled EV Taler session of example A16 in the frozen run. Request payloads are given as
// canonical JSON text so decimal scale and exact text travel untouched into both WWCP_POI3 and WWCP_POI.TS.

const Fraction = {

    of: (text) => {
        const match = /^(-?)(0|[1-9][0-9]*)(?:\.([0-9]+))?$/.exec(String(text)) ?? fail(`'${text}' is no plain decimal`);
        const sign  = match[1] === '-' ? -1n : 1n;
        return { n: sign * BigInt(match[2] + (match[3] ?? '')), d: 10n ** BigInt((match[3] ?? '').length) };
    },

    plus:    (a, b) => ({ n: a.n * b.d + b.n * a.d, d: a.d * b.d }),
    minus:   (a, b) => ({ n: a.n * b.d - b.n * a.d, d: a.d * b.d }),
    times:   (a, b) => ({ n: a.n * b.n,             d: a.d * b.d }),
    by:      (a, b) => ({ n: a.n * b.d,             d: a.d * b.n }),

    ceiling: (a) => ({ n: a.n <= 0n ? a.n / a.d : (a.n + a.d - 1n) / a.d, d: 1n }),

    /** Rounded half away from zero to `places` fractional digits, formatted with `places` digits. */
    roundFixed: (a, places) => {
        const neg       = a.n < 0n;
        const absN      = neg ? -a.n : a.n;
        const scaled    = absN * 10n ** BigInt(places);
        const quotient  = scaled / a.d;
        const remainder = scaled % a.d;
        const units     = 2n * remainder >= a.d ? quotient + 1n : quotient;
        const digits    = units.toString().padStart(places + 1, '0');
        const body      = places === 0 ? digits : `${digits.slice(0, -places)}.${digits.slice(-places)}`;
        return neg && units !== 0n ? `-${body}` : body;
    },

    /** Formatted without trailing fractional zeros (as WriteDecimal / NetDecimal.toString writes it). */
    trimText: (a) => {
        for (let places = 0; places <= 28; places++) {
            if ((a.n * 10n ** BigInt(places)) % a.d === 0n) {
                const fixed = Fraction.roundFixed(a, places);
                return fixed.includes('.') ? fixed.replace(/\.?0+$/, '') : fixed;
            }
        }
        // Non-terminating decimal (e.g. division by 3600): System.Decimal holds 28 significant/fractional places rounded half to even.
        const neg    = a.n < 0n;
        const absN   = neg ? -a.n : a.n;
        const MAX_M  = (1n << 96n) - 1n;
        for (let places = 28; places >= 0; places--) {
            const scaled = absN * 10n ** BigInt(places);
            let q        = scaled / a.d;
            const rem    = scaled % a.d;
            if (2n * rem > a.d || (2n * rem === a.d && q % 2n === 1n))
                q++;
            if (q <= MAX_M) {
                const digits = q.toString().padStart(places + 1, '0');
                const raw    = places === 0 ? digits : `${digits.slice(0, -places)}.${digits.slice(-places)}`.replace(/\.?0+$/, '');
                return neg && q !== 0n ? `-${raw}` : raw;
            }
        }
        fail(`${a.n}/${a.d} exceeds System.Decimal range`);
    },

};

const MINOR_UNITS = { JPY: 0, KRW: 0, BHD: 3, KWD: 3, CLF: 4 };
const digitsOf    = (currency) => MINOR_UNITS[currency] ?? 2;

const dec = (text) => ({ [RAW]: String(text) });
const TS  = '2026-01-01T00:00:00.000Z';
const meta = { created: TS, lastChange: TS };

function tariffVectors() {

    quoted(SPEC, '### 14.8 Deterministic session cost calculation', 'section 14.8 of SPECIFICATION.md');
    quoted(SPEC, '"wwcp-poi-tariff-calculation/v1"', 'the deterministic tariff calculation profile in SPECIFICATION.md');
    quoted('libs/WWCP_POI/WWCP_POI3/Verifier/ChargingSessionCost.cs', 'public const String Profile = "wwcp-poi-tariff-calculation/v1";', 'ChargingSessionCost in WWCP_POI3');
    quoted('libs/WWCP_POI.TS/src/verifier/sessionCost.ts', "export const TARIFF_CALCULATION_PROFILE = 'wwcp-poi-tariff-calculation/v1';", 'calculateChargingSessionCost in WWCP_POI.TS');

    const BASIS   = `${SPEC}, 14.8 ("wwcp-poi-tariff-calculation/v1"); WWCP_POI3 ChargingSessionCost.TryCalculate; WWCP_POI.TS calculateChargingSessionCost`;
    const vectors = [];

    const makeTariff = (elements, { id = 'DE*GEF*T1', currency = 'EUR', minPrice, maxPrice, validFrom, validUntil } = {}) => ({
        '@id': id, currency, elements,
        ...(minPrice   === undefined ? {} : { minPrice }),
        ...(maxPrice   === undefined ? {} : { maxPrice }),
        ...(validFrom  === undefined ? {} : { validFrom }),
        ...(validUntil === undefined ? {} : { validUntil }),
        ...meta,
    });

    const makeOffer = (id, body) => ({
        '@id': id, name: { en: id },
        chargingStationOperatorIds: [ 'DE*GEF' ],
        ...body,
        ...meta,
    });

    /** Exact BigInt rational line calculation matching section 14.8 (`unitPrice`, `vatPercent`, `rawQuantity`, `stepSize`). */
    function lineOf(source, elementIndex, dimension, rawStr, stepStr, priceStr, vatStr) {
        const raw    = Fraction.of(rawStr);
        const step   = stepStr === undefined ? undefined : Fraction.of(stepStr);
        const billed = dimension === 'FLAT'
                           ? Fraction.of('1')
                           : Fraction.times(Fraction.ceiling(Fraction.by(raw, step)), step);
        const div    = dimension === 'ENERGY' ? Fraction.of('1000')
                     : (dimension === 'TIME' || dimension === 'PARKING_TIME') ? Fraction.of('3600')
                     : Fraction.of('1');
        const price  = Fraction.of(priceStr);
        const net    = Fraction.by(Fraction.times(price, billed), div);
        const vat    = vatStr === undefined ? undefined : Fraction.of(vatStr);
        const gross  = vat === undefined
                           ? undefined
                           : Fraction.by(Fraction.times(Fraction.by(Fraction.times(price, Fraction.plus(Fraction.of('100'), vat)), Fraction.of('100')), billed), div);

        return {
            fracNet:   net,
            fracGross: gross,
            json: {
                source,
                elementIndex,
                dimension,
                rawQuantity:    Fraction.trimText(raw),
                billedQuantity: Fraction.trimText(billed),
                ...(step === undefined ? {} : { stepSize: Fraction.trimText(step) }),
                unitPrice:      Fraction.trimText(price),
                ...(vat  === undefined ? {} : { vatPercent: Fraction.trimText(vat) }),
                netAmount:      Fraction.trimText(net),
                ...(gross === undefined ? {} : { grossAmount: Fraction.trimText(gross) }),
            },
        };
    }

    function buildResult(currency, { energy = '0', chargingSec = '0', parkingSec = '0', reservationSec = '0', minApplied = false, maxApplied = false, clampNet, clampGross, omitGross = false }, lineSpecs) {
        const digits       = digitsOf(currency);
        const builtLines   = lineSpecs
                                 .map(l => lineOf(l.source, l.elementIndex, l.dimension, l.raw, l.step, l.price, l.vat))
                                 .sort((a, b) => {
                                     const sA = a.json.source === 'tariff' ? 0 : 1;
                                     const sB = b.json.source === 'tariff' ? 0 : 1;
                                     if (sA !== sB) return sA - sB;
                                     if (a.json.elementIndex !== b.json.elementIndex) return a.json.elementIndex - b.json.elementIndex;
                                     return a.json.dimension < b.json.dimension ? -1 : a.json.dimension > b.json.dimension ? 1 : 0;
                                 });
        const subNet       = builtLines.reduce((s, l) => Fraction.plus(s, l.fracNet), Fraction.of('0'));
        const allHaveVAT   = builtLines.every(l => l.fracGross !== undefined);
        const subGross     = allHaveVAT ? builtLines.reduce((s, l) => Fraction.plus(s, l.fracGross), Fraction.of('0')) : undefined;
        const effectiveNet = clampNet === undefined ? subNet : Fraction.of(clampNet);
        const totalExcl    = Fraction.roundFixed(effectiveNet, digits);

        let totalIncl, totalVat;
        if (!omitGross && subGross !== undefined) {
            const effectiveGross = clampGross === undefined ? subGross : Fraction.of(clampGross);
            totalIncl = Fraction.roundFixed(effectiveGross, digits);
            totalVat  = Fraction.roundFixed(Fraction.minus(Fraction.of(totalIncl), Fraction.of(totalExcl)), digits);
        }

        return {
            currency,
            totalEnergyKWh:             Fraction.trimText(Fraction.of(energy)),
            chargingDurationSeconds:    Fraction.trimText(Fraction.of(chargingSec)),
            parkingDurationSeconds:     Fraction.trimText(Fraction.of(parkingSec)),
            reservationDurationSeconds: Fraction.trimText(Fraction.of(reservationSec)),
            subtotalExcludingVAT:       Fraction.trimText(subNet),
            ...(subGross  === undefined ? {} : { subtotalIncludingVAT: Fraction.trimText(subGross) }),
            minPriceApplied:            minApplied,
            maxPriceApplied:            maxApplied,
            totalExcludingVAT:          totalExcl,
            ...(totalIncl === undefined ? {} : { totalIncludingVAT: totalIncl, totalVAT: totalVat }),
            lines:                      builtLines.map(l => l.json),
        };
    }

    const accept = (id, description, requestObj, result, basis = BASIS, deviates) =>
        vectors.push({ id: `tariff-${id}`, description, basis, expected: 'accepted', request: canonical(requestObj), result, ...(deviates === undefined ? {} : deviation(deviates)) });

    const refuse = (id, description, requestObj, controlObj, reason, deviates) => {
        if (canonical(requestObj) === canonical(controlObj))
            fail(`tariff-${id}: the request is not changed`);
        vectors.push({ id: `tariff-${id}`, description, basis: BASIS, expected: 'refused', ...(typeof reason === 'string' ? { reason } : { reasons: reason }), request: canonical(requestObj), control: canonical(controlObj), ...(deviates === undefined ? {} : deviation(deviates)) });
    };

    // 1. Anchor on the settled EV Taler session of example A16 in the frozen run (8.214 kWh in 34 minutes at 0.59 EUR/kWh -> 4.85 EUR).
    {
        const settled  = rawRun('driver/evidence-DE_GEF_E1_1-evTaler.json').settlement;
        const startISO = new Date(Date.parse(settled.start)).toISOString();
        const endISO   = new Date(Date.parse(settled.end)).toISOString();
        const durSec   = String((Date.parse(settled.end) - Date.parse(settled.start)) / 1000);
        const req      = {
            periods: [ { startTimestamp: startISO, endTimestamp: endISO, energyKWh: dec(settled.energy) } ],
            tariff:  makeTariff([ { priceComponents: [ { type: 'ENERGY', price: dec('0.59'), vat: 0, stepSize: 1 } ] } ], { id: 'DE*GEF*T_DC' }),
        };
        const res = buildResult('EUR', { energy: settled.energy, chargingSec: durSec }, [
            { source: 'tariff', elementIndex: 0, dimension: 'ENERGY', raw: Fraction.trimText(Fraction.times(Fraction.of(settled.energy), Fraction.of('1000'))), step: '1', price: '0.59', vat: '0' },
        ]);
        anchor('the session price of example A16 under section 14.8', res.totalIncludingVAT, settled.price);
        accept('ev-taler-settlement-parity',
               `The settled EV Taler session of example A16 (${settled.energy} kWh in 34 minutes at 0.59 EUR/kWh): 4.85 EUR, matching EVTalerRates.SessionPrice.`,
               req, res);
    }

    // 2. Subdivision invariance of stepSize across multiple contiguous charging periods.
    {
        const req = {
            periods: [
                { startTimestamp: '2026-10-17T10:00:00.000Z', endTimestamp: '2026-10-17T10:20:00.000Z', energyKWh: dec('10.120') },
                { startTimestamp: '2026-10-17T10:20:00.000Z', endTimestamp: '2026-10-17T10:40:00.000Z', energyKWh: dec('5.110') },
                { startTimestamp: '2026-10-17T10:40:00.000Z', endTimestamp: '2026-10-17T11:00:00.000Z', energyKWh: dec('4.830') },
            ],
            tariff: makeTariff([
                { priceComponents: [
                    { type: 'FLAT',   price: dec('1.00'), vat: 19 },
                    { type: 'ENERGY', price: dec('0.50'), vat: 19, stepSize: 100 },
                ] },
            ]),
        };
        // Total Wh = 10120 + 5110 + 4830 = 20060 Wh -> billed once in 100 Wh increments -> 20100 Wh; FLAT billed once!
        accept('step-size-subdivision-invariance',
               'Three contiguous charging periods (10.120 + 5.110 + 4.830 = 20.060 kWh) under one ENERGY component (stepSize 100 Wh) and one FLAT fee: FLAT is billed once and stepSize quantizes the combined 20060 Wh once to 20100 Wh.',
               req,
               buildResult('EUR', { energy: '20.06', chargingSec: '3600' }, [
                   { source: 'tariff', elementIndex: 0, dimension: 'FLAT',   raw: '1',     step: undefined, price: '1.00', vat: '19' },
                   { source: 'tariff', elementIndex: 0, dimension: 'ENERGY', raw: '20060', step: '100',     price: '0.50', vat: '19' },
               ]));
    }

    // 3. 4-hour Blockiergebühr (minDuration: 14400) on a single 2-reading 5-hour session (constant ENERGY, time-sliced TIME).
    const idleControl = {
        periods: [ { startTimestamp: '2026-10-17T08:00:00.000Z', endTimestamp: '2026-10-17T13:00:00.000Z', energyKWh: dec('42.500') } ],
        tariff: makeTariff([
            { priceComponents: [ { type: 'ENERGY', price: dec('0.40'), vat: 19, stepSize: 1 }, { type: 'TIME', price: dec('6.00'), vat: 19, stepSize: 60 } ],
              restrictions:    { minDuration: 14400 } },
            { priceComponents: [ { type: 'ENERGY', price: dec('0.40'), vat: 19, stepSize: 1 } ] },
        ]),
    };
    // Wait: notice Element 0 has ENERGY (minDuration 14400) and Element 1 has ENERGY (unrestricted) — those are two different elementIndices (0 vs 1) for ENERGY!
    // In a clean OCPI Blockiergebühr tariff, Element 0 has unrestricted ENERGY (0.40/kWh) so ENERGY is always Element 0, and Element 1 has TIME (minDuration: 14400)!
    const blockierControl = {
        periods: [ { startTimestamp: '2026-10-17T08:00:00.000Z', endTimestamp: '2026-10-17T13:00:00.000Z', energyKWh: dec('42.500') } ],
        tariff: makeTariff([
            { priceComponents: [ { type: 'ENERGY', price: dec('0.40'), vat: 19, stepSize: 1 } ] },
            { priceComponents: [ { type: 'TIME',   price: dec('6.00'), vat: 19, stepSize: 60 } ],
              restrictions:    { minDuration: 14400 } },
        ]),
    };
    accept('four-hour-blockiergebuehr-two-readings',
           'Five-hour session from two OCMF readings alone: Element 0 prices ENERGY unconditionally (0.40 EUR/kWh), Element 1 prices TIME from 4 hours on (minDuration 14400 s, 6.00 EUR/h): 3600 s of blocking fee without needing an intermediate reading.',
           blockierControl,
           buildResult('EUR', { energy: '42.5', chargingSec: '18000' }, [
               { source: 'tariff', elementIndex: 0, dimension: 'ENERGY', raw: '42500', step: '1',  price: '0.40', vat: '19' },
               { source: 'tariff', elementIndex: 1, dimension: 'TIME',   raw: '3600',  step: '60', price: '6.00', vat: '19' },
           ]));

    // 4. Energy tiers (0..20 kWh at 0.35, >= 20 kWh at 0.50) in a single 35 kWh period.
    const energyTierControl = {
        periods: [ { startTimestamp: '2026-10-17T10:00:00.000Z', endTimestamp: '2026-10-17T11:00:00.000Z', energyKWh: dec('35.000') } ],
        tariff: makeTariff([
            { priceComponents: [ { type: 'ENERGY', price: dec('0.35'), vat: 19, stepSize: 1 } ], restrictions: { maxEnergy: 20000 } },
            { priceComponents: [ { type: 'ENERGY', price: dec('0.50'), vat: 19, stepSize: 1 } ], restrictions: { minEnergy: 20000 } },
            { priceComponents: [ { type: 'FLAT',   price: dec('1.00'), vat: 19 } ] },
        ]),
    };
    accept('energy-tiers-single-period',
           'Single 35 kWh charging period across a 20 kWh energy tier boundary (maxEnergy 20000 Wh at 0.35 EUR/kWh, minEnergy 20000 Wh at 0.50 EUR/kWh, plus 1.00 EUR FLAT): split deterministically in Wh.',
           energyTierControl,
           buildResult('EUR', { energy: '35', chargingSec: '3600' }, [
               { source: 'tariff', elementIndex: 0, dimension: 'ENERGY', raw: '20000', step: '1',        price: '0.35', vat: '19' },
               { source: 'tariff', elementIndex: 1, dimension: 'ENERGY', raw: '15000', step: '1',        price: '0.50', vat: '19' },
               { source: 'tariff', elementIndex: 2, dimension: 'FLAT',   raw: '1',     step: undefined,  price: '1.00', vat: '19' },
           ]));

    // 5. Day/Night ENERGY tariff in Europe/Berlin with intermediate meter reading at 20:00 local (18:00Z CEST).
    const dayNightControl = {
        timeZone: 'Europe/Berlin',
        periods: [
            { startTimestamp: '2026-10-17T17:30:00.000Z', endTimestamp: '2026-10-17T18:00:00.000Z', energyKWh: dec('12.000') },
            { startTimestamp: '2026-10-17T18:00:00.000Z', endTimestamp: '2026-10-17T19:00:00.000Z', energyKWh: dec('18.000') },
        ],
        tariff: makeTariff([
            { priceComponents: [ { type: 'ENERGY', price: dec('0.35'), vat: 19, stepSize: 1 } ],
              restrictions:    { startTime: '20:00', endTime: '06:00' } },
            { priceComponents: [ { type: 'ENERGY', price: dec('0.55'), vat: 19, stepSize: 1 } ] },
        ]),
    };
    accept('berlin-day-night-with-intermediate-reading',
           'Day/night ENERGY tariff in Europe/Berlin (20:00-06:00 local = 18:00Z CEST) with an intermediate meter reading at 18:00Z: 12 kWh at day rate (0.55) and 18 kWh at night rate (0.35).',
           dayNightControl,
           buildResult('EUR', { energy: '30', chargingSec: '5400' }, [
               { source: 'tariff', elementIndex: 1, dimension: 'ENERGY', raw: '12000', step: '1', price: '0.55', vat: '19' },
               { source: 'tariff', elementIndex: 0, dimension: 'ENERGY', raw: '18000', step: '1', price: '0.35', vat: '19' },
           ]));

    // 6. Overnight Friday window (FRIDAY 22:00-06:00) evaluated Saturday morning 02:00-03:00 local Berlin vs Sunday morning.
    {
        const fridayNightTariff = makeTariff([
            { priceComponents: [ { type: 'ENERGY', price: dec('0.25'), vat: 19, stepSize: 1 } ],
              restrictions:    { startTime: '22:00', endTime: '06:00', daysOfWeek: [ 'FRIDAY' ] } },
            { priceComponents: [ { type: 'ENERGY', price: dec('0.50'), vat: 19, stepSize: 1 } ] },
        ]);
        // 2026-10-17 is Saturday: 00:00Z-01:00Z is Saturday 02:00-03:00 CEST (previous day is FRIDAY -> matches!).
        accept('overnight-friday-on-saturday-morning',
               'Overnight restriction daysOfWeek [FRIDAY] 22:00-06:00 evaluated Saturday 2026-10-17 02:00-03:00 Europe/Berlin (00:00-01:00Z): previous local day is FRIDAY, so the Friday night rate (0.25) applies.',
               { timeZone: 'Europe/Berlin',
                 periods:  [ { startTimestamp: '2026-10-17T00:00:00.000Z', endTimestamp: '2026-10-17T01:00:00.000Z', energyKWh: dec('10.000') } ],
                 tariff:   fridayNightTariff },
               buildResult('EUR', { energy: '10', chargingSec: '3600' }, [
                   { source: 'tariff', elementIndex: 0, dimension: 'ENERGY', raw: '10000', step: '1', price: '0.25', vat: '19' },
               ]));

        // 2026-10-18 is Sunday: 00:00Z-01:00Z is Sunday 02:00-03:00 CEST (previous day is SATURDAY -> fallback 0.50!).
        accept('overnight-friday-not-on-sunday-morning',
               'The same overnight FRIDAY 22:00-06:00 tariff evaluated Sunday 2026-10-18 02:00-03:00 Europe/Berlin: previous local day is SATURDAY, so the fallback rate (0.50) applies.',
               { timeZone: 'Europe/Berlin',
                 periods:  [ { startTimestamp: '2026-10-18T00:00:00.000Z', endTimestamp: '2026-10-18T01:00:00.000Z', energyKWh: dec('10.000') } ],
                 tariff:   fridayNightTariff },
               buildResult('EUR', { energy: '10', chargingSec: '3600' }, [
                   { source: 'tariff', elementIndex: 1, dimension: 'ENERGY', raw: '10000', step: '1', price: '0.50', vat: '19' },
               ]));
    }

    // 7. DST fall-back in Europe/Berlin (2026-10-25 00:00Z to 02:00Z = 02:00 CEST through 03:00 CET = 7200 physical seconds; 02:30-03:00 occurs twice = 3600 s).
    accept('dst-fallback-ambiguous-local-hour',
           'Across the 2026-10-25 Europe/Berlin DST fall-back (00:00Z to 02:00Z, 7200 s), local 02:30-03:00 occurs twice (00:30-01:00Z CEST and 01:30-02:00Z CET): both 1800 s stretches are billed at Element 0 (3600 s total), the other two at Element 1 (3600 s total).',
           { timeZone: 'Europe/Berlin',
             periods:  [ { startTimestamp: '2026-10-25T00:00:00.000Z', endTimestamp: '2026-10-25T02:00:00.000Z', energyKWh: dec('20.000') } ],
             tariff:   makeTariff([
                 { priceComponents: [ { type: 'TIME',   price: dec('3.00'), vat: 19, stepSize: 1 } ],
                   restrictions:    { startTime: '02:30', endTime: '03:00' } },
                 { priceComponents: [ { type: 'ENERGY', price: dec('0.40'), vat: 19, stepSize: 1 },
                                      { type: 'TIME',   price: dec('1.20'), vat: 19, stepSize: 1 } ] },
             ]) },
           buildResult('EUR', { energy: '20', chargingSec: '7200' }, [
               { source: 'tariff', elementIndex: 1, dimension: 'ENERGY', raw: '20000', step: '1', price: '0.40', vat: '19' },
               { source: 'tariff', elementIndex: 1, dimension: 'TIME',   raw: '3600',  step: '1', price: '1.20', vat: '19' },
               { source: 'tariff', elementIndex: 0, dimension: 'TIME',   raw: '3600',  step: '1', price: '3.00', vat: '19' },
           ]));

    // 8. Power tiers (minPower / maxPower) + post-charging parking period (PARKING_TIME with stepSize 60 s).
    const powerParkingControl = {
        periods: [
            { startTimestamp: '2026-10-17T12:00:00.000Z', endTimestamp: '2026-10-17T12:15:00.000Z', energyKWh: dec('30.000'), powerW: 150000 },
            { startTimestamp: '2026-10-17T12:15:00.000Z', endTimestamp: '2026-10-17T12:30:00.000Z', energyKWh: dec('10.000'), powerW: 45000 },
            { startTimestamp: '2026-10-17T12:30:00.000Z', endTimestamp: '2026-10-17T13:00:05.000Z', energyKWh: 0, mode: 'parking', powerW: 0 },
        ],
        tariff: makeTariff([
            { priceComponents: [ { type: 'ENERGY', price: dec('0.65'), vat: 19, stepSize: 1 } ], restrictions: { minPower: 100000 } },
            { priceComponents: [ { type: 'ENERGY', price: dec('0.45'), vat: 19, stepSize: 1 },
                                 { type: 'PARKING_TIME', price: dec('6.00'), vat: 19, stepSize: 60 } ] },
        ]),
    };
    accept('power-tiers-and-parking-time',
           'HPC power tier (>= 100 kW at 0.65 EUR/kWh, < 100 kW at 0.45 EUR/kWh) followed by 1805 s of parking (PARKING_TIME stepSize 60 s -> 1860 s billed).',
           powerParkingControl,
           buildResult('EUR', { energy: '40', chargingSec: '1800', parkingSec: '1805' }, [
               { source: 'tariff', elementIndex: 0, dimension: 'ENERGY',       raw: '30000', step: '1',  price: '0.65', vat: '19' },
               { source: 'tariff', elementIndex: 1, dimension: 'ENERGY',       raw: '10000', step: '1',  price: '0.45', vat: '19' },
               { source: 'tariff', elementIndex: 1, dimension: 'PARKING_TIME', raw: '1805',  step: '60', price: '6.00', vat: '19' },
           ]));

    // 9 & 10. Reservation before charging, and expired reservation (RESERVATION_EXPIRES).
    accept('reservation-then-charging',
           'A 900 s reservation period (FLAT 1.50 + TIME 2.00/h under reservation: RESERVATION) followed by a 1800 s, 20 kWh charging period.',
           { periods: [
                 { startTimestamp: '2026-10-17T09:45:00.000Z', endTimestamp: '2026-10-17T10:00:00.000Z', mode: 'reservation' },
                 { startTimestamp: '2026-10-17T10:00:00.000Z', endTimestamp: '2026-10-17T10:30:00.000Z', energyKWh: dec('20.000') },
             ],
             tariff: makeTariff([
                 { priceComponents: [ { type: 'FLAT', price: dec('1.50'), vat: 19 }, { type: 'TIME', price: dec('2.00'), vat: 19, stepSize: 60 } ],
                   restrictions:    { reservation: 'RESERVATION' } },
                 { priceComponents: [ { type: 'ENERGY', price: dec('0.40'), vat: 19, stepSize: 1 } ] },
             ]) },
           buildResult('EUR', { energy: '20', chargingSec: '1800', reservationSec: '900' }, [
               { source: 'tariff', elementIndex: 0, dimension: 'FLAT',   raw: '1',     step: undefined, price: '1.50', vat: '19' },
               { source: 'tariff', elementIndex: 0, dimension: 'TIME',   raw: '900',   step: '60',      price: '2.00', vat: '19' },
               { source: 'tariff', elementIndex: 1, dimension: 'ENERGY', raw: '20000', step: '1',       price: '0.40', vat: '19' },
           ]));

    accept('reservation-expires',
           'An expired reservation (mode reservationExpires): only elements with reservation RESERVATION_EXPIRES match.',
           { periods: [ { startTimestamp: '2026-10-17T09:30:00.000Z', endTimestamp: '2026-10-17T10:00:00.000Z', mode: 'reservationExpires' } ],
             tariff:  makeTariff([
                 { priceComponents: [ { type: 'FLAT', price: dec('3.00'), vat: 19 } ], restrictions: { reservation: 'RESERVATION_EXPIRES' } },
                 { priceComponents: [ { type: 'FLAT', price: dec('1.00'), vat: 19 }, { type: 'ENERGY', price: dec('0.40'), vat: 19, stepSize: 1 } ] },
             ]) },
           buildResult('EUR', {}, [
               { source: 'tariff', elementIndex: 0, dimension: 'FLAT', raw: '1', step: undefined, price: '3.00', vat: '19' },
           ]));

    // 11. MAX_CURRENT and MIN_CURRENT dimensions across multiple periods.
    const currentDimsControl = {
        periods: [
            { startTimestamp: '2026-10-17T10:00:00.000Z', endTimestamp: '2026-10-17T10:30:00.000Z', energyKWh: dec('5.000'), currentA: 16 },
            { startTimestamp: '2026-10-17T10:30:00.000Z', endTimestamp: '2026-10-17T11:00:00.000Z', energyKWh: dec('9.000'), currentA: 29 },
        ],
        tariff: makeTariff([
            { priceComponents: [
                { type: 'ENERGY',      price: dec('0.30'), vat: 19, stepSize: 1 },
                { type: 'MAX_CURRENT', price: dec('0.10'), vat: 19, stepSize: 5 },
                { type: 'MIN_CURRENT', price: dec('0.05'), vat: 19, stepSize: 5 },
            ] },
        ]),
    };
    accept('max-and-min-current-dimensions',
           'Two periods with currentA 16 A and 29 A: MAX_CURRENT bills peak 29 A (quantized to 30 A), MIN_CURRENT bills minimum 16 A (quantized to 20 A).',
           currentDimsControl,
           buildResult('EUR', { energy: '14', chargingSec: '3600' }, [
               { source: 'tariff', elementIndex: 0, dimension: 'ENERGY',      raw: '14000', step: '1', price: '0.30', vat: '19' },
               { source: 'tariff', elementIndex: 0, dimension: 'MAX_CURRENT', raw: '29',    step: '5', price: '0.10', vat: '19' },
               { source: 'tariff', elementIndex: 0, dimension: 'MIN_CURRENT', raw: '16',    step: '5', price: '0.05', vat: '19' },
           ]));

    // 12. priceStatementElements overriding static tariff elements while preserving currency and maxPrice.
    accept('price-statement-elements-override',
           'priceStatementElements replace static tariff.elements (0.29 EUR/kWh dynamic rate instead of 0.59 EUR/kWh static rate) while preserving currency.',
           { periods: [ { startTimestamp: '2026-10-17T10:00:00.000Z', endTimestamp: '2026-10-17T10:30:00.000Z', energyKWh: dec('20.000') } ],
             tariff:  makeTariff([ { priceComponents: [ { type: 'ENERGY', price: dec('0.59'), vat: 19, stepSize: 1 } ] } ]),
             priceStatementElements: [ { priceComponents: [ { type: 'ENERGY', price: dec('0.29'), vat: 19, stepSize: 1 } ] } ] },
           buildResult('EUR', { energy: '20', chargingSec: '1800' }, [
               { source: 'tariff', elementIndex: 0, dimension: 'ENERGY', raw: '20000', step: '1', price: '0.29', vat: '19' },
           ]));

    // 13. Partial-session offer with dimension-scoped discount (opening at 18:00Z, intermediate reading at 18:00Z).
    //Wait: notice if an offer with discount applies to period 1 (from 18:00Z) and NOT period 0 (17:30-18:00Z), both have source: 'tariff', elementIndex: 0 — WAIT A SECOND!
    //CHECK THIS IN OUR IMPLEMENTATION RIGHT NOW!!
    //In period 0 (offer inactive): unitPrice is 0.50, key is ('tariff', 0, ENERGY)!
    //In period 1 (offer discount active!): unitPrice is 0.40, key in ChargingSessionCost.cs / sessionCost.ts: WAS THE BUCKET KEY ('tariff', 0, ENERGY) OR ('offer-discount', 0, ENERGY)?!
    const partialOfferDiscountReq = {
        periods: [
            { startTimestamp: '2026-10-17T17:30:00.000Z', endTimestamp: '2026-10-17T18:00:00.000Z', energyKWh: dec('10.000') },
            { startTimestamp: '2026-10-17T18:00:00.000Z', endTimestamp: '2026-10-17T19:00:00.000Z', energyKWh: dec('20.000') },
        ],
        tariff: makeTariff([
            { priceComponents: [ { type: 'FLAT', price: dec('1.00'), vat: 19 }, { type: 'ENERGY', price: dec('0.50'), vat: 19, stepSize: 1 } ] },
        ]),
        offer: makeOffer('evening-20-off-energy', {
            discount:  { percent: 20, dimensions: [ 'ENERGY' ] },
            notBefore: '2026-10-17T18:00:00.000Z',
        }),
    };
    accept('offer-partial-session-dimension-discount',
           'Offer with 20% discount on ENERGY starting at 18:00Z: 10 kWh before 18:00Z at 0.50 EUR/kWh (source tariff), 20 kWh from 18:00Z on at 0.40 EUR/kWh (source offer), FLAT (1.00 EUR) untouched by ENERGY-only discount and billed once.',
           partialOfferDiscountReq,
           buildResult('EUR', { energy: '30', chargingSec: '5400' }, [
               { source: 'tariff', elementIndex: 0, dimension: 'FLAT',   raw: '1',     step: undefined, price: '1.00', vat: '19' },
               { source: 'tariff', elementIndex: 0, dimension: 'ENERGY', raw: '10000', step: '1',       price: '0.50', vat: '19' },
               { source: 'offer',  elementIndex: 0, dimension: 'ENERGY', raw: '20000', step: '1',       price: '0.40', vat: '19' },
           ]));

    // 14 & 15. Offer with its own chargingTariff (no base tariff needed), and whole-offer discount scaling minPrice.
    const ownOfferFullControl = {
        periods: [ { startTimestamp: '2026-10-17T18:00:00.000Z', endTimestamp: '2026-10-17T19:00:00.000Z', energyKWh: dec('25.000') } ],
        offer: makeOffer('emp-flat-rate', {
            notBefore:      '2026-10-17T00:00:00.000Z',
            notAfter:       '2026-10-18T00:00:00.000Z',
            chargingTariff: {
                currency: 'EUR',
                elements: [ { priceComponents: [ { type: 'ENERGY', price: dec('0.39'), vat: 19, stepSize: 1 } ] } ],
            },
        }),
    };
    accept('offer-own-charging-tariff-without-base',
           'EMSP offer carrying its own chargingTariff (0.39 EUR/kWh, 19% VAT) covering the entire session without a base tariff.',
           ownOfferFullControl,
           buildResult('EUR', { energy: '25', chargingSec: '3600' }, [
               { source: 'offer', elementIndex: 0, dimension: 'ENERGY', raw: '25000', step: '1', price: '0.39', vat: '19' },
           ]));

    accept('offer-whole-discount-scales-min-price',
           'Offer with 25% discount across all dimensions (dimensions omitted) covering the whole session scales minPrice (4.00 net / 4.76 gross -> 3.00 net / 3.57 gross).',
           { periods: [ { startTimestamp: '2026-10-17T10:00:00.000Z', endTimestamp: '2026-10-17T10:10:00.000Z', energyKWh: dec('2.000') } ],
             tariff:  makeTariff([ { priceComponents: [ { type: 'ENERGY', price: dec('0.40'), vat: 19, stepSize: 1 } ] } ],
                                 { minPrice: { excludingVAT: dec('4.00'), includingVAT: dec('4.76') } }),
             offer:   makeOffer('all-25-off', { discount: { percent: 25 } }) },
           buildResult('EUR', { energy: '2', chargingSec: '600', minApplied: true, clampNet: '3.00', clampGross: '3.57' }, [
               { source: 'offer', elementIndex: 0, dimension: 'ENERGY', raw: '2000', step: '1', price: '0.30', vat: '19' },
           ]));

    // 16 & 17. maxPrice clamping and unknown VAT (component without vat).
    accept('max-price-clamping',
           'Large session (100 kWh at 0.50 EUR/kWh = 50.00 net / 59.50 gross) clamped to maxPrice (30.00 net / 35.70 gross).',
           { periods: [ { startTimestamp: '2026-10-17T10:00:00.000Z', endTimestamp: '2026-10-17T11:00:00.000Z', energyKWh: dec('100.000') } ],
             tariff:  makeTariff([ { priceComponents: [ { type: 'ENERGY', price: dec('0.50'), vat: 19, stepSize: 1 } ] } ],
                                 { maxPrice: { excludingVAT: dec('30.00'), includingVAT: dec('35.70') } }) },
           buildResult('EUR', { energy: '100', chargingSec: '3600', maxApplied: true, clampNet: '30.00', clampGross: '35.70' }, [
               { source: 'tariff', elementIndex: 0, dimension: 'ENERGY', raw: '100000', step: '1', price: '0.50', vat: '19' },
           ]));

    accept('unknown-vat-omits-gross-totals',
           'When a billed price component omits vat, totalExcludingVAT is calculated and totalIncludingVAT / totalVAT are omitted.',
           { periods: [ { startTimestamp: '2026-10-17T10:00:00.000Z', endTimestamp: '2026-10-17T10:30:00.000Z', energyKWh: dec('12.500') } ],
             tariff:  makeTariff([ { priceComponents: [ { type: 'ENERGY', price: dec('0.40'), stepSize: 1 } ] } ]) },
           buildResult('EUR', { energy: '12.5', chargingSec: '1800', omitGross: true }, [
               { source: 'tariff', elementIndex: 0, dimension: 'ENERGY', raw: '12500', step: '1', price: '0.40', vat: undefined },
           ]));

    // 18. ISO 4217 minor units & exact midpoint half-away-from-zero rounding (JPY 0 digits: 125.5 -> 126; BHD 3 digits: 0.5005 -> 0.501).
    accept('jpy-zero-minor-digits-half-away-from-zero',
           'JPY (0 minor-unit digits): 2.51 kWh at 50 JPY/kWh = 125.5 JPY -> rounded half away from zero to 126 JPY.',
           { periods: [ { startTimestamp: '2026-10-17T10:00:00.000Z', endTimestamp: '2026-10-17T10:30:00.000Z', energyKWh: dec('2.510') } ],
             tariff:  makeTariff([ { priceComponents: [ { type: 'ENERGY', price: 50, vat: 0, stepSize: 1 } ] } ], { currency: 'JPY' }) },
           buildResult('JPY', { energy: '2.51', chargingSec: '1800' }, [
               { source: 'tariff', elementIndex: 0, dimension: 'ENERGY', raw: '2510', step: '1', price: '50', vat: '0' },
           ]));

    accept('bhd-three-minor-digits-half-away-from-zero',
           'BHD (3 minor-unit digits): 10.01 kWh at 0.05 BHD/kWh = 0.5005 BHD -> rounded half away from zero to 0.501 BHD.',
           { periods: [ { startTimestamp: '2026-10-17T10:00:00.000Z', endTimestamp: '2026-10-17T10:30:00.000Z', energyKWh: dec('10.010') } ],
             tariff:  makeTariff([ { priceComponents: [ { type: 'ENERGY', price: dec('0.05'), vat: 0, stepSize: 1 } ] } ], { currency: 'BHD' }) },
           buildResult('BHD', { energy: '10.01', chargingSec: '1800' }, [
               { source: 'tariff', elementIndex: 0, dimension: 'ENERGY', raw: '10010', step: '1', price: '0.05', vat: '0' },
           ]));

    // ---- Refusals (19–28), each paired with a valid control request -----------------------------------------------------

    refuse('refused-ambiguous-energy-across-time',
           'Single 30 kWh period (17:30-19:00Z) crossing the 20:00 Europe/Berlin (18:00Z) day/night ENERGY rate change without an intermediate meter reading.',
           { ...dayNightControl, periods: [ { startTimestamp: '2026-10-17T17:30:00.000Z', endTimestamp: '2026-10-17T19:00:00.000Z', energyKWh: dec('30.000') } ] },
           dayNightControl,
           'ambiguous energy distribution across a time or offer boundary; an intermediate meter reading is required!');

    refuse('refused-ambiguous-time-across-energy',
           'Single 35 kWh, 1 h period where TIME starts only above 20 kWh (minEnergy 20000 Wh) without an intermediate meter reading telling when 20 kWh was reached.',
           { periods: energyTierControl.periods,
             tariff:  makeTariff([
                 { priceComponents: [ { type: 'ENERGY', price: dec('0.40'), vat: 19, stepSize: 1 }, { type: 'TIME', price: dec('3.00'), vat: 19, stepSize: 60 } ],
                   restrictions:    { minEnergy: 20000 } },
                 { priceComponents: [ { type: 'ENERGY', price: dec('0.40'), vat: 19, stepSize: 1 } ] },
             ]) },
           energyTierControl,
           'ambiguous time distribution across an energy threshold; an intermediate meter reading is required!');

    refuse('refused-missing-power',
           'Tariff element has minPower 100000 W while period omits powerW.',
           { ...powerParkingControl,
             periods: [
                 { startTimestamp: '2026-10-17T12:00:00.000Z', endTimestamp: '2026-10-17T12:15:00.000Z', energyKWh: dec('30.000') },
                 powerParkingControl.periods[1],
                 powerParkingControl.periods[2],
             ] },
           powerParkingControl,
           "missing 'powerW' required to evaluate power restrictions!");

    refuse('refused-missing-current-for-dimension',
           'Tariff element bills MAX_CURRENT while period omits currentA.',
           { ...currentDimsControl,
             periods: [
                 { startTimestamp: '2026-10-17T10:00:00.000Z', endTimestamp: '2026-10-17T10:30:00.000Z', energyKWh: dec('5.000') },
                 currentDimsControl.periods[1],
             ] },
           currentDimsControl,
           "missing 'currentA' required to bill a MAX_CURRENT price component!");

    refuse('refused-invalid-timezone',
           'Request names CET instead of an IANA region time zone.',
           { ...dayNightControl, timeZone: 'CET' },
           dayNightControl,
           "The time zone 'CET' is no time zone of a region of the IANA time zone database this reader knows!");

    refuse('refused-after-tariff-valid-until',
           'Session starts at tariff.validUntil (exclusive).',
           { periods: [ { startTimestamp: '2026-10-17T12:00:00.000Z', endTimestamp: '2026-10-17T12:30:00.000Z', energyKWh: dec('10.000') } ],
             tariff:  makeTariff([ { priceComponents: [ { type: 'ENERGY', price: dec('0.40'), vat: 19, stepSize: 1 } ] } ],
                                 { validUntil: '2026-10-17T12:00:00.000Z' }) },
           { periods: [ { startTimestamp: '2026-10-17T11:30:00.000Z', endTimestamp: '2026-10-17T12:00:00.000Z', energyKWh: dec('10.000') } ],
             tariff:  makeTariff([ { priceComponents: [ { type: 'ENERGY', price: dec('0.40'), vat: 19, stepSize: 1 } ] } ],
                                 { validUntil: '2026-10-17T12:00:00.000Z' }) },
           "is not before the tariff's validUntil");

    // The start of the session decides whether a tariff applies, of its first period, also a reservation: one beginning
    // before its validUntil and ending after it is priced whole (Achim, 2026-12-29, O10).
    quoted(SPEC, '`periods[0].startTimestamp` < `tariff.validUntil`, each when given', 'the validity of a tariff');
    for (const [ id, description, validUntil ] of [
        [ 'past-valid-until',           'One period of 30 minutes, the tariff valid until its 15th: priced whole, as it begins before the validUntil.', '2026-10-17T11:45:00.000Z' ],
        [ 'past-valid-until-at-once',   'One period of 30 minutes, the tariff valid until a millisecond after its start: priced whole.',               '2026-10-17T11:30:00.001Z' ],
    ])
        accept(id, description,
               { periods: [ { startTimestamp: '2026-10-17T11:30:00.000Z', endTimestamp: '2026-10-17T12:00:00.000Z', energyKWh: dec('10.000') } ],
                 tariff:  makeTariff([ { priceComponents: [ { type: 'ENERGY', price: dec('0.40'), vat: 19, stepSize: 1 } ] } ], { validUntil }) },
               buildResult('EUR', { energy: '10', chargingSec: '1800' }, [
                   { source: 'tariff', elementIndex: 0, dimension: 'ENERGY', raw: '10000', step: '1', price: '0.40', vat: '19' },
               ]));

    // Also where a slice begins after the validUntil: at the next period, at a local midnight (D62).
    for (const [ id, description, validUntil, seconds, ...periods ] of [
        [ 'past-valid-until-second-period', 'Two periods, the tariff valid until a time within the first: both priced, as the session begins before the validUntil.',
          '2026-10-17T11:45:00.000Z', '1800', [ '2026-10-17T11:30:00.000Z', '2026-10-17T11:50:00.000Z', '7.000' ], [ '2026-10-17T11:50:00.000Z', '2026-10-17T12:00:00.000Z', '3.000' ] ],
        [ 'past-valid-until-midnight',      'One period from 23:50 to 0:10, the tariff valid until midnight: priced whole.',
          '2026-10-18T00:00:00.000Z', '1200', [ '2026-10-17T23:50:00.000Z', '2026-10-18T00:10:00.000Z', '10.000' ] ],
        [ 'past-valid-until-next-day',      'One period from 11:00 to 2:00 of the next day, the tariff valid until noon: priced whole.',
          '2026-10-17T12:00:00.000Z', '54000', [ '2026-10-17T11:00:00.000Z', '2026-10-18T02:00:00.000Z', '10.000' ] ],
    ])
        accept(id, description,
               { periods: periods.map(([ startTimestamp, endTimestamp, energy ]) => ({ startTimestamp, endTimestamp, energyKWh: dec(energy) })),
                 tariff:  makeTariff([ { priceComponents: [ { type: 'ENERGY', price: dec('0.40'), vat: 19, stepSize: 1 } ] } ], { validUntil }) },
               buildResult('EUR', { energy: '10', chargingSec: seconds }, [
                   { source: 'tariff', elementIndex: 0, dimension: 'ENERGY', raw: '10000', step: '1', price: '0.40', vat: '19' },
               ]), BASIS);

    // A reservation counts: it begins the session (Achim, 2026-12-29), the charging after it may begin at the validUntil.
    accept('past-valid-until-reservation', 'A reservation of 15 minutes and the charging after it, the tariff valid until the charging begins: both priced, as the reservation begins the session.',
           { periods: [
                 { startTimestamp: '2026-10-17T09:45:00.000Z', endTimestamp: '2026-10-17T10:00:00.000Z', mode: 'reservation' },
                 { startTimestamp: '2026-10-17T10:00:00.000Z', endTimestamp: '2026-10-17T10:30:00.000Z', energyKWh: dec('10.000') },
             ],
             tariff: makeTariff([
                 { priceComponents: [ { type: 'TIME',   price: dec('2.00'), vat: 19, stepSize: 60 } ], restrictions: { reservation: 'RESERVATION' } },
                 { priceComponents: [ { type: 'ENERGY', price: dec('0.40'), vat: 19, stepSize: 1 } ] },
             ], { validUntil: '2026-10-17T10:00:00.000Z' }) },
           buildResult('EUR', { energy: '10', chargingSec: '1800', reservationSec: '900' }, [
               { source: 'tariff', elementIndex: 0, dimension: 'TIME',   raw: '900',   step: '60', price: '2.00', vat: '19' },
               { source: 'tariff', elementIndex: 1, dimension: 'ENERGY', raw: '10000', step: '1',  price: '0.40', vat: '19' },
           ]), BASIS);

    refuse('refused-partial-offer-without-base-tariff',
           'Offer with its own chargingTariff ends mid-session (notAfter 18:30Z) and no base tariff was supplied for 18:30-19:00Z.',
           { periods: ownOfferFullControl.periods,
             offer:   makeOffer('emp-flat-rate', {
                 notBefore:      '2026-10-17T00:00:00.000Z',
                 notAfter:       '2026-10-17T18:30:00.000Z',
                 chargingTariff: ownOfferFullControl.offer.chargingTariff,
             }) },
           ownOfferFullControl,
           'does not apply throughout the session and no base tariff was given!');

    refuse('refused-offer-currency-mismatch',
           'Base tariff currency is EUR while offer.chargingTariff currency is CHF.',
           { ...ownOfferFullControl,
             tariff: makeTariff([ { priceComponents: [ { type: 'ENERGY', price: dec('0.50'), vat: 19, stepSize: 1 } ] } ], { currency: 'EUR' }),
             offer:  makeOffer('emp-chf', {
                 chargingTariff: {
                     currency: 'CHF',
                     elements: [ { priceComponents: [ { type: 'ENERGY', price: dec('0.39'), vat: 8, stepSize: 1 } ] } ],
                 },
             }) },
           ownOfferFullControl,
           "The currency 'CHF' of the offer's chargingTariff does not match the currency 'EUR' of the base tariff!");

    refuse('refused-non-contiguous-periods',
           'Two charging periods separated by a 1-second gap.',
           { ...dayNightControl,
             periods: [
                 { startTimestamp: '2026-10-17T17:30:00.000Z', endTimestamp: '2026-10-17T17:59:59.000Z', energyKWh: dec('12.000') },
                 dayNightControl.periods[1],
             ] },
           dayNightControl,
           'contiguous charging and parking periods must match endTimestamp to next startTimestamp!');

    refuse('refused-parking-with-energy',
           'A period of mode parking carries positive energyKWh.',
           { ...powerParkingControl,
             periods: [
                 powerParkingControl.periods[0],
                 powerParkingControl.periods[1],
                 { ...powerParkingControl.periods[2], energyKWh: dec('0.500') },
             ] },
           powerParkingControl,
           "energyKWh must be 0 when mode is 'parking'!");

    // ---- The request itself, one rule after the other: a session taken, changed in one place, so that nothing but the change
    //      is wrong with it.

    quoted(SPEC, '`energyKWh` a non-negative decimal (`0` when `mode != "charging"`)', 'the energy of a period');
    quoted(SPEC, '`minDuration`/`maxDuration` with more than `7` fractional decimal places are refused', 'the precision of a duration');

    const session = (minutes, more = {}) => ({ startTimestamp: '2026-10-17T10:00:00.000Z', endTimestamp: new Date(Date.parse('2026-10-17T10:00:00.000Z') + minutes * 60000).toISOString(), energyKWh: dec('10.000'), ...more });
    const perKWh  = (more = {}) => ({ priceComponents: [ { type: 'ENERGY', price: dec('0.40'), vat: 19, stepSize: 1 } ], ...more });
    const plain   = { periods: [ session(30) ], tariff: makeTariff([ perKWh() ]) };
    const TIMESTAMP = (property) => `The '${property}' must be a UTC millisecond timestamp ('yyyy-MM-ddTHH:mm:ss.fffZ')!`;

    /** The plain session, or another control, changed in one place. */
    const refusedRequest = (id, description, change, reason, control = plain, deviates) => refuse(`refused-${id}`, description, change(control), control, reason, deviates);
    /** Its only period changed. */
    const refusedPeriod  = (id, description, more, reason, deviates) => refusedRequest(`period-${id}`, description, request => ({ ...request, periods: [ Object.fromEntries(Object.entries({ ...request.periods[0], ...more }).filter(([ , value ]) => value !== undefined)) ] }), reason, plain, deviates);

    refusedRequest('property-unknown',        "The request names a property 'comment'.",                              request => ({ ...request, comment: 'more' }),      "Unknown tariff calculation request property 'comment'!");
    refusedRequest('periods-missing',         'The request has no periods.',                                          ({ tariff }) => ({ tariff }),                      "The tariff calculation request needs 'periods' as a JSON array!");
    refusedRequest('periods-object',          'The periods are one period, not an array.',                            request => ({ ...request, periods: request.periods[0] }), "The tariff calculation request needs 'periods' as a JSON array!");
    refusedRequest('periods-empty',           'The periods are an empty array.',                                      request => ({ ...request, periods: [] }),          "The 'periods' array must contain between 1 and 1024 entries!");
    const everySecond = (count) => Array.from({ length: count }, (_, index) => ({ startTimestamp: new Date(Date.parse('2026-10-17T10:00:00.000Z') + index * 1000).toISOString(), endTimestamp: new Date(Date.parse('2026-10-17T10:00:01.000Z') + index * 1000).toISOString(), energyKWh: dec('0.01') }));
    const mostPeriods = { ...plain, periods: everySecond(1024) };
    refusedRequest('periods-1025',            '1025 periods of a second: at most 1024.',                              request => ({ ...request, periods: everySecond(1025) }), "The 'periods' array must contain between 1 and 1024 entries!", mostPeriods);
    refusedRequest('period-text',             'A period is a text.',                                                  request => ({ ...request, periods: [ 'charging' ] }), "Every entry of 'periods' must be a JSON object!");
    refusedRequest('tariff-text',             'The tariff is its identification, not the tariff.',                    request => ({ ...request, tariff: 'DE*GEF*T1' }),  "The 'tariff' must be a JSON object!");
    refusedRequest('tariff-null',             'The tariff is null.',                                                  request => ({ ...request, tariff: null }),         "The 'tariff' must be a JSON object!");
    refusedRequest('time-zone-number',        'The time zone is a number.',                                           request => ({ ...request, timeZone: 1 }),          "The 'timeZone' must be a JSON string!");
    refusedRequest('time-zone-null',          'The time zone is null.',                                               request => ({ ...request, timeZone: null }),       "The 'timeZone' must be a JSON string!");
    refusedRequest('time-zone-empty',         'The time zone is an empty text.',                                      request => ({ ...request, timeZone: '' }),         'is no time zone of a region of the IANA time zone database this reader knows!');
    refusedRequest('without-tariff-and-offer', 'Neither a tariff nor an offer is given.',                             ({ periods }) => ({ periods }),                    "At least one of a complete 'tariff' or an 'offer' with its own 'chargingTariff' is required!");
    refusedRequest('tariff-without-currency', 'The tariff names no currency.',                                        request => ({ ...request, tariff: without(request.tariff, 'currency') }), 'An effective charging tariff must have a currency and at least one element!');
    refusedRequest('tariff-without-elements', 'The tariff has no elements.',                                          request => ({ ...request, tariff: without(request.tariff, 'elements') }), 'An effective charging tariff must have a currency and at least one element!');

    // ---- A period
    refusedPeriod('property-unknown',         "The period names a property 'comment'.",                               { comment: 'more' },                                       "Unknown charging session period property 'comment'!");
    refusedPeriod('start-missing',            'The period has no startTimestamp.',                                    { startTimestamp: undefined },                             TIMESTAMP('startTimestamp'));
    refusedPeriod('end-number',               'The endTimestamp of the period is a number, milliseconds since 1970.', { endTimestamp: Date.parse('2026-10-17T10:30:00.000Z') },  TIMESTAMP('endTimestamp'));
    refusedPeriod('start-without-milliseconds', 'The startTimestamp is given in whole seconds.',                      { startTimestamp: '2026-10-17T10:00:00Z' },                TIMESTAMP('startTimestamp'));
    refusedPeriod('start-offset',             'The startTimestamp is given with an offset.',                          { startTimestamp: '2026-10-17T12:00:00.000+02:00' },       TIMESTAMP('startTimestamp'));
    refusedPeriod('end-no-day',               'The endTimestamp is on the 31st of November, which there is none of.', { endTimestamp: '2026-11-31T10:30:00.000Z' },              TIMESTAMP('endTimestamp'));
    refusedPeriod('end-hour-24',              'The endTimestamp is at 24:00.',                                        { endTimestamp: '2026-10-17T24:00:00.000Z' },              TIMESTAMP('endTimestamp'));
    refusedPeriod('start-year-0',             'The startTimestamp is in the year 0.',                                 { startTimestamp: '0000-01-01T00:00:00.000Z' },            TIMESTAMP('startTimestamp'));
    refusedPeriod('end-leap-second',          'The endTimestamp is in a leap second.',                                { endTimestamp: '2026-10-17T10:30:60.000Z' },              TIMESTAMP('endTimestamp'));
    refusedPeriod('end-before-start',         'The period ends a millisecond before it starts.',                      { endTimestamp: '2026-10-17T09:59:59.999Z' },              'Period 0: endTimestamp must not be before startTimestamp!');
    refusedPeriod('mode-unknown',             "The mode of the period is 'idle'.",                                    { mode: 'idle' },                                          "Invalid charging session period mode 'idle'!");
    refusedPeriod('mode-upper-case',          "The mode of the period is 'Charging'.",                                { mode: 'Charging' },                                      "Invalid charging session period mode 'Charging'!");
    refusedPeriod('mode-number',              'The mode of the period is the number 0.',                              { mode: 0 },                                               "Invalid charging session period mode '0'!");
    refusedPeriod('mode-null',                'The mode of the period is null.',                                      { mode: null },                                            "Invalid charging session period mode '");
    refusedPeriod('mode-digit',               "The mode of the period is the text '0'.",                              { mode: '0' },                                             "Invalid charging session period mode '0'!");
    refusedPeriod('mode-signed-digit',        "The mode of the period is the text '+0'.",                             { mode: '+0' },                                            "Invalid charging session period mode '+0'!");
    refusedPeriod('mode-two',                 "The mode of the period names two modes, 'charging, charging'.",        { mode: 'charging, charging' },                            "Invalid charging session period mode 'charging, charging'!");
    refusedPeriod('mode-untrimmed',           "The mode of the period is 'charging ', with a space after it.",        { mode: 'charging ' },                                     "Invalid charging session period mode 'charging '!");
    refusedPeriod('energy-text',              'The energy of the period is a text.',                                  { energyKWh: '10.000' },                                   "The 'energyKWh' must be a number!");
    refusedPeriod('energy-negative',          'The energy of the period is below 0.',                                 { energyKWh: dec('-0.001') },                              'Period 0: energyKWh must not be negative!');
    refusedPeriod('energy-above-decimal',     'The energy of the period is 79228162514264337593543950336, one above the largest decimal.', { energyKWh: dec('79228162514264337593543950336') }, "The 'energyKWh' exceeds Decimal range!");
    refusedPeriod('power-text',               'The power of the period is a text.',                                   { powerW: '11000' },                                       "The 'powerW' must be a number!");
    refusedPeriod('power-negative',           'The power of the period is below 0.',                                  { powerW: -1 },                                            'Period 0: powerW must not be negative!');
    refusedPeriod('current-negative',         'The current of the period is below 0.',                                { currentA: -1 },                                          'Period 0: currentA must not be negative!');

    // ---- The longest period: 366 days, a millisecond more is refused.
    const longest = { ...plain, periods: [ session(366 * 24 * 60) ] };
    refusedRequest('period-above-366-days',   'The period is a millisecond longer than 366 days.', request => ({ ...request, periods: [ { ...request.periods[0], endTimestamp: '2027-10-18T10:00:00.001Z' } ] }), 'Period 0: duration must not exceed 366 days!', longest);

    // ---- The order of periods
    const reserved = {
        periods: [ { startTimestamp: '2026-10-17T09:30:00.000Z', endTimestamp: '2026-10-17T09:45:00.000Z', mode: 'reservation' },
                   { startTimestamp: '2026-10-17T09:45:00.000Z', endTimestamp: '2026-10-17T10:00:00.000Z', mode: 'reservation' },
                   session(30) ],
        tariff:  makeTariff([ { priceComponents: [ { type: 'TIME', price: dec('2.00'), vat: 19, stepSize: 60 } ], restrictions: { reservation: 'RESERVATION' } }, perKWh() ]),
    };
    const expired  = { periods: [ { startTimestamp: '2026-10-17T09:30:00.000Z', endTimestamp: '2026-10-17T10:00:00.000Z', mode: 'reservationExpires' } ],
                       tariff:  makeTariff([ { priceComponents: [ { type: 'FLAT', price: dec('5.00'), vat: 19 } ], restrictions: { reservation: 'RESERVATION_EXPIRES' } } ]) };
    refusedRequest('reservation-expires-and-charging', 'A reservation expired, and a period of charging after it.', request => ({ ...request, periods: [ ...request.periods, session(30, { energyKWh: 0 }) ] }), "A session with mode 'reservationExpires' must consist of a single period!", expired);
    refusedRequest('reservation-after-charging', 'A reservation after the charging.', request => ({ ...request, periods: [ request.periods[2], { startTimestamp: '2026-10-17T10:30:00.000Z', endTimestamp: '2026-10-17T10:45:00.000Z', mode: 'reservation' } ] }), "Period 1: a 'reservation' period must not follow charging or parking periods!", reserved);
    refusedRequest('reservations-with-a-gap', 'Two reservations with a gap of a millisecond.', request => ({ ...request, periods: [ request.periods[0], { ...request.periods[1], startTimestamp: '2026-10-17T09:45:00.001Z' }, request.periods[2] ] }), 'Period 1: contiguous reservation periods must match endTimestamp to next startTimestamp!', reserved);
    refusedRequest('reservation-into-charging', 'A reservation ending a millisecond after the charging starts.', request => ({ ...request, periods: [ request.periods[0], { ...request.periods[1], endTimestamp: '2026-10-17T10:00:00.001Z' }, request.periods[2] ] }), 'Period 2: reservation endTimestamp must not exceed the startTimestamp of charging!', reserved);

    // ---- The elements of a price statement, in place of those of the tariff
    const stated = { ...plain, priceStatementElements: [ perKWh() ] };
    refusedRequest('statement-elements-empty', 'The elements of the price statement are an empty array.', request => ({ ...request, priceStatementElements: [] }), "The 'priceStatementElements' must be a non-empty JSON array!", stated);
    refusedRequest('statement-elements-object', 'The elements of the price statement are one element, not an array.', request => ({ ...request, priceStatementElements: perKWh() }), "The 'priceStatementElements' must be a non-empty JSON array!", stated);
    refusedRequest('statement-element-text',  'An element of the price statement is a text.', request => ({ ...request, priceStatementElements: [ 'ENERGY' ] }), "Every entry of 'priceStatementElements' must be a JSON object!", stated);
    refusedRequest('statement-elements-without-tariff', 'The elements of a price statement without the tariff they are of, an offer with a tariff of its own beside them.', request => ({ periods: request.periods, priceStatementElements: request.priceStatementElements, offer: ownOfferFullControl.offer }), "Price statement elements require a base 'tariff'!", { ...stated, periods: ownOfferFullControl.periods });

    // ---- The offer
    const discounted = { ...plain, offer: makeOffer('all-25-off', { discount: { percent: 25 } }) };
    refusedRequest('offer-text',              'The offer is its identification, not the offer.', request => ({ ...request, offer: 'all-25-off' }), "The 'offer' must be a JSON object!", discounted);
    refusedRequest('discount-without-tariff', 'An offer of a discount without the tariff it is of.', request => without(request, 'tariff'), "At least one of a complete 'tariff' or an 'offer' with its own 'chargingTariff' is required!", discounted);

    // ---- The validity of the tariff, of the session
    const fromTen = { ...plain, tariff: makeTariff([ perKWh() ], { validFrom: '2026-10-17T10:00:00.000Z', validUntil: '2026-10-17T10:30:00.000Z' }) };
    refusedRequest('before-tariff-valid-from', 'The session starts a millisecond before the validFrom of the tariff.', request => ({ ...request, periods: [ { ...request.periods[0], startTimestamp: '2026-10-17T09:59:59.999Z' } ] }), "Period 0: slice at '2026-10-17T09:59:59.999Z' is before the tariff's validFrom '2026-10-17T10:00:00.000Z'!", fromTen);
    refusedRequest('reservation-before-tariff-valid-from', 'The tariff is valid from a time within the reservation, before the charging: the reservation begins the session.', request => ({ ...request, tariff: { ...request.tariff, validFrom: '2026-10-17T09:40:00.000Z' } }), "Period 0: slice at '2026-10-17T09:30:00.000Z' is before the tariff's validFrom '2026-10-17T09:40:00.000Z'!", { ...reserved, tariff: { ...reserved.tariff, validFrom: '2026-10-17T09:30:00.000Z' } });
    const ownPrice = (more) => makeOffer('own-price', { chargingTariff: { currency: 'EUR', elements: [ { priceComponents: [ { type: 'ENERGY', price: dec('0.30'), vat: 19, stepSize: 1 } ] } ] }, ...more });
    const thenBase = { periods: [ session(15), { ...session(30), startTimestamp: '2026-10-17T10:15:00.000Z' } ], offer: ownPrice({ notAfter: '2026-10-17T10:15:00.000Z' }), tariff: makeTariff([ perKWh() ], { validFrom: '2026-10-17T10:00:00.000Z' }) };
    refusedRequest('tariff-valid-during-offer', 'An offer of its own price for the first of two periods, the tariff pricing the second valid from a time within the first: the session begins before it.', request => ({ ...request, tariff: { ...request.tariff, validFrom: '2026-10-17T10:10:00.000Z' } }), "Period 0: slice at '2026-10-17T10:00:00.000Z' is before the tariff's validFrom '2026-10-17T10:10:00.000Z'!", thenBase);
    refusedRequest('discount-of-tariff-over', 'A discount throughout the session, of a tariff that is over as the session begins.', request => ({ ...request, tariff: { ...request.tariff, validUntil: '2026-10-17T10:00:00.000Z' } }), "Period 0: slice at '2026-10-17T10:00:00.000Z' is not before the tariff's validUntil '2026-10-17T10:00:00.000Z'!", { ...discounted, tariff: makeTariff([ perKWh() ], { validUntil: '2026-10-17T10:00:00.001Z' }) });
    accept('offer-throughout-tariff-over', 'An offer of its own price throughout the session, the tariff given along with it over since the day before: its validity is not evaluated.',
           { ...plain, offer: ownPrice(), tariff: makeTariff([ perKWh() ], { validUntil: '2026-10-16T00:00:00.000Z' }) },
           buildResult('EUR', { energy: '10', chargingSec: '1800' }, [
               { source: 'offer', elementIndex: 0, dimension: 'ENERGY', raw: '10000', step: '1', price: '0.30', vat: '19' },
           ]));
    refusedRequest('tariff-valid-until-24-hours', 'The validUntil of the tariff is at 24:00.', request => ({ ...request, tariff: { ...request.tariff, validUntil: '2026-10-17T24:00:00.000Z' } }), "Invalid end of the validity '2026-10-17T24:00:00.000Z'!", fromTen);
    refusedRequest('tariff-created-24-hours', 'The tariff was created at 24:00.', request => ({ ...request, tariff: { ...request.tariff, created: '2025-12-31T24:00:00.000Z' } }), "Invalid creation timestamp '2025-12-31T24:00:00.000Z'!", fromTen);

    // ---- What a restriction or a component needs of a period
    const byCurrent = { periods: [ session(30, { currentA: 16 }) ], tariff: makeTariff([ perKWh({ restrictions: { maxCurrent: 32 } }), perKWh() ]) };
    refusedRequest('missing-current-for-restriction', 'An element has a maxCurrent, the period names no currentA.', request => ({ ...request, periods: [ session(30) ] }), "Period 0: missing 'currentA' required to evaluate current restrictions!", byCurrent);
    const leastCurrent = { periods: [ session(30, { currentA: 16 }) ], tariff: makeTariff([ { priceComponents: [ { type: 'MIN_CURRENT', price: dec('0.05'), vat: 19, stepSize: 1 } ] } ]) };
    refusedRequest('missing-current-for-min-current', 'An element bills MIN_CURRENT, the period names no currentA.', request => ({ ...request, periods: [ session(30) ] }), "Period 0: missing 'currentA' required to bill a MIN_CURRENT price component!", leastCurrent);
    // ---- The least and the greatest power, or current, of an element: the greatest is not one of it, unless both are one (O11).
    const between = (id, description, limits, given, applies) =>
        accept(id, description,
               { periods: [ session(30, given) ], tariff: makeTariff([ { priceComponents: [ { type: 'ENERGY', price: dec('0.25'), vat: 19, stepSize: 1 } ], restrictions: limits }, perKWh() ]) },
               buildResult('EUR', { energy: '10', chargingSec: '1800' }, [
                   { source: 'tariff', elementIndex: applies ? 0 : 1, dimension: 'ENERGY', raw: '10000', step: '1', price: applies ? '0.25' : '0.40', vat: '19' },
               ]));
    between('power-of-equal-limits',         'An element of minPower and maxPower 11000 W applies to a period of 11000 W.',             { minPower: 11000, maxPower: 11000 },             { powerW: 11000 },              true);
    between('power-equal-limits-written-otherwise', 'The same, minPower written 11000.0 and the power of the period 11000.00.',         { minPower: dec('11000.0'), maxPower: 11000 },    { powerW: dec('11000.00') },    true);
    between('power-above-equal-limits',      'An element of minPower and maxPower 11000 W does not apply to one of 11000.001 W.',       { minPower: 11000, maxPower: 11000 },             { powerW: dec('11000.001') },   false);
    between('power-below-equal-limits',      'An element of minPower and maxPower 11000 W does not apply to one of 10999.999 W.',       { minPower: 11000, maxPower: 11000 },             { powerW: dec('10999.999') },   false);
    between('power-zero-of-equal-limits',    'An element of minPower and maxPower 0 W applies to a period of 0 W.',                     { minPower: 0, maxPower: 0 },                     { powerW: 0 },                  true);
    between('power-at-min-power',            'An element from 10000 W up to 11000 W applies to a period of 10000 W.',                   { minPower: 10000, maxPower: 11000 },             { powerW: 10000 },              true);
    between('power-at-max-power',            'An element from 10000 W up to 11000 W does not apply to a period of 11000 W.',            { minPower: 10000, maxPower: 11000 },             { powerW: 11000 },              false);
    between('power-at-max-power-alone',      'An element of a maxPower of 11000 W and no minPower does not apply to a period of 11000 W.', { maxPower: 11000 },                           { powerW: 11000 },              false);
    between('current-of-equal-limits',       'An element of minCurrent and maxCurrent 16 A applies to a period of 16 A.',               { minCurrent: 16, maxCurrent: 16 },               { currentA: 16 },               true);
    between('current-above-equal-limits',    'An element of minCurrent and maxCurrent 16 A does not apply to one of 16.001 A.',         { minCurrent: 16, maxCurrent: 16 },               { currentA: dec('16.001') },    false);
    between('current-zero-of-equal-limits',  'An element of minCurrent and maxCurrent 0 A applies to a period of 0 A.',                 { minCurrent: 0, maxCurrent: 0 },                 { currentA: 0 },                true);
    between('current-at-max-current',        'An element from 6 A up to 16 A does not apply to a period of 16 A.',                      { minCurrent: 6, maxCurrent: 16 },                { currentA: 16 },               false);

    // ---- The least and the greatest energy, or duration, of an element: the greatest is never one of it (O12, D63).
    quoted(SPEC, '`cumulativeEnergyWh >= minEnergy` and `cumulativeEnergyWh < maxEnergy`', 'the limits of energy');
    const flatWithin = (id, description, limits, { minutes = 30, energyKWh = 0 }, applies, deviates) =>
        accept(id, description,
               { periods: [ session(minutes, { energyKWh }) ], tariff: makeTariff([ { priceComponents: [ { type: 'FLAT', price: dec('1.25'), vat: 19 } ], restrictions: limits }, { priceComponents: [ { type: 'FLAT', price: dec('2.50'), vat: 19 } ] } ]) },
               buildResult('EUR', { energy: String(energyKWh), chargingSec: String(minutes * 60) }, [
                   { source: 'tariff', elementIndex: applies ? 0 : 1, dimension: 'FLAT', raw: '1', step: undefined, price: applies ? '1.25' : '2.50', vat: '19' },
               ]),
               undefined, deviates);
    flatWithin('energy-limits-of-zero',             'An element of minEnergy and maxEnergy 0 Wh does not apply to a period without energy: 0 is not below 0.',             { minEnergy: 0, maxEnergy: 0 },             {},                              false, 'tariff-limits-of-zero');
    flatWithin('energy-limits-of-zero-charged',     'An element of minEnergy and maxEnergy 0 Wh does not apply to a period of 10 kWh.',                                    { minEnergy: 0, maxEnergy: 0 },             { energyKWh: 10 },               false);
    flatWithin('no-energy-below-max-energy',        'An element from 0 Wh up to 1 Wh applies to a period without energy.',                                                 { minEnergy: 0, maxEnergy: 1 },             {},                              true);
    flatWithin('energy-of-equal-limits',            'An element of minEnergy and maxEnergy 5000 Wh does not apply to a period of 10 kWh passing them.',                    { minEnergy: 5000, maxEnergy: 5000 },       { energyKWh: 10 },               false);
    flatWithin('duration-limits-of-zero',           'An element of minDuration and maxDuration 0 s does not apply to a period without duration: 0 is not below 0.',        { minDuration: 0, maxDuration: 0 },         { minutes: 0 },                  false, 'tariff-limits-of-zero');
    flatWithin('duration-limits-of-zero-half-hour', 'An element of minDuration and maxDuration 0 s does not apply to a period of half an hour.',                           { minDuration: 0, maxDuration: 0 },         {},                              false);
    flatWithin('no-duration-below-max-duration',    'An element from 0 s up to 1 s applies to a period without duration.',                                                 { minDuration: 0, maxDuration: 1 },         { minutes: 0 },                  true);
    flatWithin('duration-of-equal-limits',          'An element of minDuration and maxDuration 600 s does not apply to a period of half an hour passing them.',            { minDuration: 600, maxDuration: 600 },     {},                              false);

    const PRECISION = (seconds) => `Duration restriction '${seconds}' has sub-100ns precision or exceeds supported range!`;
    const lasting = (restrictions) => ({ ...plain, tariff: makeTariff([ perKWh(), { priceComponents: [ { type: 'TIME', price: dec('6.00'), vat: 19, stepSize: 1 } ], restrictions } ]) });
    refusedRequest('min-duration-8-places',   'A minDuration of 8 decimal places: 100 ns are the 7th one.', () => lasting({ minDuration: dec('600.00000001') }), PRECISION('600.00000001'), lasting({ minDuration: dec('600.0000001') }));
    refusedRequest('max-duration-8-places',   'A maxDuration of 8 decimal places.',                         () => lasting({ maxDuration: dec('600.00000001') }), PRECISION('600.00000001'), lasting({ maxDuration: dec('600.0000001') }));
    refusedRequest('min-duration-of-ages',    'A minDuration of 10^12 seconds, more than 100 ns can be counted of.',  () => lasting({ minDuration: 1000000000000 }), PRECISION('1000000000000'), lasting({ minDuration: 100000000000 }));
    refusedRequest('min-duration-above-decimal', 'A minDuration of which the count of 100 ns is no decimal any more.', () => lasting({ minDuration: dec('7922816251426433759354395033.5') }), PRECISION('7922816251426433759354395033.5'), lasting({ minDuration: 100000000000 }));

    // ---- The time of day of a restriction, written 00:00 to 23:59
    quoted(SPEC, 'The `startTime` and `endTime` of a restriction (`HH:mm`) are', 'how the times of a restriction are written');
    const daily = (restrictions) => ({ ...plain, tariff: makeTariff([ perKWh({ restrictions }) ]) });
    refusedRequest('start-time-24-hours', 'An element from 24:00 on.', () => daily({ startTime: '24:00' }), "Invalid startTime '24:00', expected HH:mm!", daily({ startTime: '00:00' }));
    refusedRequest('end-time-24-hours',   'An element until 24:00, which is written 00:00.', () => daily({ startTime: '08:00', endTime: '24:00' }), "Invalid endTime '24:00', expected HH:mm!", daily({ startTime: '08:00', endTime: '00:00' }));

    // ---- The first and the last day of the calendar
    quoted(SPEC, '`0001-01-01` and `9999-12-31`', 'the days at both ends of the calendar');
    const edge = (id, description, startTimestamp, endTimestamp, chargingSec, { elementIndex = 0, price = '0.40', ...more } = {}) =>
        accept(id, description, { ...plain, ...more, periods: [ { startTimestamp, endTimestamp, energyKWh: dec('10.000') } ] },
               buildResult('EUR', { energy: '10', chargingSec }, [ { source: 'tariff', elementIndex, dimension: 'ENERGY', raw: '10000', step: '1', price, vat: '19' } ]));
    edge('first-day', 'A session of the first half hour of the year 1.', '0001-01-01T00:00:00.000Z', '0001-01-01T00:30:00.000Z', '1800');
    edge('last-day',  'A session of the last hour of the year 9999, but its last millisecond.', '9999-12-31T23:00:00.000Z', '9999-12-31T23:59:59.999Z', '3599.999');
    edge('last-day-next-in-time-zone', 'A session of the last hour of Friday, 9999-12-31, in UTC: in Berlin it is the Saturday after it, which has a price of its own.',
         '9999-12-31T23:00:00.000Z', '9999-12-31T23:59:59.999Z', '3599.999',
         { timeZone: 'Europe/Berlin', price: '0.25',
           tariff: makeTariff([ { priceComponents: [ { type: 'ENERGY', price: dec('0.25'), vat: 19, stepSize: 1 } ], restrictions: { daysOfWeek: [ 'SATURDAY' ] } }, perKWh() ]) });

    // ---- What a decimal holds, given and calculated on the way
    quoted(SPEC, 'A number given, or calculated on the way, which it does not hold MUST be', 'the range of the arithmetic');
    refusedPeriod('energy-largest-decimal', 'The energy of the period is the largest decimal: its Wh are no decimal any more.', { energyKWh: dec('79228162514264337593543950335') },
                  'The cost of the charging session exceeds the range it can be calculated in!');
    accept('energy-beyond-int64', 'The energy of the period is 2^63 kWh, a whole number no 64 bit integer holds and a decimal does.',
           { ...plain, periods: [ session(30, { energyKWh: dec('9223372036854775808') }) ] },
           buildResult('EUR', { energy: '9223372036854775808', chargingSec: '1800' }, [
               { source: 'tariff', elementIndex: 0, dimension: 'ENERGY', raw: '9223372036854775808000', step: '1', price: '0.40', vat: '19' },
           ]));

    return vectorFile(
        `WWCP POI 3 SPECIFICATION.md, section 14.8 (${SPEC}); WWCP_POI3 ChargingSessionCost and WWCP_POI.TS calculateChargingSessionCost`,
        'Deterministic session cost calculation ("wwcp-poi-tariff-calculation/v1") over effective POI charging tariffs, price statement overrides and charging tariff offers: OCPI first-match per dimension, IANA time zones and DST transitions, energy/duration/power/current restrictions, metrological separability, stepSize quantization, VAT, minPrice/maxPrice limits and ISO 4217 minor-unit rounding.',
        { vectors: ids(vectors, 'tariffs') });

}


export { tariffVectors };
