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

import { createHash, createPublicKey, verify } from 'node:crypto';
import { RUN, SPEC, anchor, deviation, fail, without } from '../lib/config.mjs';
import { sha256, utf8 } from '../lib/crypto.mjs';
import { RAW, canonical, parseRaw } from '../lib/encoding.mjs';
import { at, ids, jsonRun, quoted, rawRun, vectorFile } from '../lib/io.mjs';
import { contractTermsRefusals, settlementRefusals } from './evtaler-refusals.mjs';


// =====================================================================================================================
//  10. The amounts of EV Taler (concepts/EVTaler.md, open point 3): what a step costs, rounded up to the minor unit of
//      its currency, and the price of a session, rounded to the nearest minor unit, half away from zero
// =====================================================================================================================
//
// Calculated here with fractions of integers, exactly: no decimal of a machine, so that a vector says what the rule
// gives, not what one implementation's numbers do. Anchored on the frozen run first: the amount of step 2 of the EV
// Taler session of example A16, and the price of its settlement statement.

/** A fraction of integers, not negative: the numbers of the amounts of EV Taler, exact. */
const Fraction = {

    of: (text) => {
        const match = /^(0|[1-9][0-9]*)(?:\.([0-9]+))?$/.exec(text) ?? fail(`'${text}' is no decimal, not negative, written without an exponent`);
        return { n: BigInt(match[1] + (match[2] ?? '')), d: 10n ** BigInt((match[2] ?? '').length) };
    },

    plus:   (a, b) => ({ n: a.n * b.d + b.n * a.d, d: a.d * b.d }),
    minus:  (a, b) => ({ n: a.n * b.d - b.n * a.d, d: a.d * b.d }),
    times:  (a, b) => ({ n: a.n * b.n,             d: a.d * b.d }),
    by:     (a, b) => ({ n: a.n * b.d,             d: a.d * b.n }),

    /** The least integer not below it. */
    ceiling: (a) => ({ n: (a.n + a.d - 1n) / a.d, d: 1n }),

    /** Rounded to the given number of decimal places, up or to the nearest, a half away from zero; written with them. */
    rounded: (a, places, up) => {
        const scaled     = a.n * 10n ** BigInt(places);
        const quotient   = scaled / a.d;
        const remainder  = scaled % a.d;
        const units      = remainder === 0n || (!up && 2n * remainder < a.d) ? quotient : quotient + 1n;
        const digits     = units.toString().padStart(places + 1, '0');
        return places === 0 ? digits : `${digits.slice(0, -places)}.${digits.slice(-places)}`;
    },

    /** As a decimal without trailing zeros, which it must be. */
    text: (a) => {
        for (let places = 0; places <= 28; places++)
            if ((a.n * 10n ** BigInt(places)) % a.d === 0n)
                return Fraction.rounded(a, places, false);
        fail(`${a.n}/${a.d} is no decimal of at most 28 places`);
    },

};

function evTalerVectors() {

    const CONCEPT  = 'libs/WWCP_POI/concepts/EVTaler.md';
    const EVIDENCE = 'driver/evidence-DE_GEF_E1_1-evTaler.json';
    const BASIS    = `${CONCEPT}, section 9 and open point 3; WWCP_POI3/EVTaler/EVTalerPricing.cs (EVTalerRates, EVTalerAmounts), WWCP_POI.TS src/evTaler/amounts.ts`;

    quoted(CONCEPT, 'recalculates it: what the step covers at the gross price of its dimension, rounded up to the minor unit of the\n  currency (open point 3)',
           'that the amount of a step is rounded up to the minor unit of the currency');
    quoted(CONCEPT, 'each billed in its step size, rounded to the nearest minor unit, half away\n  from zero',
           'that the price of a session is rounded to the nearest minor unit, half away from zero');
    quoted(CONCEPT, '**Rounding:** step amounts to the currency\'s minor unit and up, the session\'s price to the nearest minor unit,\n   half away from zero',
           'the rounding of open point 3');
    quoted(CONCEPT, 'Where the session is priced by one element without restrictions, of `ENERGY`, `TIME` and `FLAT`\n  components each at most once, and its tariff has no minimum or maximum price (`EVTalerRates`)',
           'which prices a reader recalculates');

    // The decimal digits of the minor unit (ISO 4217) of the currencies of these vectors; two of any other.
    const MINOR_UNITS = { JPY: 0, BHD: 3, CLF: 4 };
    const digitsOf    = (currency) => MINOR_UNITS[currency] ?? 2;

    const isNumber = (value) => value?.[RAW] !== undefined;
    const isObject = (value) => value !== null && typeof value === 'object' && !Array.isArray(value) && !isNumber(value);

    /** The gross rates of the simple profile of a charging tariff, priced by its elements, or why there are none. */
    function ratesOf(tariff) {

        if (tariff.minPrice !== undefined || tariff.maxPrice !== undefined)
            return { reason: 'the charging tariff has a minimum or maximum price' };

        const elements = tariff.elements ?? [];

        if (elements.length !== 1)
            return { reason: 'the session is priced by more than one element' };

        const [ element ] = elements;

        if (Object.keys(element).some(name => name !== 'priceComponents' && name !== 'restrictions') ||
            (element.restrictions !== undefined && (!isObject(element.restrictions) || Object.keys(element.restrictions).length > 0)) ||
            !Array.isArray(element.priceComponents) || element.priceComponents.length === 0)
            return { reason: 'the element of the session has restrictions' };

        const rates   = {};
        const HUNDRED = Fraction.of('100');

        for (const component of element.priceComponents) {

            if (!isObject(component) || !isNumber(component.price) ||
                Object.keys(component).some(name => name !== 'type' && name !== 'price' && name !== 'vat' && name !== 'stepSize'))
                return { reason: 'a price component is not one of the simple profile' };

            const negative = (value) => isNumber(value) && value[RAW].startsWith('-');

            if (negative(component.price) || negative(component.vat))
                return { reason: 'a price component has a negative price or a VAT outside 0..100' };

            const price = Fraction.of(component.price[RAW]);
            const vat   = isNumber(component.vat)      ? Fraction.of(component.vat[RAW])      : Fraction.of('0');
            const step  = isNumber(component.stepSize) && !negative(component.stepSize) ? Fraction.of(component.stepSize[RAW]) : undefined;

            if (vat.n > 100n * vat.d)
                return { reason: 'a price component has a negative price or a VAT outside 0..100' };

            const gross   = Fraction.by(Fraction.times(price, Fraction.plus(HUNDRED, vat)), HUNDRED);
            const stepped = step !== undefined && step.n > 0n;

            if      (component.type === 'ENERGY' && rates.energyPerKWh === undefined && stepped)                          { rates.energyPerKWh = gross; rates.energyStepWh    = step; }
            else if (component.type === 'TIME'   && rates.timePerHour  === undefined && stepped)                          { rates.timePerHour  = gross; rates.timeStepSeconds = step; }
            else if (component.type === 'FLAT'   && rates.flatFee      === undefined && component.stepSize === undefined)   rates.flatFee      = gross;
            else
                return { reason: 'a price component is not ENERGY, TIME or FLAT once each, with its step size' };

        }

        return { rates };

    }

    // Each number calculated on the way is one of System.Decimal, below 2^96 (section 7, "Numbers out of range"), or the price is refused.
    quoted(CONCEPT, 'the Wh of the kWh, the step or the settlement statement is refused', 'the range of the EV Taler amounts');
    const LARGEST = (1n << 96n) - 1n;
    const BEYOND  = 'beyond the range of a decimal';
    const beyond  = (...values) => values.some(value => value.n > LARGEST * value.d);

    /** What a step covers at the price of its dimension, rounded up to the minor unit; undefined where it is not priced. */
    function stepPriceOf(rates, currency, covers) {
        const quantity = Fraction.minus(Fraction.of(covers.to), Fraction.of(covers.from));
        const rate     = covers.unit === 'kWh' ? rates.energyPerKWh : rates.timePerHour;
        if (rate !== undefined && beyond(Fraction.times(quantity, rate)))
            return BEYOND;
        const price    = covers.unit === 'kWh' ? (rates.energyPerKWh && Fraction.times(quantity, rates.energyPerKWh))
                                               : (rates.timePerHour  && Fraction.by(Fraction.times(quantity, rates.timePerHour), Fraction.of('60')));
        return price === undefined ? undefined : Fraction.rounded(price, digitsOf(currency), true);
    }

    /** The flat fee, the energy and the time each billed in its increments, rounded to the nearest minor unit. */
    function sessionPriceOf(rates, currency, energy, durationMs) {
        const billed = (quantity, step) => Fraction.times(Fraction.ceiling(Fraction.by(quantity, step)), step);
        let price = rates.flatFee ?? Fraction.of('0');
        if (rates.energyPerKWh !== undefined) {
            const wh = Fraction.times(Fraction.of(energy), Fraction.of('1000'));
            if (beyond(wh, billed(wh, rates.energyStepWh), Fraction.times(rates.energyPerKWh, billed(wh, rates.energyStepWh))))
                return BEYOND;
        }
        if (rates.energyPerKWh !== undefined)
            price = Fraction.plus(price, Fraction.by(Fraction.times(rates.energyPerKWh, billed(Fraction.times(Fraction.of(energy), Fraction.of('1000')), rates.energyStepWh)), Fraction.of('1000')));
        if (rates.timePerHour !== undefined)
            price = Fraction.plus(price, Fraction.by(Fraction.times(rates.timePerHour, billed({ n: BigInt(durationMs), d: 1000n }, rates.timeStepSeconds)), Fraction.of('3600')));
        return Fraction.rounded(price, digitsOf(currency), false);
    }

    const vectors = [];

    const tariffOf = (text) => {
        const tariff = parseRaw(text);
        if (canonical(tariff) !== text)
            fail(`poi-evtaler.json: the charging tariff ${text} is not written with its properties in order`);
        return tariff;
    };

    const pricedBy = (text) => ratesOf(tariffOf(text)).rates ?? fail(`poi-evtaler.json: the charging tariff ${text} is not of the simple profile: ${ratesOf(tariffOf(text)).reason}`);

    /** The rates of a tariff, or why it has none. */
    function rates(id, description, currency, tariff) {
        const found = ratesOf(tariffOf(tariff));
        vectors.push(found.rates === undefined
                         ? { id, description, basis: BASIS, check: 'rates', currency, tariff, expected: 'notPriced', reason: found.reason }
                         : { id, description, basis: BASIS, check: 'rates', currency, tariff, expected: 'priced',
                             rates: Object.fromEntries(Object.entries(found.rates).map(([ name, value ]) => [ name, Fraction.text(value) ])) });
        return found;
    }

    /** What a step costs, as the amount of its order. */
    function step(id, description, currency, tariff, from, to, unit, expected) {
        const covers = { from, to, unit };
        const price  = stepPriceOf(pricedBy(tariff), currency, covers);
        if (price !== expected)
            fail(`poi-evtaler.json, ${id}: the step costs ${price}, not ${expected}`);
        vectors.push(price === BEYOND
                         ? { id, description, basis: BASIS, check: 'step', currency, tariff, covers, expected: 'notPriced', reason: `The price of what a step covers, ${from} to ${to} ${unit}, exceeds the range it can be calculated in!`, ...deviation('evtaler-price-beyond-decimal') }
                         : price === undefined
                         ? { id, description, basis: BASIS, check: 'step', currency, tariff, covers, expected: 'notPriced', reason: `The charging tariff does not price what a step covers, '${unit}'!` }
                         : { id, description, basis: BASIS, check: 'step', currency, tariff, covers, expected: 'priced', price });
        return price;
    }

    /** The price of a session. */
    function session(id, description, currency, tariff, energy, durationMs, expected) {
        const price = sessionPriceOf(pricedBy(tariff), currency, energy, durationMs);
        if (price !== expected)
            fail(`poi-evtaler.json, ${id}: the session costs ${price}, not ${expected}`);
        vectors.push(price === BEYOND
                         ? { id, description, basis: BASIS, check: 'session', currency, tariff, energy, durationMs, expected: 'notPriced', reason: 'The price of the session exceeds the range it can be calculated in!', ...deviation('evtaler-price-beyond-decimal') }
                         : { id, description, basis: BASIS, check: 'session', currency, tariff, energy, durationMs, expected: 'priced', price });
        return price;
    }

    const MINUTE = 60_000;

    // ---- The session of the run: 0.59 € a kWh, as its price statement prices DE*GEF*T_DC ---------------------------------

    const evidence  = rawRun(EVIDENCE);
    const RUN_DC    = '{"@id":"DE*GEF*T_DC","currency":"EUR","elements":[{"priceComponents":[{"price":0.59,"stepSize":1,"type":"ENERGY"}]}]}';
    const stated    = evidence.priceStatements[0].priceStatus.prices.find(price => price.chargingTariffId === 'DE*GEF*T_DC') ?? fail(`${EVIDENCE}: no price of DE*GEF*T_DC`);
    const step2     = evidence.contractTerms[1];
    const settled   = evidence.settlement;

    anchor('the elements of the price statement of the EV Taler session of the run', canonical(tariffOf(RUN_DC).elements), canonical(stated.elements));
    anchor('the currency of the settlement statement of the run', settled.currency, 'EUR');

    rates('evtaler-rates-of-the-run', 'The charging tariff DE*GEF*T_DC as the price statement of the EV Taler session of the run prices it, 0.59 € a kWh billed by the Wh: one element, without restrictions, of an ENERGY component.',
          'EUR', RUN_DC);

    anchor('the amount of step 2 of the EV Taler session of the run',
           `EUR:${step('evtaler-step-of-the-run', 'Step 2 of the EV Taler session of the run, 5 to 10 kWh at 0.59 €: 2.95 €, the amount of its order.',
                       'EUR', RUN_DC, step2.extra.wwcp.covers.from, step2.extra.wwcp.covers.to, step2.extra.wwcp.covers.unit, '2.95')}`,
           step2.amount);

    anchor('the price of the settlement statement of the run',
           session('evtaler-session-of-the-run', `The EV Taler session of the run, ${settled.energy} kWh in 34 minutes at 0.59 € a kWh: 4.84626 €, to the nearest cent 4.85 €, the price of its settlement statement.`,
                   'EUR', RUN_DC, settled.energy, Date.parse(settled.end) - Date.parse(settled.start), '4.85'),
           settled.price);

    // ---- A step: up to the minor unit ---------------------------------------------------------------------------------------

    const ENERGY_AND_TIME = '{"currency":"EUR","elements":[{"priceComponents":[{"price":0.59,"stepSize":1,"type":"ENERGY"},{"price":0.40,"stepSize":60,"type":"TIME"}]}]}';

    step('evtaler-step-half-a-cent-up',        'Half a kWh at 0.59 €: 0.295 €, rounded up 0.30 €.',                                                                        'EUR', ENERGY_AND_TIME, '5', '5.5',   'kWh', '0.30');
    step('evtaler-step-a-tenth-of-a-cent-up',  'A Wh at 0.59 € a kWh: 0.00059 €, rounded up a cent - where a session of it, to the nearest cent, costs nothing.',          'EUR', ENERGY_AND_TIME, '0', '0.001', 'kWh', '0.01');
    step('evtaler-step-just-above-a-cent',     '1.001 kWh at 0.59 €: 0.59059 €, rounded up 0.60 €.',                                                                       'EUR', ENERGY_AND_TIME, '0', '1.001', 'kWh', '0.60');
    step('evtaler-step-exact',                 'Two kWh at 0.59 €: 1.18 €, and not a cent more.',                                                                          'EUR', ENERGY_AND_TIME, '3', '5',     'kWh', '1.18');
    step('evtaler-step-an-hour',               'An hour in minutes at 0.40 € an hour: 0.40 €, and not a cent more - multiplied before divided, for no decimal holds the rate of a minute, 0.40 / 60, exactly.',
                                                                                                                                                                             'EUR', ENERGY_AND_TIME, '0', '60',    'min', '0.40');
    step('evtaler-step-three-minutes',         'Three minutes at 0.40 € an hour: 0.02 €, and not a cent more.',                                                            'EUR', ENERGY_AND_TIME, '0', '3',     'min', '0.02');
    step('evtaler-step-seven-minutes',         'Seven minutes at 0.40 € an hour: 0.0466… €, rounded up 0.05 €.',                                                           'EUR', ENERGY_AND_TIME, '0', '7',     'min', '0.05');
    step('evtaler-step-half-an-hour',          'Minutes 30 to 60 at 0.40 € an hour: 0.20 €.',                                                                              'EUR', ENERGY_AND_TIME, '30', '60',   'min', '0.20');
    step('evtaler-step-half-a-minute',         'Half a minute at 0.40 € an hour: 0.0033… €, rounded up a cent.',                                                           'EUR', ENERGY_AND_TIME, '0', '0.5',   'min', '0.01');

    step('evtaler-step-of-time-not-priced',    'Minutes of a charging tariff pricing energy alone: the tariff does not price what the step covers.',                       'EUR', RUN_DC,          '0', '15',    'min', undefined);

    const TIME_ALONE = '{"currency":"EUR","elements":[{"priceComponents":[{"price":2.40,"stepSize":60,"type":"TIME"}]}]}';

    step('evtaler-step-of-energy-not-priced',  'kWh of a charging tariff pricing time alone: the tariff does not price what the step covers.',                             'EUR', TIME_ALONE,      '0', '5',     'kWh', undefined);

    // ---- With VAT: the gross price, then rounded ------------------------------------------------------------------------------

    const WITH_VAT = '{"currency":"EUR","elements":[{"priceComponents":[{"price":1.00,"type":"FLAT","vat":19},{"price":0.50,"stepSize":1,"type":"ENERGY","vat":19},{"price":2.00,"stepSize":1,"type":"TIME","vat":7.7}]}]}';

    rates('evtaler-rates-with-vat', 'A flat fee of 1.00 €, 0.50 € a kWh, both with 19 % VAT, and 2.00 € an hour with 7.7 %: gross 1.19 €, 0.595 € and 2.154 €, not rounded.', 'EUR', WITH_VAT);

    step('evtaler-step-with-vat',              'A kWh at 0.50 € and 19 % VAT: 0.595 €, rounded up 0.60 € - a step adds no flat fee by itself.',                            'EUR', WITH_VAT,        '0', '1',     'kWh', '0.60');
    step('evtaler-step-with-vat-exact',        'Two kWh at 0.50 € and 19 % VAT: 1.19 €, and not a cent more.',                                                             'EUR', WITH_VAT,        '0', '2',     'kWh', '1.19');
    step('evtaler-step-of-time-with-vat',      'Ten minutes at 2.00 € an hour and 7.7 % VAT: 0.359 €, rounded up 0.36 €.',                                                 'EUR', WITH_VAT,        '0', '10',    'min', '0.36');

    // ---- Other minor units ----------------------------------------------------------------------------------------------------

    const YEN   = '{"currency":"JPY","elements":[{"priceComponents":[{"price":44.5,"stepSize":1,"type":"ENERGY"}]}]}';
    const DINAR = '{"currency":"BHD","elements":[{"priceComponents":[{"price":0.0455,"stepSize":1,"type":"ENERGY"}]}]}';
    const UF    = '{"currency":"CLF","elements":[{"priceComponents":[{"price":0.00125,"stepSize":1,"type":"ENERGY"}]}]}';

    step('evtaler-step-yen',                   '1.1 kWh at 44.5 ¥: 48.95 ¥, rounded up 49 ¥ - the yen has no minor unit.',                                                 'JPY', YEN,             '0', '1.1',   'kWh', '49');
    step('evtaler-step-yen-exact',             'Two kWh at 44.5 ¥: 89 ¥.',                                                                                                 'JPY', YEN,             '0', '2',     'kWh', '89');
    step('evtaler-step-dinar',                 '1.1 kWh at 0.0455 Bahraini dinar: 0.05005, rounded up 0.051 - the dinar has a thousandth.',                                'BHD', DINAR,           '0', '1.1',   'kWh', '0.051');
    step('evtaler-step-unidad-de-fomento',     '1.1 kWh at 0.00125 Unidades de Fomento: 0.001375, rounded up 0.0014 - four decimal places.',                               'CLF', UF,              '0', '1.1',   'kWh', '0.0014');

    // ---- A session: to the nearest minor unit, half away from zero --------------------------------------------------------------

    const HALVES = '{"currency":"EUR","elements":[{"priceComponents":[{"price":0.89,"stepSize":1,"type":"ENERGY"}]}]}';

    session('evtaler-session-half-up-from-even',  'Half a kWh at 0.89 €: 0.445 €, the half away from zero 0.45 € - not to the even cent, 0.44 €.',                          'EUR', HALVES,          '0.5',   0,           '0.45');
    session('evtaler-session-half-up-from-odd',   '1.5 kWh at 0.89 €: 1.335 €, the half away from zero 1.34 €.',                                                            'EUR', HALVES,          '1.5',   0,           '1.34');
    session('evtaler-session-below-half',         '0.499 kWh at 0.89 €: 0.44411 €, to the nearest cent 0.44 € - where a step of it is rounded up.',                         'EUR', HALVES,          '0.499', 0,           '0.44');
    session('evtaler-session-above-half',         '0.501 kWh at 0.89 €: 0.44589 €, to the nearest cent 0.45 €.',                                                            'EUR', HALVES,          '0.501', 0,           '0.45');
    session('evtaler-session-a-wh',               'A Wh at 0.59 € a kWh: 0.00059 €, to the nearest cent nothing - where a step of it costs a cent.',                        'EUR', RUN_DC,          '0.001', 0,           '0.00');
    session('evtaler-session-of-nothing',         'No energy in no time: 0.00 €.',                                                                                          'EUR', ENERGY_AND_TIME, '0',     0,           '0.00');
    session('evtaler-session-energy-and-time',    '7.412 kWh in 34 minutes at 0.59 € a kWh and 0.40 € an hour, billed by the Wh and the minute: 4.37308 € and 0.2266… €, 4.60 €.',
                                                                                                                                                                             'EUR', ENERGY_AND_TIME, '7.412', 34 * MINUTE, '4.60');
    session('evtaler-session-a-minute-begun',     'A second more than 34 minutes at 0.40 € an hour, billed by the minute: 35 minutes, 0.2333… €, with 7.412 kWh 4.61 €.',  'EUR', ENERGY_AND_TIME, '7.412', 34 * MINUTE + 1000, '4.61');
    session('evtaler-session-a-millisecond',      'A millisecond at 0.40 € an hour, billed by the minute: a minute, 0.0066… €, to the nearest cent 0.01 €.',                'EUR', ENERGY_AND_TIME, '0',     1,           '0.01');

    const BY_THE_KWH = '{"currency":"EUR","elements":[{"priceComponents":[{"price":0.59,"stepSize":1000,"type":"ENERGY"},{"price":2.40,"stepSize":900,"type":"TIME"}]}]}';

    session('evtaler-session-billed-in-steps',    '8.214 kWh in 34 minutes at 0.59 € a kWh billed by the kWh and 2.40 € an hour billed by the quarter of an hour: 9 kWh and 45 minutes, 5.31 € and 1.80 €.',
                                                                                                                                                                             'EUR', BY_THE_KWH,      '8.214', 34 * MINUTE, '7.11');
    session('evtaler-session-a-whole-step',       '9 kWh in 45 minutes of the same tariff: no step more, 7.11 € as well.',                                                  'EUR', BY_THE_KWH,      '9',     45 * MINUTE, '7.11');

    const BY_THREE = '{"currency":"EUR","elements":[{"priceComponents":[{"price":0.10,"stepSize":3,"type":"ENERGY"},{"price":1.00,"stepSize":7,"type":"TIME"}]}]}';

    session('evtaler-session-steps-of-three',     'A kWh in 100 seconds at 0.10 € a kWh billed by 3 Wh and 1.00 € an hour billed by 7 seconds: 1002 Wh and 105 seconds, 0.1002 € and 0.0291… €, 0.13 €.',
                                                                                                                                                                             'EUR', BY_THREE,        '1',     100_000,     '0.13');

    session('evtaler-session-with-vat',           'A flat fee of 1.00 €, 7.412 kWh at 0.50 € and 34 minutes at 2.00 € an hour, with their VAT: 1.19 €, 4.41014 € and 1.2206 €, 6.82 €.',
                                                                                                                                                                             'EUR', WITH_VAT,        '7.412', 34 * MINUTE, '6.82');
    session('evtaler-session-flat-fee-alone',     'The flat fee of a session of no energy in no time: 1.19 €.',                                                             'EUR', WITH_VAT,        '0',     0,           '1.19');

    session('evtaler-session-yen-half',           'A kWh at 44.5 ¥: the half away from zero 45 ¥ - not to the even yen, 44 ¥.',                                             'JPY', YEN,             '1',     0,           '45');
    session('evtaler-session-yen-below-half',     '0.999 kWh at 44.5 ¥: 44.4555 ¥, to the nearest yen 44 ¥.',                                                               'JPY', YEN,             '0.999', 0,           '44');
    session('evtaler-session-dinar',              '1.1 kWh at 0.0455 Bahraini dinar: 0.05005, to the nearest thousandth 0.050.',                                            'BHD', DINAR,           '1.1',   0,           '0.050');
    session('evtaler-session-dinar-half',         '0.1 kWh at 0.0455 Bahraini dinar: 0.00455, the half away from zero 0.005 - not to the even thousandth, 0.004.',
                                                                                                                                                                             'BHD', DINAR,           '0.1',   0,           '0.005');
    session('evtaler-session-unidad-de-fomento',  '1.1 kWh at 0.00125 Unidades de Fomento: 0.001375, to the nearest of four decimal places 0.0014.',                        'CLF', UF,              '1.1',   0,           '0.0014');

    // ---- Up to what a decimal holds, 2^96 - 1, and beyond it -------------------------------------------------------------------

    const TWO_EURO = '{"currency":"EUR","elements":[{"priceComponents":[{"price":2.00,"stepSize":1,"type":"ENERGY"}]}]}';

    step('evtaler-step-below-largest-decimal',    '79228162514264337593543950 kWh at 2.00 €: 158456325028528675187087900 €, which a decimal holds, with its cents.',        'EUR', TWO_EURO,        '0', '79228162514264337593543950',    'kWh', '158456325028528675187087900.00');
    step('evtaler-step-beyond-decimal',           '39614081257132168796771975168 kWh at 2.00 €: 2^96 €, one more than the largest decimal.',                              'EUR', TWO_EURO,        '0', '39614081257132168796771975168', 'kWh', BEYOND);
    step('evtaler-step-of-time-beyond-decimal',   'The largest decimal of minutes at 2.40 € an hour: multiplied before divided, no decimal any more.',                    'EUR', TIME_ALONE,      '0', '79228162514264337593543950335', 'min', BEYOND);
    session('evtaler-session-below-largest-decimal', '79228162514264337593543950.335 kWh at 0.59 €: its Wh are the largest decimal.',                                     'EUR', RUN_DC,          '79228162514264337593543950.335', 0, '46744615883415959180190930.70');
    session('evtaler-session-beyond-decimal',     '79228162514264337593543950.34 kWh at 0.59 €: its Wh are no decimal any more.',                                         'EUR', RUN_DC,          '79228162514264337593543950.34',  0, BEYOND);
    session('evtaler-session-largest-decimal',    'The largest decimal of kWh.',                                                                                          'EUR', RUN_DC,          '79228162514264337593543950335',  0, BEYOND);
    session('evtaler-session-price-beyond-decimal', '79228162514264337593543950 kWh at 2.00 €: its Wh are a decimal, not what they are multiplied with the price.',       'EUR', TWO_EURO,        '79228162514264337593543950',     0, BEYOND);

    // ---- Which prices are recalculated: the simple profile ----------------------------------------------------------------------

    const notPriced = (id, description, tariff, reason) => {
        if (rates(id, description, 'EUR', tariff).reason !== reason)
            fail(`poi-evtaler.json, ${id}: not refused for '${reason}'`);
    };

    rates('evtaler-rates-energy-and-time',   'A charging tariff of an ENERGY and a TIME component, each once with its step size: 0.59 € a kWh billed by the Wh, 0.40 € an hour billed by the minute.', 'EUR', ENERGY_AND_TIME);
    rates('evtaler-rates-empty-restrictions', 'An element with empty restrictions is one without.',
          'EUR', '{"currency":"EUR","elements":[{"priceComponents":[{"price":0.59,"stepSize":1,"type":"ENERGY"}],"restrictions":{}}]}');

    notPriced('evtaler-rates-minimum-price',  'A charging tariff with a minimum price: not recalculated.',
              '{"currency":"EUR","elements":[{"priceComponents":[{"price":0.59,"stepSize":1,"type":"ENERGY"}]}],"minPrice":{"price":1.00}}',
              'the charging tariff has a minimum or maximum price');
    notPriced('evtaler-rates-maximum-price',  'A charging tariff with a maximum price: not recalculated.',
              '{"currency":"EUR","elements":[{"priceComponents":[{"price":0.59,"stepSize":1,"type":"ENERGY"}]}],"maxPrice":{"price":50.00}}',
              'the charging tariff has a minimum or maximum price');
    notPriced('evtaler-rates-two-elements',   'A session priced by two elements: not recalculated.',
              '{"currency":"EUR","elements":[{"priceComponents":[{"price":0.59,"stepSize":1,"type":"ENERGY"}]},{"priceComponents":[{"price":0.40,"stepSize":60,"type":"TIME"}]}]}',
              'the session is priced by more than one element');
    notPriced('evtaler-rates-restrictions',   'An element with a restriction: not recalculated.',
              '{"currency":"EUR","elements":[{"priceComponents":[{"price":0.59,"stepSize":1,"type":"ENERGY"}],"restrictions":{"maxPower":50}}]}',
              'the element of the session has restrictions');
    notPriced('evtaler-rates-no-components',  'An element without price components: not recalculated.',
              '{"currency":"EUR","elements":[{"priceComponents":[]}]}',
              'the element of the session has restrictions');
    notPriced('evtaler-rates-component-of-more', 'A price component with a property the simple profile does not know: not recalculated.',
              '{"currency":"EUR","elements":[{"priceComponents":[{"price":0.59,"roundingRule":"up","stepSize":1,"type":"ENERGY"}]}]}',
              'a price component is not one of the simple profile');
    notPriced('evtaler-rates-price-as-text',  'A price component whose price is a text: not recalculated.',
              '{"currency":"EUR","elements":[{"priceComponents":[{"price":"0.59","stepSize":1,"type":"ENERGY"}]}]}',
              'a price component is not one of the simple profile');
    notPriced('evtaler-rates-negative-price', 'A price component with a negative price: not recalculated.',
              '{"currency":"EUR","elements":[{"priceComponents":[{"price":-0.59,"stepSize":1,"type":"ENERGY"}]}]}',
              'a price component has a negative price or a VAT outside 0..100');
    notPriced('evtaler-rates-vat-above-100',  'A price component with a VAT of more than 100 %: not recalculated.',
              '{"currency":"EUR","elements":[{"priceComponents":[{"price":0.59,"stepSize":1,"type":"ENERGY","vat":100.5}]}]}',
              'a price component has a negative price or a VAT outside 0..100');
    notPriced('evtaler-rates-energy-twice',   'Two ENERGY components: not recalculated.',
              '{"currency":"EUR","elements":[{"priceComponents":[{"price":0.59,"stepSize":1,"type":"ENERGY"},{"price":0.10,"stepSize":1,"type":"ENERGY"}]}]}',
              'a price component is not ENERGY, TIME or FLAT once each, with its step size');
    notPriced('evtaler-rates-energy-without-step-size', 'An ENERGY component without its step size: not recalculated.',
              '{"currency":"EUR","elements":[{"priceComponents":[{"price":0.59,"type":"ENERGY"}]}]}',
              'a price component is not ENERGY, TIME or FLAT once each, with its step size');
    notPriced('evtaler-rates-step-size-of-zero', 'A TIME component with a step size of 0: not recalculated.',
              '{"currency":"EUR","elements":[{"priceComponents":[{"price":0.40,"stepSize":0,"type":"TIME"}]}]}',
              'a price component is not ENERGY, TIME or FLAT once each, with its step size');
    notPriced('evtaler-rates-flat-with-step-size', 'A FLAT component with a step size: not recalculated.',
              '{"currency":"EUR","elements":[{"priceComponents":[{"price":1.00,"stepSize":1,"type":"FLAT"}]}]}',
              'a price component is not ENERGY, TIME or FLAT once each, with its step size');
    notPriced('evtaler-rates-parking-time',   'A PARKING_TIME component: not recalculated.',
              '{"currency":"EUR","elements":[{"priceComponents":[{"price":0.59,"stepSize":1,"type":"ENERGY"},{"price":1.00,"stepSize":60,"type":"PARKING_TIME"}]}]}',
              'a price component is not ENERGY, TIME or FLAT once each, with its step size');

    // ---- Other EV Taler data structures (concepts/EVTaler.md 5-7, 9): PayURI, Step, SignedMeterValue, ContractTerms, Settlement ----

    const EVIDENCE_BASIS = `${CONCEPT}, sections 5 to 7; WWCP_POI3/EVTaler/*.cs, WWCP_POI.TS src/evTaler/*.ts`;
    const TRUST_ANCHOR   = 'published/QA-trustAnchor-mldsa.txt';
    const EVIDENCE_AT    = evidence.sessionStarted;
    const EVSE_ID        = evidence.EVSEId;
    const MERCHANT_URL   = 'https://taler.gef.example/instances/de-gef/';

    // Anchor both OCMF signed meter values of the frozen run with node:crypto alone (P-256 DER signature over payload)
    // and verify the settlement statement's ML-DSA-65 signature is present and anchored on the run's readings.
    function verifyRunOCMF(mv, expectedSerial, expectedEnergy, expectedTimestamp) {
        const text  = Buffer.from(mv.signedMeterData, 'base64').toString('utf8');
        const parts = text.split('|');
        if (parts.length !== 3 || parts[0] !== 'OCMF')
            fail(`${EVIDENCE}: signedMeterData is no OCMF`);
        const sig   = JSON.parse(parts[2]);
        const key   = createPublicKey({ key: Buffer.from(mv.publicKey, 'base64'), format: 'der', type: 'spki' });
        if (!verify('sha256', Buffer.from(parts[1], 'utf8'), key, Buffer.from(sig.SD, 'hex')))
            fail(`${EVIDENCE}: OCMF P-256 signature does not verify`);
        const payload = JSON.parse(parts[1]);
        const rd      = payload.RD[0];
        const isoTime = rd.TM.split(' ')[0].replace(',', '.').replace('+0000', 'Z');
        anchor('OCMF meter serial', payload.MS, expectedSerial);
        anchor('OCMF energy reading', String(rd.RV), expectedEnergy);
        anchor('OCMF timestamp', isoTime, expectedTimestamp);
        return { meterSerialNumber: payload.MS, energy: String(rd.RV), timestamp: isoTime };
    }

    const startReading = verifyRunOCMF(settled.meterValues[0], 'DCM-2026-001-1', '1234.567', settled.start);
    const endReading   = verifyRunOCMF(settled.meterValues[1], 'DCM-2026-001-1', '1242.781', settled.end);
    anchor('step 2 startMeterValue equals settlement start meterValue', canonical(step2.extra.wwcp.startMeterValue), canonical(settled.meterValues[0]));

    const meterKeyId = createHash('sha256').update(Buffer.from(settled.meterValues[0].publicKey, 'base64')).digest('hex');

    // 1. EVTalerPayURI
    const payURIs = [
        {
            id: 'evtaler-payuri-prefix-claim-fragment',
            description: 'A taler://pay URI with prefix path, session, claim token and fragment, verified against the merchant.',
            basis: EVIDENCE_BASIS,
            uri: 'taler://pay/taler.gef.example/instances/de-gef/2026.309-01GEF1/sess-1?c=CLAIM123#wifi',
            merchantBaseURL: MERCHANT_URL,
            expected: 'accepted',
            parsed: { merchantBaseURL: MERCHANT_URL, orderId: '2026.309-01GEF1', sessionId: 'sess-1', claimToken: 'CLAIM123' },
        },
        {
            id: 'evtaler-payuri-uppercase-scheme-and-host',
            description: 'Uppercase scheme and host (as QR codes write them) with empty session: host normalized to lowercase, verified against the merchant.',
            basis: EVIDENCE_BASIS,
            uri: 'TALER://PAY/TALER.GEF.EXAMPLE/instances/de-gef/2026.309-01GEF1/',
            merchantBaseURL: MERCHANT_URL,
            expected: 'accepted',
            parsed: { merchantBaseURL: MERCHANT_URL, orderId: '2026.309-01GEF1' },
        },
        {
            id: 'evtaler-payuri-root-merchant',
            description: 'A taler://pay URI of a merchant without prefix path.',
            basis: EVIDENCE_BASIS,
            uri: 'taler://pay/taler.gef.example/2026.309-01GEF1/s1',
            merchantBaseURL: 'https://taler.gef.example/',
            expected: 'accepted',
            parsed: { merchantBaseURL: 'https://taler.gef.example/', orderId: '2026.309-01GEF1', sessionId: 's1' },
        },
        {
            id: 'evtaler-payuri-other-query-param',
            description: 'Other query parameters besides c= are ignored; claim token extracted.',
            basis: EVIDENCE_BASIS,
            uri: 'taler://pay/taler.gef.example/instances/de-gef/2026.309-01GEF1/?foo=bar&c=TOK1',
            merchantBaseURL: MERCHANT_URL,
            expected: 'accepted',
            parsed: { merchantBaseURL: MERCHANT_URL, orderId: '2026.309-01GEF1', claimToken: 'TOK1' },
        },
        {
            id: 'evtaler-payuri-http',
            description: 'taler+http:// is refused: EV Taler offers require HTTPS.',
            basis: EVIDENCE_BASIS,
            uri: 'taler+http://taler.gef.example/instances/de-gef/2026.309-01GEF1/',
            expected: 'refused',
            reason: 'An EV Taler offer is paid at a merchant reached with HTTPS: taler+http:// is refused!',
        },
        {
            id: 'evtaler-payuri-wrong-scheme',
            description: 'An https:// URL is no taler://pay URI.',
            basis: EVIDENCE_BASIS,
            uri: 'https://taler.gef.example/instances/de-gef/2026.309-01GEF1/',
            expected: 'refused',
            reason: "'https://taler.gef.example/instances/de-gef/2026.309-01GEF1/' is no taler://pay URI!",
        },
        {
            id: 'evtaler-payuri-too-short',
            description: 'Missing trailing slash for session (only host and order).',
            basis: EVIDENCE_BASIS,
            uri: 'taler://pay/taler.gef.example/2026.309-01GEF1',
            expected: 'refused',
            reason: "A taler://pay URI names the merchant's host, maybe a path, the order, and GNU Taler's session, maybe empty!",
        },
        {
            id: 'evtaler-payuri-empty-segment',
            description: 'An empty path segment before the order is refused.',
            basis: EVIDENCE_BASIS,
            uri: 'taler://pay/taler.gef.example//2026.309-01GEF1/',
            expected: 'refused',
            reason: "A taler://pay URI names the merchant's host, maybe a path, the order, and GNU Taler's session, maybe empty!",
        },
        {
            id: 'evtaler-payuri-empty-claim-token',
            description: 'An empty claim token (c=) is refused.',
            basis: EVIDENCE_BASIS,
            uri: 'taler://pay/taler.gef.example/instances/de-gef/2026.309-01GEF1/?c=',
            expected: 'refused',
            reason: 'A taler://pay URI names at most one claim token, not empty!',
        },
        {
            id: 'evtaler-payuri-two-claim-tokens',
            description: 'Two claim tokens (c=A&c=B) are refused.',
            basis: EVIDENCE_BASIS,
            uri: 'taler://pay/taler.gef.example/instances/de-gef/2026.309-01GEF1/?c=A&c=B',
            expected: 'refused',
            reason: 'A taler://pay URI names at most one claim token, not empty!',
        },
        {
            id: 'evtaler-payuri-wrong-merchant-host',
            description: 'A taler://pay URI naming another merchant host is refused against the operator merchant.',
            basis: EVIDENCE_BASIS,
            uri: 'taler://pay/evil.example/instances/de-gef/2026.309-01GEF1/',
            merchantBaseURL: MERCHANT_URL,
            expected: 'refused',
            reason: "The offer is one of the merchant 'https://evil.example/instances/de-gef/', not of the operator's 'https://taler.gef.example/instances/de-gef/'!",
        },
        {
            id: 'evtaler-payuri-wrong-merchant-path-case',
            description: 'A taler://pay URI whose merchant path differs in case is refused (path is case-sensitive).',
            basis: EVIDENCE_BASIS,
            uri: 'taler://pay/taler.gef.example/instances/DE-GEF/2026.309-01GEF1/',
            merchantBaseURL: MERCHANT_URL,
            expected: 'refused',
            reason: "The offer is one of the merchant 'https://taler.gef.example/instances/DE-GEF/', not of the operator's 'https://taler.gef.example/instances/de-gef/'!",
        },
    ];

    // 2. EVTalerStep (extra.wwcp)
    // Every patch must name an existing document and change it, as refusalVectors() guards its patches.
    const stepRef = (pointer, patch = []) => {
        const document = at(evidence, pointer);
        for (const operation of patch) {
            if (operation.op === 'add') {
                const parentPointer = operation.path.slice(0, operation.path.lastIndexOf('/'));
                if (parentPointer.length > 0)
                    at(document, parentPointer);
                continue;
            }
            const before = at(document, operation.path);
            if (operation.op === 'replace' && JSON.stringify(before) === JSON.stringify(operation.value))
                fail(`${EVIDENCE}${pointer}${operation.path}: the patch changes nothing`);
        }
        return { file: EVIDENCE, pointer, patch };
    };
    const steps = [
        {
            id: 'evtaler-step-doc-1-of-the-run',
            description: 'Step 1 of the EV Taler session of the run (0 to 5 kWh, no previousOrderId, no startMeterValue).',
            basis: EVIDENCE_BASIS,
            document: stepRef('/contractTerms/0/extra/wwcp'),
            expected: 'accepted',
            canonical: canonical(evidence.contractTerms[0].extra.wwcp),
        },
        {
            id: 'evtaler-step-doc-2-of-the-run',
            description: 'Step 2 of the EV Taler session of the run (5 to 10 kWh, with previousOrderId and startMeterValue).',
            basis: EVIDENCE_BASIS,
            document: stepRef('/contractTerms/1/extra/wwcp'),
            expected: 'accepted',
            canonical: canonical(step2.extra.wwcp),
        },
        {
            id: 'evtaler-step-doc-unknown-property',
            description: 'A step naming an unknown property is refused.',
            basis: EVIDENCE_BASIS,
            document: stepRef('/contractTerms/0/extra/wwcp', [ { op: 'add', path: '/note', value: 'x' } ]),
            expected: 'refused',
            reason: "A step of an EV Taler session has no 'note'!",
        },
        {
            id: 'evtaler-step-doc-wrong-context',
            description: 'A step with another JSON-LD context is refused.',
            basis: EVIDENCE_BASIS,
            document: stepRef('/contractTerms/0/extra/wwcp', [ { op: 'replace', path: '/@context', value: 'https://open.charging.cloud/contexts/wwcp/roamingNetwork/evTalerStep/v99' } ]),
            expected: 'refused',
            reason: "The JSON-LD context of a step of an EV Taler session must be 'https://open.charging.cloud/contexts/wwcp/roamingNetwork/evTalerStep/v1'!",
        },
        {
            id: 'evtaler-step-doc-step-zero',
            description: 'A step numbered 0 is refused.',
            basis: EVIDENCE_BASIS,
            document: stepRef('/contractTerms/0/extra/wwcp', [ { op: 'replace', path: '/step', value: 0 } ]),
            expected: 'refused',
            reason: 'The number of a step is an integer from 1 on!',
        },
        {
            id: 'evtaler-step-doc-noncanonical-session-id',
            description: 'A 22-character sessionId with non-zero unused bits in its last base64url character is refused (WWCP_POI a3f5c2e).',
            basis: EVIDENCE_BASIS,
            document: stepRef('/contractTerms/0/extra/wwcp', [ { op: 'replace', path: '/sessionId', value: 'kq3Vd0sY0f9hJ2bW8Qm1tB' } ]),
            expected: 'refused',
            reason: 'The session of a step is 128 bits, base64url without padding: 22 characters!',
        },
        {
            id: 'evtaler-step-doc-step1-with-previous',
            description: 'Step 1 naming a previousOrderId is refused.',
            basis: EVIDENCE_BASIS,
            document: stepRef('/contractTerms/0/extra/wwcp', [ { op: 'add', path: '/previousOrderId', value: '2026.309-00GEF1' } ]),
            expected: 'refused',
            reason: 'Every step after the first one, and only those, names the order of the step before!',
        },
        {
            id: 'evtaler-step-doc-step1-from-nonzero',
            description: 'Step 1 not starting at 0 is refused.',
            basis: EVIDENCE_BASIS,
            document: stepRef('/contractTerms/0/extra/wwcp', [ { op: 'replace', path: '/covers/from', value: '1' } ]),
            expected: 'refused',
            reason: 'Step 1 covers from the start of the session, from 0!',
        },
        {
            id: 'evtaler-step-doc-step1-with-meter-value',
            description: 'Step 1 carrying a startMeterValue is refused.',
            basis: EVIDENCE_BASIS,
            document: stepRef('/contractTerms/0/extra/wwcp', [ { op: 'add', path: '/startMeterValue', value: settled.meterValues[0] } ]),
            expected: 'refused',
            reason: 'Every step after the first one, and only those, names the signed meter value at the start of the session!',
        },
        {
            id: 'evtaler-step-doc-step2-without-previous',
            description: 'Step 2 omitting previousOrderId is refused.',
            basis: EVIDENCE_BASIS,
            document: stepRef('/contractTerms/1/extra/wwcp', [ { op: 'remove', path: '/previousOrderId' } ]),
            expected: 'refused',
            reason: 'Every step after the first one, and only those, names the order of the step before!',
        },
        {
            id: 'evtaler-step-doc-step2-without-meter-value',
            description: 'Step 2 omitting startMeterValue is refused.',
            basis: EVIDENCE_BASIS,
            document: stepRef('/contractTerms/1/extra/wwcp', [ { op: 'remove', path: '/startMeterValue' } ]),
            expected: 'refused',
            reason: 'Every step after the first one, and only those, names the signed meter value at the start of the session!',
        },
        {
            id: 'evtaler-step-doc-bad-price-statement',
            description: 'A step whose priceStatement digest is not 64 lowercase hex digits is refused.',
            basis: EVIDENCE_BASIS,
            document: stepRef('/contractTerms/0/extra/wwcp', [ { op: 'replace', path: '/priceStatement', value: 'NOT-A-DIGEST' } ]),
            expected: 'refused',
            reason: 'The price statement of a step is its digest: 64 lowercase hexadecimal digits!',
        },
        {
            id: 'evtaler-step-doc-covers-reversed',
            description: 'A step whose covers has from equal to to is refused.',
            basis: EVIDENCE_BASIS,
            document: stepRef('/contractTerms/0/extra/wwcp', [ { op: 'replace', path: '/covers/to', value: '0' } ]),
            expected: 'refused',
            reason: "A step covers from less than to, in 'kWh' or 'min'!",
        },
        {
            id: 'evtaler-step-doc-covers-bad-unit',
            description: 'A step whose covers unit is neither kWh nor min is refused.',
            basis: EVIDENCE_BASIS,
            document: stepRef('/contractTerms/0/extra/wwcp', [ { op: 'replace', path: '/covers/unit', value: 'Wh' } ]),
            expected: 'refused',
            reason: "A step covers from less than to, in 'kWh' or 'min'!",
        },
    ];

    // 3. EVTalerSignedMeterValue (verified against the stationProof of the run with an OCMF verifier)
    const tamperedOcmfText = Buffer.from(settled.meterValues[0].signedMeterData, 'base64').toString('utf8').replace('1234.567', '1234.568');
    const tamperedOcmfB64  = Buffer.from(tamperedOcmfText, 'utf8').toString('base64');

    // The publicKey as OCPP stations send it after the application note of the Open Charge Alliance: the Base64 of the
    // text "oca:base16:asn1:" followed by the DER in Base16 (5.6, WWCP_POI bceb020). It is not signed: the OCMF signature
    // covers the signed meter data alone, so the value of the run with its key so written is verified as it is.
    const OCA_PREFIX = quoted('libs/WWCP_POI/concepts/EVTaler.md', 'of the text `oca:base16:asn1:` followed by that DER in Base16', 'the publicKey of a signed meter value in the form of the OCA') && 'oca:base16:asn1:';
    const ocaKey     = (text) => Buffer.from(`${OCA_PREFIX}${text}`, 'ascii').toString('base64');
    const meterDER   = Buffer.from(settled.meterValues[0].publicKey, 'base64');
    if (createPublicKey({ key: meterDER, format: 'der', type: 'spki' }).asymmetricKeyType !== 'ec')
        fail('the publicKey of the signed meter value at the start of the run is no longer the DER of an EC key');
    const OCA_INVALID = 'The public key of a signed meter value in the form "oca:base16:asn1:" must give its DER in Base16!';
    const ocaVector  = (id, description, publicKey, outcome) => ({
        id, description, basis: EVIDENCE_BASIS, evidenceFile: EVIDENCE, trustAnchor: TRUST_ANCHOR, at: EVIDENCE_AT, evseId: EVSE_ID,
        document: stepRef('/settlement/meterValues/0', [ { op: 'replace', path: '/publicKey', value: publicKey } ]),
        ...outcome,
    });
    const signedMeterValues = [
        {
            id: 'evtaler-meter-start-of-the-run',
            description: 'The OCMF signed meter value at the start of the run, verified against the station proof.',
            basis: EVIDENCE_BASIS,
            evidenceFile: EVIDENCE,
            trustAnchor: TRUST_ANCHOR,
            at: EVIDENCE_AT,
            evseId: EVSE_ID,
            document: stepRef('/settlement/meterValues/0'),
            expected: 'accepted',
            verified: { keyId: meterKeyId, signedBy: 'DE*GEF*M1*1', ...startReading },
        },
        {
            id: 'evtaler-meter-end-of-the-run',
            description: 'The OCMF signed meter value at the end of the run, verified against the station proof.',
            basis: EVIDENCE_BASIS,
            evidenceFile: EVIDENCE,
            trustAnchor: TRUST_ANCHOR,
            at: EVIDENCE_AT,
            evseId: EVSE_ID,
            document: stepRef('/settlement/meterValues/1'),
            expected: 'accepted',
            verified: { keyId: meterKeyId, signedBy: 'DE*GEF*M1*1', ...endReading },
        },
        {
            id: 'evtaler-meter-unknown-property',
            description: 'A signed meter value naming an unknown property is refused.',
            basis: EVIDENCE_BASIS,
            evidenceFile: EVIDENCE,
            trustAnchor: TRUST_ANCHOR,
            at: EVIDENCE_AT,
            evseId: EVSE_ID,
            document: stepRef('/settlement/meterValues/0', [ { op: 'add', path: '/note', value: 'x' } ]),
            expected: 'refused',
            reason: "A signed meter value has no 'note'!",
        },
        {
            id: 'evtaler-meter-noncanonical-base64',
            description: 'Non-canonical Base64 in signedMeterData (leading whitespace) is refused.',
            basis: EVIDENCE_BASIS,
            evidenceFile: EVIDENCE,
            trustAnchor: TRUST_ANCHOR,
            at: EVIDENCE_AT,
            evseId: EVSE_ID,
            document: stepRef('/settlement/meterValues/0', [ { op: 'replace', path: '/signedMeterData', value: ` ${settled.meterValues[0].signedMeterData}` } ]),
            expected: 'refused',
            reason: 'The signed meter data must be nonempty canonical Base64!',
        },
        {
            id: 'evtaler-meter-untrimmed-encoding',
            description: 'An encodingMethod with surrounding whitespace is refused.',
            basis: EVIDENCE_BASIS,
            evidenceFile: EVIDENCE,
            trustAnchor: TRUST_ANCHOR,
            at: EVIDENCE_AT,
            evseId: EVSE_ID,
            document: stepRef('/settlement/meterValues/0', [ { op: 'replace', path: '/encodingMethod', value: ' OCMF ' } ]),
            expected: 'refused',
            reason: 'The encoding method of a signed meter value must be a nonempty text without surrounding whitespace!',
        },
        {
            id: 'evtaler-meter-noncanonical-pubkey',
            description: 'Non-canonical Base64 in publicKey is refused.',
            basis: EVIDENCE_BASIS,
            evidenceFile: EVIDENCE,
            trustAnchor: TRUST_ANCHOR,
            at: EVIDENCE_AT,
            evseId: EVSE_ID,
            document: stepRef('/settlement/meterValues/0', [ { op: 'replace', path: '/publicKey', value: `${settled.meterValues[0].publicKey} ` } ]),
            expected: 'refused',
            reason: 'The public key of a signed meter value must be nonempty canonical Base64!',
        },
        {
            id: 'evtaler-meter-wrong-pubkey',
            description: 'A signed meter value naming a publicKey not in the station proof is refused.',
            basis: EVIDENCE_BASIS,
            evidenceFile: EVIDENCE,
            trustAnchor: TRUST_ANCHOR,
            at: EVIDENCE_AT,
            evseId: EVSE_ID,
            document: stepRef('/settlement/meterValues/0', [ { op: 'replace', path: '/publicKey', value: 'AQIDBA==' } ]),
            expected: 'refused',
            reason: "The proof gives no measurement public key of the meter of the EVSE 'DE*GEF*E1*1' or of its station that is the one of the signed meter value!",
        },
        ocaVector('evtaler-meter-oca-key',           'The signed meter value at the start of the run naming its key as the OCA writes it, "oca:base16:asn1:" and the DER in lowercase Base16: the same key.',
                  ocaKey(meterDER.toString('hex')),               { expected: 'accepted', verified: { keyId: meterKeyId, signedBy: 'DE*GEF*M1*1', ...startReading } }),
        ocaVector('evtaler-meter-oca-key-uppercase', 'The signed meter value at the start of the run naming its key as the OCA writes it, the DER in uppercase Base16: the same key.',
                  ocaKey(meterDER.toString('hex').toUpperCase()), { expected: 'accepted', verified: { keyId: meterKeyId, signedBy: 'DE*GEF*M1*1', ...startReading } }),
        ocaVector('evtaler-meter-oca-key-other',     'The signed meter value at the start of the run naming, as the OCA writes it, the bytes 01 02 03 04, a key the proof does not give.',
                  ocaKey('01020304'),                             { expected: 'refused', reason: "The proof gives no measurement public key of the meter of the EVSE 'DE*GEF*E1*1' or of its station that is the one of the signed meter value!" }),
        ocaVector('evtaler-meter-oca-key-empty',     'A publicKey of "oca:base16:asn1:" alone, without a DER.',
                  ocaKey(''),                                     { expected: 'refused', reason: OCA_INVALID }),
        ocaVector('evtaler-meter-oca-key-odd',       'A publicKey of "oca:base16:asn1:" and the DER in Base16 without its last digit: an odd number of digits.',
                  ocaKey(meterDER.toString('hex').slice(0, -1)),  { expected: 'refused', reason: OCA_INVALID }),
        ocaVector('evtaler-meter-oca-key-not-hex',   'A publicKey of "oca:base16:asn1:" and the DER in Base16 whose first two digits are "zz".',
                  ocaKey(`zz${meterDER.toString('hex').slice(2)}`), { expected: 'refused', reason: OCA_INVALID }),
        {
            id: 'evtaler-meter-tampered-signature',
            description: 'A signed meter value whose OCMF payload was altered after signing is refused by the verifier.',
            basis: EVIDENCE_BASIS,
            evidenceFile: EVIDENCE,
            trustAnchor: TRUST_ANCHOR,
            at: EVIDENCE_AT,
            evseId: EVSE_ID,
            document: stepRef('/settlement/meterValues/0', [ { op: 'replace', path: '/signedMeterData', value: tamperedOcmfB64 } ]),
            expected: 'refused',
            reason: `The signed meter value is not verified with the key '${meterKeyId}' of 'DE*GEF*M1*1':`,
        },
    ];

    // 4. EVTalerContractTerms (step 1 and step 2 chained against the stationProof and priceStatements of the run)
    const contractTerms = [
        {
            id: 'evtaler-terms-step1-of-the-run',
            description: 'Step 1 contract terms of the run (0 to 5 kWh, EUR:3.95 = 2.95 step + 1.00 reserve) verified with matching taler://pay URI.',
            basis: EVIDENCE_BASIS,
            evidenceFile: EVIDENCE,
            trustAnchor: TRUST_ANCHOR,
            at: EVIDENCE_AT,
            evseId: EVSE_ID,
            stepIndex: 0,
            payURI: 'taler://pay/taler.gef.example/instances/de-gef/2026.309-01GEF1/',
            document: stepRef('/contractTerms/0'),
            expected: 'accepted',
            verified: { orderId: '2026.309-01GEF1', currency: 'EUR', amount: '3.95', amountCheck: 'exact', stepPrice: '2.95', flatFee: '0.00', reserve: '1.00' },
        },
        {
            id: 'evtaler-terms-step2-of-the-run',
            description: 'Step 2 contract terms of the run (5 to 10 kWh, EUR:2.95) chained to step 1 with verified OCMF startMeterValue and matching taler://pay URI.',
            basis: EVIDENCE_BASIS,
            evidenceFile: EVIDENCE,
            trustAnchor: TRUST_ANCHOR,
            at: EVIDENCE_AT,
            evseId: EVSE_ID,
            stepIndex: 1,
            payURI: 'taler://pay/taler.gef.example/instances/de-gef/2026.309-02GEF1/',
            document: stepRef('/contractTerms/1'),
            expected: 'accepted',
            verified: { orderId: '2026.309-02GEF1', currency: 'EUR', amount: '2.95', amountCheck: 'exact', stepPrice: '2.95', startEnergy: '1234.567' },
        },
        {
            id: 'evtaler-terms-version-1',
            description: 'Contract terms of version 1 (choices / token families) are refused.',
            basis: EVIDENCE_BASIS,
            evidenceFile: EVIDENCE,
            trustAnchor: TRUST_ANCHOR,
            at: EVIDENCE_AT,
            evseId: EVSE_ID,
            stepIndex: 0,
            document: stepRef('/contractTerms/0', [ { op: 'replace', path: '/version', value: 1 } ]),
            expected: 'refused',
            reason: 'The contract terms of a step are of version 0: choices and token families are not taken (phase 4)!',
        },
        {
            id: 'evtaler-terms-fee-other-currency',
            description: 'Contract terms whose max_fee is in another currency than amount are refused.',
            basis: EVIDENCE_BASIS,
            evidenceFile: EVIDENCE,
            trustAnchor: TRUST_ANCHOR,
            at: EVIDENCE_AT,
            evseId: EVSE_ID,
            stepIndex: 0,
            document: stepRef('/contractTerms/0', [ { op: 'replace', path: '/max_fee', value: 'USD:0.10' } ]),
            expected: 'refused',
            reason: 'The amount and the maximum fee of contract terms are of one currency!',
        },
        {
            id: 'evtaler-terms-wrong-merchant-pub',
            description: 'Contract terms naming another merchant_pub than the operator evTaler are refused.',
            basis: EVIDENCE_BASIS,
            evidenceFile: EVIDENCE,
            trustAnchor: TRUST_ANCHOR,
            at: EVIDENCE_AT,
            evseId: EVSE_ID,
            stepIndex: 0,
            document: stepRef('/contractTerms/0', [ { op: 'replace', path: '/merchant_pub', value: 'YJ7H5JVNVM5SG5FAE3BGQ35AEPHXBH27MWNRPFQ0SVW9BH0BN9B0' } ]),
            expected: 'refused',
            reason: "The step is offered by the merchant 'https://taler.gef.example/instances/de-gef/' (YJ7H5JVNVM5SG5FAE3BGQ35AEPHXBH27MWNRPFQ0SVW9BH0BN9B0), not by the operator's 'https://taler.gef.example/instances/de-gef/' (ESMBKNR5CMZPAYH9AD0QNKCPYSJSE0EN5MH4FMPKN683R63HMD3G)!",
        },
        {
            id: 'evtaler-terms-payuri-mismatch',
            description: 'Contract terms verified against a taler://pay URI naming another order are refused.',
            basis: EVIDENCE_BASIS,
            evidenceFile: EVIDENCE,
            trustAnchor: TRUST_ANCHOR,
            at: EVIDENCE_AT,
            evseId: EVSE_ID,
            stepIndex: 0,
            payURI: 'taler://pay/taler.gef.example/instances/de-gef/2026.309-OTHER/',
            document: stepRef('/contractTerms/0'),
            expected: 'refused',
            reason: 'The taler://pay URI names another merchant or another order than the contract terms!',
        },
        {
            id: 'evtaler-terms-foreign-exchange',
            description: 'Contract terms naming an exchange not in the operator evTaler are refused.',
            basis: EVIDENCE_BASIS,
            evidenceFile: EVIDENCE,
            trustAnchor: TRUST_ANCHOR,
            at: EVIDENCE_AT,
            evseId: EVSE_ID,
            stepIndex: 0,
            document: stepRef('/contractTerms/0', [ { op: 'replace', path: '/exchanges/0/url', value: 'https://foreign.exchange.example/' } ]),
            expected: 'refused',
            reason: "The exchange 'https://foreign.exchange.example/' (F80MFRG8HVH6R9CQ47KRFQSJP3T6DBJ4K1D9B703RJY3Z39TBMJ0) of the step is not one of the operator's evTaler in 'EUR'!",
        },
        {
            id: 'evtaler-terms-refund-before-pay',
            description: 'Contract terms whose refund_deadline is not after pay_deadline are refused.',
            basis: EVIDENCE_BASIS,
            evidenceFile: EVIDENCE,
            trustAnchor: TRUST_ANCHOR,
            at: EVIDENCE_AT,
            evseId: EVSE_ID,
            stepIndex: 0,
            document: stepRef('/contractTerms/0', [ { op: 'replace', path: '/refund_deadline/t_s', value: 1795743011 } ]),
            expected: 'refused',
            reason: 'A step is paid after it is made and refunded until after its payment deadline!',
        },
        {
            id: 'evtaler-terms-no-auto-refund',
            description: 'Contract terms without auto_refund are refused.',
            basis: EVIDENCE_BASIS,
            evidenceFile: EVIDENCE,
            trustAnchor: TRUST_ANCHOR,
            at: EVIDENCE_AT,
            evseId: EVSE_ID,
            stepIndex: 0,
            document: stepRef('/contractTerms/0', [ { op: 'remove', path: '/auto_refund' } ]),
            expected: 'refused',
            reason: 'The wallet must pick the refund of a step up by itself: contract terms of a step have an auto refund!',
        },
        {
            id: 'evtaler-terms-step1-underpaid',
            description: 'Step 1 contract terms asking less than what 0 to 5 kWh costs (2.94 < 2.95 EUR) are refused.',
            basis: EVIDENCE_BASIS,
            evidenceFile: EVIDENCE,
            trustAnchor: TRUST_ANCHOR,
            at: EVIDENCE_AT,
            evseId: EVSE_ID,
            stepIndex: 0,
            document: stepRef('/contractTerms/0', [ { op: 'replace', path: '/amount', value: 'EUR:2.94' } ]),
            expected: 'refused',
            reason: 'The amount 2.94 EUR of step 1 is not what it covers, 0 to 5 kWh, at the price of the session: 2.95 EUR, the flat fee and the reserve!',
        },
        {
            id: 'evtaler-terms-step2-wrong-previous',
            description: 'Step 2 naming another previousOrderId than step 1 is refused.',
            basis: EVIDENCE_BASIS,
            evidenceFile: EVIDENCE,
            trustAnchor: TRUST_ANCHOR,
            at: EVIDENCE_AT,
            evseId: EVSE_ID,
            stepIndex: 1,
            document: stepRef('/contractTerms/1', [ { op: 'replace', path: '/extra/wwcp/previousOrderId', value: '2026.309-WRONG' } ]),
            expected: 'refused',
            reason: 'Step 2 does not follow step 1: one session, EVSE, tariff and price statement, the order before, what it covers following on!',
        },
        {
            id: 'evtaler-terms-step2-covers-gap',
            description: 'Step 2 leaving a gap in covers (6 to 10 kWh after 0 to 5 kWh) is refused.',
            basis: EVIDENCE_BASIS,
            evidenceFile: EVIDENCE,
            trustAnchor: TRUST_ANCHOR,
            at: EVIDENCE_AT,
            evseId: EVSE_ID,
            stepIndex: 1,
            document: stepRef('/contractTerms/1', [ { op: 'replace', path: '/extra/wwcp/covers/from', value: '6' } ]),
            expected: 'refused',
            reason: 'Step 2 does not follow step 1: one session, EVSE, tariff and price statement, the order before, what it covers following on!',
        },
        {
            id: 'evtaler-terms-step2-overpaid',
            description: 'Step 2 without a time estimate asking more than its exact step price (2.96 != 2.95 EUR) is refused.',
            basis: EVIDENCE_BASIS,
            evidenceFile: EVIDENCE,
            trustAnchor: TRUST_ANCHOR,
            at: EVIDENCE_AT,
            evseId: EVSE_ID,
            stepIndex: 1,
            document: stepRef('/contractTerms/1', [ { op: 'replace', path: '/amount', value: 'EUR:2.96' } ]),
            expected: 'refused',
            reason: 'The amount 2.96 EUR of step 2 is not what it covers, 5 to 10 kWh, at the price of the session: 2.95 EUR!',
        },
    ];

    const given  = { basis: EVIDENCE_BASIS, evidenceFile: EVIDENCE, trustAnchor: TRUST_ANCHOR, at: EVIDENCE_AT, evseId: EVSE_ID };
    const valueOf = (pointer) => JSON.parse(canonical(at(evidence, pointer)));
    contractTerms.push(...contractTermsRefusals(given, stepRef, valueOf));

    // 5. EVTalerSettlement (verified against the stationProof, steps 1 & 2, and OCMF verifier of the run)
    const flipFirstBase64Char = (b64) => (b64[0] === 'A' ? 'B' : 'A') + b64.slice(1);
    const settlements = [
        {
            id: 'evtaler-settlement-of-the-run',
            description: 'The ML-DSA-65 signed settlement statement of the run verified against both steps and both OCMF meter values.',
            basis: EVIDENCE_BASIS,
            evidenceFile: EVIDENCE,
            trustAnchor: TRUST_ANCHOR,
            at: EVIDENCE_AT,
            evseId: EVSE_ID,
            stepCount: 2,
            document: stepRef('/settlement'),
            expected: 'accepted',
            verified: { energy: '8.214', computedPrice: '4.85', priceCheck: 'exact', paid: '6.90', refunded: '2.05', startEnergy: '1234.567', endEnergy: '1242.781' },
        },
        {
            id: 'evtaler-settlement-unknown-property',
            description: 'A settlement statement naming an unknown property is refused.',
            basis: EVIDENCE_BASIS,
            evidenceFile: EVIDENCE,
            trustAnchor: TRUST_ANCHOR,
            at: EVIDENCE_AT,
            evseId: EVSE_ID,
            stepCount: 2,
            document: stepRef('/settlement', [ { op: 'add', path: '/note', value: 'x' } ]),
            expected: 'refused',
            reason: "A settlement statement has no 'note'!",
        },
        {
            id: 'evtaler-settlement-wrong-role',
            description: 'A settlement statement with role other than chargingStationOperator is refused.',
            basis: EVIDENCE_BASIS,
            evidenceFile: EVIDENCE,
            trustAnchor: TRUST_ANCHOR,
            at: EVIDENCE_AT,
            evseId: EVSE_ID,
            stepCount: 2,
            document: stepRef('/settlement', [ { op: 'replace', path: '/role', value: 'roamingNetworkOperator' } ]),
            expected: 'refused',
            reason: 'Unsupported context or role of a settlement statement!',
        },
        {
            id: 'evtaler-settlement-one-meter-value',
            description: 'A settlement statement with only one signed meter value is refused.',
            basis: EVIDENCE_BASIS,
            evidenceFile: EVIDENCE,
            trustAnchor: TRUST_ANCHOR,
            at: EVIDENCE_AT,
            evseId: EVSE_ID,
            stepCount: 2,
            document: stepRef('/settlement', [ { op: 'remove', path: '/meterValues/1' } ]),
            expected: 'refused',
            reason: 'A settlement statement names both signed meter values, at the start and at the end!',
        },
        {
            id: 'evtaler-settlement-paid-mismatch',
            description: 'A settlement statement whose paid amount does not equal the sum of its orders is refused.',
            basis: EVIDENCE_BASIS,
            evidenceFile: EVIDENCE,
            trustAnchor: TRUST_ANCHOR,
            at: EVIDENCE_AT,
            evseId: EVSE_ID,
            stepCount: 2,
            document: stepRef('/settlement', [ { op: 'replace', path: '/paid', value: '6.91' } ]),
            expected: 'refused',
            reason: 'What a settlement statement says was paid is the sum of its orders, and what was refunded the paid amount less the price!',
        },
        {
            id: 'evtaler-settlement-refunded-mismatch',
            description: 'A settlement statement whose refunded amount does not equal paid minus price is refused.',
            basis: EVIDENCE_BASIS,
            evidenceFile: EVIDENCE,
            trustAnchor: TRUST_ANCHOR,
            at: EVIDENCE_AT,
            evseId: EVSE_ID,
            stepCount: 2,
            document: stepRef('/settlement', [ { op: 'replace', path: '/refunded', value: '2.04' } ]),
            expected: 'refused',
            reason: 'What a settlement statement says was paid is the sum of its orders, and what was refunded the paid amount less the price!',
        },
        {
            id: 'evtaler-settlement-wrong-signer',
            description: 'A settlement statement naming another operator than the station proof is refused.',
            basis: EVIDENCE_BASIS,
            evidenceFile: EVIDENCE,
            trustAnchor: TRUST_ANCHOR,
            at: EVIDENCE_AT,
            evseId: EVSE_ID,
            stepCount: 2,
            document: stepRef('/settlement', [ { op: 'replace', path: '/signer', value: 'DE*OTHER' } ]),
            expected: 'refused',
            reason: 'The settlement statement is not one of the operator of the station!',
        },
        {
            id: 'evtaler-settlement-wrong-key-usage',
            description: 'A settlement statement naming the operator priceStatements key instead of a payments key is refused.',
            basis: EVIDENCE_BASIS,
            evidenceFile: EVIDENCE,
            trustAnchor: TRUST_ANCHOR,
            at: EVIDENCE_AT,
            evseId: EVSE_ID,
            stepCount: 2,
            document: stepRef('/settlement', [ { op: 'replace', path: '/keyId', value: evidence.priceStatements[0].keyId } ]),
            expected: 'refused',
            reason: 'The settlement statement is not signed with a key of the operator for payments, valid when it was signed!',
        },
        {
            id: 'evtaler-settlement-tampered-signature',
            description: 'A settlement statement with a modified ML-DSA-65 signature value is refused.',
            basis: EVIDENCE_BASIS,
            evidenceFile: EVIDENCE,
            trustAnchor: TRUST_ANCHOR,
            at: EVIDENCE_AT,
            evseId: EVSE_ID,
            stepCount: 2,
            document: stepRef('/settlement', [ { op: 'replace', path: '/value', value: flipFirstBase64Char(settled.value) } ]),
            expected: 'refused',
            reason: 'The signature of the settlement statement is invalid:',
        },
        {
            id: 'evtaler-settlement-missing-step-in-verification',
            description: 'The validly signed settlement of a two-step session checked against only step 1 is refused after signature verification.',
            basis: EVIDENCE_BASIS,
            evidenceFile: EVIDENCE,
            trustAnchor: TRUST_ANCHOR,
            at: EVIDENCE_AT,
            evseId: EVSE_ID,
            stepCount: 1,
            document: stepRef('/settlement'),
            expected: 'refused',
            reason: 'The settlement statement names the orders of the steps of its session, in their order, each with what it took!',
        },
    ];
    settlements.push(...settlementRefusals(given, stepRef, valueOf));

    return vectorFile(
        `WWCP POI 3: EV Taler (${CONCEPT}, sections 5 to 9 and open point 3), a concept of WWCP_POI, no part of SPECIFICATION.md; the session of example A16 in test-vectors/runs/${RUN}`,
        'EV Taler conformance vectors: "vectors" (amounts: rates, step, session rounding), "payURIs" (EVTalerPayURI parsing & merchant verification), "steps" (EVTalerStep parsing & round-trip), "signedMeterValues" (EVTalerSignedMeterValue parsing & verification against the station proof with OCMF), "contractTerms" (EVTalerContractTerms parsing & verification of step 1 and chained step 2), and "settlements" (EVTalerSettlement parsing & ML-DSA-65 verification against steps and OCMF meter values).',
        {
            run: `runs/${RUN}`,
            vectors:           ids(vectors,           'poi-evtaler.json'),
            payURIs:           ids(payURIs,           'poi-evtaler.json'),
            steps:             ids(steps,             'poi-evtaler.json'),
            signedMeterValues: ids(signedMeterValues, 'poi-evtaler.json'),
            contractTerms:     ids(contractTerms,     'poi-evtaler.json'),
            settlements:       ids(settlements,       'poi-evtaler.json'),
        });

}


export { evTalerVectors };
