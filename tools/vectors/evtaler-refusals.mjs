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


import { CSHARP, TYPESCRIPT, deviation } from '../lib/config.mjs';
import { quoted } from '../lib/io.mjs';


// ---- What contract terms of a step and settlement statements are refused for (concepts/EVTaler.md, 5.4, 6 and 7)
//
// The documents of the frozen run with one patch each: what is read of them, and what is checked against the station, the
// price statement and the step before. A settlement statement is signed with a key of the run, so what is checked after
// its signature no patch reaches.

const put    = (path, value) => ({ op: 'replace', path, value });
const add    = (path, value) => ({ op: 'add',     path, value });
const remove = (path)        => ({ op: 'remove',  path });

/** Signed OCMF data, Base64, with another last hexadecimal digit of its signature. */
const otherSignature = (base64) => Buffer.from(Buffer.from(base64, 'base64').toString('utf8').replace(/([0-9A-F])"\}$/, (_, digit) => `${digit === '0' ? '1' : '0'}"}`), 'utf8').toString('base64');


/**
 * @param given  what every vector of the documents of the run gives: basis, evidenceFile, trustAnchor, at, evseId
 * @param ref    a document of the evidence with a patch, which must change it
 * @param value  what the evidence holds at the given pointer
 */
function contractTermsRefusals(given, ref, value) {

    const vectors = [];
    const on      = (stepIndex, verified) => (id, description, patch, expected, says = verified, deviates) =>
        vectors.push({ id: `evtaler-terms-${id}`, description, ...given, stepIndex, document: ref(`/contractTerms/${stepIndex}`, patch),
                       ...(expected === undefined ? { expected: 'accepted', verified: says } : { expected: 'refused', ...(typeof expected === 'string' ? { reason: expected } : { reasons: expected }) }), ...(deviates === undefined ? {} : deviation(deviates)) });
    const STEP1   = { orderId: '2026.309-01GEF1', currency: 'EUR', amount: '3.95', amountCheck: 'exact', stepPrice: '2.95', flatFee: '0.00', reserve: '1.00' };
    const step1   = on(0, STEP1);
    const step2   = on(1);

    const PUB        = value('/contractTerms/0/merchant_pub');
    const ORDER      = 'Contract terms name their order!';
    const AMOUNT     = (text) => `The amount and the maximum fee of contract terms: '${text}' is no amount as GNU Taler writes it, e.g. 'EUR:3.25'!`;
    const FOREIGN    = (url)  => `The exchange '${url}' (${PUB}) of the step is not one of the operator's evTaler in 'EUR'!`;
    const VERSION    = 'The contract terms of a step are of version 0: choices and token families are not taken (phase 4)!';
    const MERCHANT   = "Contract terms name the merchant's base URL and its public key, as GNU Taler writes it!";
    const EXCHANGE   = 'An exchange of contract terms names its URL and its master public key!';
    const EXCHANGES  = 'Contract terms name at least one exchange!';
    const TIME       = (name) => `The '${name}' of contract terms is a time GNU Taler writes as { "t_s": … }, not never!`;
    const RELATIVE   = 'The auto refund of contract terms is a relative time, { "d_us": … }!';
    const EXTRA      = 'The contract terms of a step name it in "extra": { "wwcp": … }!';
    const DEADLINES  = 'A step is paid after it is made and refunded until after its payment deadline!';
    const PICKED_UP  = 'The wallet must pick the refund of a step up by itself: contract terms of a step have an auto refund!';
    const FOLLOWS    = 'Step 2 does not follow step 1: one session, EVSE, tariff and price statement, the order before, what it covers following on!';

    // ---- Taken

    step1('without-version',        'Without a version, contract terms are of version 0.',                 [ remove('/version') ]);
    step1('auto-refund-forever',    'A wallet that asks for a refund for ever.',                           [ put('/auto_refund/d_us', 'forever') ]);
    step1('further-property',       'A property WWCP does not read.',                                      [ add('/minimum_age', 18) ]);
    step1('second-exchange-first',  'The exchange of the operator given twice.',                           [ add('/exchanges/1', value('/contractTerms/0/exchanges/0')) ]);

    step1('auto-refund-largest',    'An auto refund of 2^53 - 1 microseconds, the most of GNU Taler.',     [ put('/auto_refund/d_us', Number.MAX_SAFE_INTEGER) ]);
    step1('refund-deadline-9999',   'A refund deadline in the last second of the year 9999.',              [ put('/refund_deadline/t_s', 253402300799) ]);
    step1('paid-when-made',         'The payment deadline is when they were made.',                        [ put('/pay_deadline/t_s', value('/contractTerms/0/timestamp/t_s')) ]);
    step1('step1-without-reserve',  'Step 1 without a reserve.',                                           [ put('/amount', 'EUR:2.95') ], undefined, { ...STEP1, amount: '2.95', reserve: '0.00' });

    // ---- Read

    step1('version-text',           'The version is a text.',                                              [ put('/version', '0') ], VERSION);
    step1('version-null',           'The version is null.',                                                [ put('/version', null) ], VERSION);
    step1('version-negative',       'The version is -1.',                                                  [ put('/version', -1) ], VERSION);
    step1('no-order',               'Without an order.',                                                   [ remove('/order_id') ], ORDER);
    step1('order-empty',            'The order is an empty text.',                                         [ put('/order_id', '') ], ORDER);
    step1('order-number',           'The order is a number.',                                              [ put('/order_id', 1) ], ORDER);
    step1('no-amount',              'Without an amount.',                                                  [ remove('/amount') ], AMOUNT(''));
    step1('amount-number',          'The amount is a number.',                                             [ put('/amount', 3.95) ], AMOUNT(''));
    step1('amount-without-currency', 'The amount names no currency.',                                      [ put('/amount', '3.95') ], AMOUNT('3.95'));
    step1('amount-negative',        'The amount is negative.',                                             [ put('/amount', 'EUR:-3.95') ], AMOUNT('EUR:-3.95'));
    step1('amount-nine-places',     'An amount of nine decimal places, where GNU Taler has eight.',        [ put('/amount', 'EUR:3.950000000') ], AMOUNT('EUR:3.950000000'));
    step1('amount-comma',           'An amount with a comma.',                                             [ put('/amount', 'EUR:3,95') ], AMOUNT('EUR:3,95'));
    step1('amount-without-digits',  'An amount without a digit after its point.',                          [ put('/amount', 'EUR:3.') ], AMOUNT('EUR:3.'));
    step1('amount-above-the-range', 'An amount above 2^52, the largest of GNU Taler.',                     [ put('/amount', 'EUR:4503599627370497') ], AMOUNT('EUR:4503599627370497'));
    step1('currency-lower-case',    'An amount in eur, which is not the EUR of the maximum fee.',          [ put('/amount', 'eur:3.95') ], 'The amount and the maximum fee of contract terms are of one currency!');
    step1('no-fee',                 'Without a maximum fee.',                                              [ remove('/max_fee') ], AMOUNT(''));
    step1('fee-number',             'The maximum fee is a number.',                                        [ put('/max_fee', 0.1) ], AMOUNT(''));
    step1('no-merchant-url',        "Without the merchant's base URL.",                                    [ remove('/merchant_base_url') ], MERCHANT);
    step1('merchant-url-number',    "The merchant's base URL is a number.",                                [ put('/merchant_base_url', 1) ], MERCHANT);
    step1('no-merchant-pub',        "Without the merchant's public key.",                                  [ remove('/merchant_pub') ], MERCHANT);
    step1('merchant-pub-short',     'A public key of 51 characters.',                                      [ put('/merchant_pub', PUB.slice(1)) ], MERCHANT);
    step1('merchant-pub-lower-case', 'A public key in lower case.',                                        [ put('/merchant_pub', PUB.toLowerCase()) ], MERCHANT);
    step1('merchant-pub-letter-u',  'A public key with a U, which Crockford Base32 does not have.',        [ put('/merchant_pub', 'U' + PUB.slice(1)) ], MERCHANT);
    step1('no-exchanges',           'Without exchanges.',                                                  [ remove('/exchanges') ], EXCHANGES);
    step1('exchanges-empty',        'An empty array of exchanges.',                                        [ put('/exchanges', []) ], EXCHANGES);
    step1('exchanges-object',       'The exchanges are one exchange, not an array.',                       [ put('/exchanges', value('/contractTerms/0/exchanges/0')) ], EXCHANGES);
    step1('exchange-text',          'An exchange is its URL alone.',                                       [ put('/exchanges/0', 'https://exchange.example.eu/') ], EXCHANGE);
    step1('exchange-without-url',   'An exchange without its URL.',                                        [ remove('/exchanges/0/url') ], EXCHANGE);
    step1('exchange-without-key',   'An exchange without its master public key.',                          [ remove('/exchanges/0/master_pub') ], EXCHANGE);
    step1('second-exchange-without-key', 'A second exchange without its master public key.',               [ add('/exchanges/1', { url: 'https://exchange.example.eu/' }) ], EXCHANGE);
    step1('no-timestamp',           'Without the time they were made.',                                    [ remove('/timestamp') ], TIME('timestamp'));
    step1('timestamp-number',       'That time is a number, as WWCP would write it.',                      [ put('/timestamp', value('/contractTerms/0/timestamp/t_s')) ], TIME('timestamp'));
    step1('timestamp-negative',     'That time is before 1970.',                                           [ put('/timestamp/t_s', -1) ], TIME('timestamp'));
    step1('timestamp-fraction',     'That time is no whole second.',                                       [ put('/timestamp/t_s', 1797797516.5) ], TIME('timestamp'));
    step1('timestamp-further-property', 'That time names something besides its seconds.',                  [ add('/timestamp/t_ms', 0) ], TIME('timestamp'));
    step1('no-pay-deadline',        'Without a payment deadline.',                                         [ remove('/pay_deadline') ], TIME('pay_deadline'));
    step1('pay-deadline-never',     'It can be paid for ever.',                                            [ put('/pay_deadline/t_s', 'never') ], TIME('pay_deadline'));
    step1('no-refund-deadline',     'Without a refund deadline.',                                          [ remove('/refund_deadline') ], TIME('refund_deadline'));
    step1('refund-deadline-never',  'It can be refunded for ever.',                                        [ put('/refund_deadline/t_s', 'never') ], TIME('refund_deadline'));
    const AFTER_9999 = (name) => `The '${name}' of contract terms is a time after the year 9999!`;
    quoted('libs/WWCP_POI/concepts/EVTaler.md', '`timestamp`, `pay_deadline` or `refund_deadline` a `t_s` after the year 9999, above 253402300799, are refused', 'the last time contract terms name');
    const LATER      = 'evtaler-time-after-9999';
    step1('timestamp-after-9999',   'Made in the first second of the year 10000, their deadlines later.', [ put('/timestamp/t_s', 253402300800), put('/pay_deadline/t_s', 253402300801), put('/refund_deadline/t_s', 253402300802) ], { [CSHARP]: AFTER_9999('timestamp'), [TYPESCRIPT]: `The step names the price statement '${value('/contractTerms/0/extra/wwcp/priceStatement')}', which is not one current at the start of the session pricing its tariff!` });
    step1('pay-deadline-after-9999', 'Paid until the first second of the year 10000, refunded until the next.', [ put('/pay_deadline/t_s', 253402300800), put('/refund_deadline/t_s', 253402300801) ], AFTER_9999('pay_deadline'), undefined, LATER);
    step1('refund-deadline-after-9999', 'Refunded until the first second of the year 10000.',             [ put('/refund_deadline/t_s', 253402300800) ], AFTER_9999('refund_deadline'), undefined, LATER);
    step1('refund-deadline-2-53',   'Refunded until 2^53 - 1 seconds after 1970, the most of GNU Taler.', [ put('/refund_deadline/t_s', Number.MAX_SAFE_INTEGER) ], AFTER_9999('refund_deadline'), undefined, LATER);
    step1('auto-refund-number',     'The auto refund is a number.',                                        [ put('/auto_refund', 86400000000) ], RELATIVE);
    step1('auto-refund-null',       'The auto refund is null.',                                            [ put('/auto_refund', null) ], RELATIVE);
    step1('auto-refund-negative',   'A negative auto refund.',                                             [ put('/auto_refund/d_us', -1) ], RELATIVE);
    step1('auto-refund-text',       'The auto refund is a text that is not forever.',                      [ put('/auto_refund/d_us', '86400000000') ], RELATIVE);
    step1('auto-refund-further-property', 'The auto refund names something besides its microseconds.',     [ add('/auto_refund/d_ms', 0) ], RELATIVE);
    step1('auto-refund-zero',       'An auto refund of no time at all.',                                   [ put('/auto_refund/d_us', 0) ], PICKED_UP);
    step1('no-extra',               'Without extra.',                                                      [ remove('/extra') ], EXTRA);
    step1('extra-without-wwcp',     'Its extra has no wwcp.',                                              [ remove('/extra/wwcp') ], EXTRA);
    step1('extra-text',             'The step is a text.',                                                 [ put('/extra/wwcp', 'step 1') ], EXTRA);
    step1('step-invalid',           'What is wrong with its step is said as of the step alone.',           [ put('/extra/wwcp/step', 0) ], 'The number of a step is an integer from 1 on!');

    // ---- Checked against the charging station and the price statement

    step1('other-merchant-url',     'The merchant of another base URL.',                                   [ put('/merchant_base_url', 'https://taler.gef.example/instances/other/') ], `The step is offered by the merchant 'https://taler.gef.example/instances/other/' (${PUB}), not by the operator's 'https://taler.gef.example/instances/de-gef/' (${PUB})!`);
    step1('other-network',          'A step of another roaming network.',                                  [ put('/extra/wwcp/roamingNetworkId', 'QB') ], "The step is one of the roaming network 'QB', not of 'QA'!");
    step1('other-evse',             'A step at an EVSE the charging station does not have.',               [ put('/extra/wwcp/EVSEId', 'DE*GEF*E9*9') ], "The EVSE 'DE*GEF*E9*9' of the step is none of the charging station 'DE*GEF*S1'!");
    step1('other-tariff',           'A step by a charging tariff that is not the one of EV Taler.',        [ put('/extra/wwcp/chargingTariffId', 'DE*GEF*T_AC') ], "The step names the charging tariff 'DE*GEF*T_AC', not the EV Taler tariff 'DE*GEF*T_DC' of the EVSE 'DE*GEF*E1*1'!");
    step1('other-price-statement',  'A step by a price statement nobody gives.',                           [ put('/extra/wwcp/priceStatement', '0'.repeat(64)) ], `The step names the price statement '${'0'.repeat(64)}', which is not one current at the start of the session pricing its tariff!`);
    step1('no-price-statement',     'A step that names no price statement where one prices the session.',  [ remove('/extra/wwcp/priceStatement') ], `The session is priced by the price statement '${value('/contractTerms/0/extra/wwcp/priceStatement')}', which the step does not name!`);
    step1('other-currency',         'Amount and maximum fee in another currency than the tariff.',         [ put('/amount', 'CHF:3.95'), put('/max_fee', 'CHF:0.10') ], "The step is paid in 'CHF', not in 'EUR', the currency of the EV Taler tariff!");
    step1('other-exchange-key',     'The exchange with another master public key.',                        [ put('/exchanges/0/master_pub', PUB) ], FOREIGN('https://exchange.example.eu/'));
    step1('second-exchange-foreign', 'A second exchange, which the operator does not name.',               [ add('/exchanges/1', { url: 'https://foreign.exchange.example/', master_pub: PUB }) ], FOREIGN('https://foreign.exchange.example/'));
    step1('paid-before-made',       'The payment deadline is a second before they were made.',              [ put('/pay_deadline/t_s', value('/contractTerms/0/timestamp/t_s') - 1) ], DEADLINES);
    step1('refund-until-paid',      'The refund deadline is the payment deadline.',                        [ put('/refund_deadline/t_s', value('/contractTerms/0/pay_deadline/t_s')) ], DEADLINES);

    // ---- The step before

    step1('step2-without-step1',    'Step 2 where no step before it was given.',                           [ put('/extra/wwcp/step', 2), add('/extra/wwcp/previousOrderId', '2026.309-01GEF1'), add('/extra/wwcp/startMeterValue', value('/contractTerms/1/extra/wwcp/startMeterValue')) ], 'Step 2 is checked after the step before it!');
    step2('step3-after-step1',      'Step 3 after step 1.',                                                [ put('/extra/wwcp/step', 3) ], FOLLOWS.replace('Step 2', 'Step 3'));
    step2('step1-after-step1',      'Step 1 after step 1.',                                                [ put('/extra/wwcp/step', 1), remove('/extra/wwcp/previousOrderId'), remove('/extra/wwcp/startMeterValue'), put('/extra/wwcp/covers/from', '0') ], FOLLOWS.replace('Step 2', 'Step 1'));
    step2('step2-other-session',    'Step 2 of another session.',                                          [ put('/extra/wwcp/sessionId', 'kq3Vd0sY0f9hJ2bW8Qm1tQ') ], FOLLOWS);
    step2('step2-other-price-statement', 'Step 2 by another price statement than step 1.',                 [ put('/extra/wwcp/priceStatement', '0'.repeat(64)) ], FOLLOWS);
    step2('step2-overlapping',      'Step 2 covers what step 1 covered.',                                  [ put('/extra/wwcp/covers/from', '4') ], FOLLOWS);
    step2('step2-other-unit',       'Step 2 covers minutes, step 1 kWh.',                                  [ put('/extra/wwcp/covers/unit', 'min') ], FOLLOWS);
    step2('step2-underpaid',        'Step 2 asks for less than it costs.',                                 [ put('/amount', 'EUR:2.94') ], 'The amount 2.94 EUR of step 2 is not what it covers, 5 to 10 kWh, at the price of the session: 2.95 EUR!');
    step2('step2-start-value-unsigned', 'The signed meter value at the start with another signature.',     [ put('/extra/wwcp/startMeterValue/signedMeterData', otherSignature(value('/settlement/meterValues/0/signedMeterData'))) ], "The signed meter value is not verified with the key '06f65dbaca9719f66e703a95b092b1624e0f7025fcd7898de2f8f14ed92b775d' of 'DE*GEF*M1*1': Invalid OCMF signature!");

    return vectors;

}


function settlementRefusals(given, ref, value) {

    const vectors = [];
    const refused = (id, description, patch, reason) =>
        vectors.push({ id: `evtaler-settlement-${id}`, description, ...given, stepCount: 2, document: ref('/settlement', patch), expected: 'refused',
                       ...(typeof reason === 'string' ? { reason } : { reasons: reason }) });

    const CONTEXT = 'Unsupported context or role of a settlement statement!';
    const VALUES  = 'A settlement statement names both signed meter values, at the start and at the end!';
    const ORDERS  = 'A settlement statement names the orders of the steps of its session!';
    const ORDER   = 'An order of a settlement statement is { "orderId": …, "amount": … }, the amount a decimal as a text!';
    const SUM     = 'What a settlement statement says was paid is the sum of its orders, and what was refunded the paid amount less the price!';
    const DECIMAL = (name) => `The '${name}' must be a decimal written as a text, not negative, e.g. "3.25"!`;
    const INVALID = 'The signature of the settlement statement is invalid:';
    const BASE64  = 'The signature of the settlement statement must be nonempty canonical Base64!';

    refused('no-context',           'Without its @context.',                                               [ remove('/@context') ], CONTEXT);
    refused('context-v2',           'Of another version.',                                                 [ put('/@context', value('/settlement/@context').replace('/v1', '/v2')) ], CONTEXT);
    refused('no-role',              'Without its role.',                                                   [ remove('/role') ], CONTEXT);
    for (const [ name, what ] of [ [ 'roamingNetworkId', 'roaming network' ], [ 'EVSEId', 'EVSE' ], [ 'sessionId', 'session' ], [ 'merchantPublicKey', 'public key of the merchant' ],
                                   [ 'chargingTariffId', 'charging tariff' ], [ 'currency', 'currency' ], [ 'signer', 'signer' ], [ 'algorithm', 'algorithm' ], [ 'keyId', 'key' ], [ 'value', 'signature' ] ])
        refused(`no-${name.replace(/[A-Z]+/g, c => `-${c.toLowerCase()}`).replace(/^-/, '')}`, `Without its ${what}.`,                    [ remove(`/${name}`) ], `A settlement statement names its '${name}' as a text!`);
    refused('session-number',       'The session is a number.',                                            [ put('/sessionId', 1) ], "A settlement statement names its 'sessionId' as a text!");
    refused('price-statement-number', 'The price statement is a number.',                                  [ put('/priceStatement', 1) ], "A settlement statement names its 'priceStatement' as a text!");
    refused('price-statement-null', 'The price statement is null.',                                        [ put('/priceStatement', null) ], "A settlement statement names its 'priceStatement' as a text!");
    refused('no-meter-values',      'Without signed meter values.',                                        [ remove('/meterValues') ], VALUES);
    refused('three-meter-values',   'Three signed meter values.',                                          [ add('/meterValues/2', value('/settlement/meterValues/1')) ], VALUES);
    refused('meter-value-text',     'A signed meter value is a text.',                                     [ put('/meterValues/1', 'OCMF') ], 'A signed meter value of a settlement statement is invalid: A signed meter value must be a JSON object!');
    refused('no-start',             'Without its start.',                                                  [ remove('/start') ], "The 'start' must be an ISO 8601 timestamp!");
    refused('start-no-time',        'The start is no time.',                                               [ put('/start', 'yesterday') ], "The 'start' must be an ISO 8601 timestamp!");
    refused('start-number',         'The start is a number.',                                              [ put('/start', 1797797576) ], "The 'start' must be an ISO 8601 timestamp!");
    refused('end-month-13',         'The end is in the 13th month.',                                       [ put('/end', '2026-13-20T20:46:56.000Z') ], "The 'end' must be an ISO 8601 timestamp!");
    refused('no-signed-at',         'Without the time it was signed.',                                     [ remove('/signedAt') ], "The 'signedAt' must be an ISO 8601 timestamp!");
    for (const name of [ 'energy', 'price', 'paid', 'refunded' ])
        refused(`no-${name}`,       `Without its ${name}.`,                                                [ remove(`/${name}`) ], DECIMAL(name));
    refused('energy-number',        'The energy is a number, not a text.',                                 [ put('/energy', 8.214) ], DECIMAL('energy'));
    refused('energy-exponent',      'The energy is written with an exponent.',                             [ put('/energy', '8214e-3') ], DECIMAL('energy'));
    refused('energy-plus',          'The energy is written with a plus.',                                  [ put('/energy', '+8.214') ], DECIMAL('energy'));
    refused('energy-negative',      'The energy is negative.',                                             [ put('/energy', '-8.214') ], DECIMAL('energy'));
    refused('energy-leading-zero',  'The energy is written with a leading zero.',                          [ put('/energy', '08.214') ], DECIMAL('energy'));
    refused('energy-trailing-point', 'The energy is written with nothing after its point.',                [ put('/energy', '8.') ], DECIMAL('energy'));
    refused('energy-comma',         'The energy is written with a comma.',                                 [ put('/energy', '8,214') ], DECIMAL('energy'));
    refused('energy-beyond-decimal', 'An energy no decimal holds.',                                        [ put('/energy', '79228162514264337593543950336') ], DECIMAL('energy'));
    refused('no-orders',            'Without orders.',                                                     [ remove('/orders') ], ORDERS);
    refused('orders-empty',         'An empty array of orders.',                                           [ put('/orders', []) ], ORDERS);
    refused('orders-text',          'The orders are a text.',                                              [ put('/orders', '2026.309-01GEF1') ], ORDERS);
    refused('order-text',           'An order is its identification alone.',                               [ put('/orders/0', '2026.309-01GEF1') ], ORDER);
    refused('order-without-id',     'An order without its identification.',                                [ remove('/orders/0/orderId') ], ORDER);
    refused('order-id-empty',       'The identification of an order is an empty text.',                    [ put('/orders/0/orderId', '') ], ORDER);
    refused('order-without-amount', 'An order without its amount.',                                        [ remove('/orders/0/amount') ], ORDER);
    refused('order-amount-number',  'The amount of an order is a number.',                                 [ put('/orders/0/amount', 3.95) ], ORDER);
    refused('order-further-property', 'An order names something besides.',                                 [ add('/orders/0/step', 1) ], ORDER);
    refused('orders-beyond-decimal', 'Orders whose sum no decimal holds.',                                 [ put('/orders/0/amount', '79228162514264337593543950335') ], SUM);
    refused('refunded-although-below', 'A refund although less was paid than the price.',                  [ put('/price', '8.95') ], SUM);
    refused('other-key',            'A key the operator does not have.',                                   [ put('/keyId', '0'.repeat(64)) ], 'The settlement statement is not signed with a key of the operator for payments, valid when it was signed!');
    refused('algorithm-unknown',    'Signed with an algorithm that is none.',                              [ put('/algorithm', 'ML-DSA-66') ], 'Unknown or noncanonical signature algorithm of the settlement statement!');
    refused('algorithm-lower-case', 'Its algorithm in lower case.',                                        [ put('/algorithm', 'ml-dsa-65') ], 'Unknown or noncanonical signature algorithm of the settlement statement!');
    refused('algorithm-of-another-key', 'An algorithm its key is not of.',                                 [ put('/algorithm', 'ES256') ], {
        [CSHARP]:     `${INVALID} The COSE algorithm 'ES256' needs an elliptic curve public key, but was given a public AKP key of ML-DSA-65!`,
        [TYPESCRIPT]: `${INVALID} The signature algorithm 'ES256' differs from the algorithm 'ML-DSA-65' of the key!`
    });
    refused('signature-empty',      'An empty signature.',                                                 [ put('/value', '') ], BASE64);
    refused('signature-no-base64',  'A signature that is no Base64.',                                      [ put('/value', '*' + value('/settlement/value').slice(1)) ], `${INVALID} The input is not a valid Base-64 string as it contains a non-base 64 character, more than two padding characters, or an illegal character among the padding characters.`);
    refused('signature-space',      'A signature with a space.',                                           [ put('/value', value('/settlement/value') + ' ') ], BASE64);
    refused('signature-cut-off',    'A signature without its last four characters.',                       [ put('/value', value('/settlement/value').slice(0, -4)) ], INVALID);
    refused('energy-other',         'Another energy than was signed.',                                     [ put('/energy', '8.215') ], `${INVALID} The signature is invalid!`);

    return vectors;

}


export { contractTermsRefusals, settlementRefusals };
