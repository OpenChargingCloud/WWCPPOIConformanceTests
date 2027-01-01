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

// Customer consent receipts (SPECIFICATION.md 14.9): what a receipt is refused for as it is read, what one read fails for as it is
// verified for a session, and what is taken beside it. The documents (chargy/POIPrices/customer-consents.json) are receipts by
// name, each changed one way and signed again by the customer and by who countersigns it, with public seeds: 171 and 192 the keys
// of the customer (192 ES256), 161 the CPO of the run, 187 to 189 the further keys its station proof gives (session-prices.mjs),
// 172 and 173 the e-mobility provider, 42 a key of the roaming network operator. A receipt that does not hold is not refused but
// judged `invalid`, so a vector names the detail both give (`diagnosis`). What each gives is calculated here a second time.

import { CONTEXT, CONTEXTS, CSHARP, SPEC, TYPESCRIPT, deviation, without } from '../lib/config.mjs';
import { P256, bigintOf, bytesOf, coseKeyOf, decodeCbor, ed25519, es256, sha256, utf8, verifiesWith } from '../lib/crypto.mjs';
import { isPublicationId } from '../lib/discovery-control.mjs';
import { canonical, copyOf } from '../lib/encoding.mjs';
import { quoted } from '../lib/io.mjs';
import { seedOf } from '../lib/poi.mjs';

const FILE            = 'POIPrices/customer-consents.json';
const BASE            = CONTEXT.replace('roamingNetwork/', '');
const CONSENT_CONTEXT = `${BASE}customerConsent/v1`;
const RECEIPT_CONTEXT = `${BASE}customerConsentReceipt/v1`;

const CPO_ROLE = 'chargingStationOperator', EMSP_ROLE = 'eMobilityProvider';
const NETWORK  = 'CHARGY-POI-DEMO', EVSE = 'DE*POI*E1*1', CPO = 'DE*POI', EMSP = 'DE-GDF', OTHER_EMSP = 'NL-TNM';

const time     = (text) => Date.parse(text);
const later    = (text, ms) => new Date(time(text) + ms).toISOString();
const hashedAs = (value) => sha256(utf8(canonical(value)));
const digestOf = (statement) => hashedAs({ '@context': CONTEXTS.priceStatement, ...without(statement, 'value') });
const by       = (csharp, typescript) => ({ [CSHARP]: csharp, [TYPESCRIPT]: typescript });
const csharp   = (reason) => typeof reason === 'string' ? reason : reason[CSHARP];
const reasons  = (reason) => typeof reason === 'string' ? { reason } : { reasons: reason };

const keyOfSeed  = (byte) => { const key = ed25519(Buffer.alloc(32, byte).toString('hex')), cose = coseKeyOf(key.publicKey); return { algorithm: 'Ed25519', sign: key.sign, json: { '@id': sha256(Buffer.from(cose, 'base64')), key: cose } }; };
const DRIVER     = keyOfSeed(171), CPO_KEY = keyOfSeed(161), EMSP_KEY = keyOfSeed(172), EMSP_IDENTITY = keyOfSeed(173), RNO_KEY = keyOfSeed(42);
const [ OTHER_USAGE, ENDING, BEGUN ] = [ 187, 188, 189 ].map(keyOfSeed);
const STRANGER   = keyOfSeed(193);
const DRIVER_256 = (() => { const key = es256(seedOf('customer-consents, a key of a customer in ES256')); return { algorithm: 'ES256', sign: key.sign, json: { '@id': sha256(Buffer.from(key.coseKey, 'base64')), key: key.coseKey } }; })();

// What both say, WWCP_POI3 with a "!" at the end.
const IDENTITY = 'Invalid customer consent identity', RECEIPT_IDENTITY = 'Invalid customer consent receipt identity', BINDINGS = 'Invalid customer consent commercial bindings';
const MODE     = "Customer consent chargingMode must be 'adhoc' or 'contract'", ADHOC = 'Ad-hoc customer consent must not name an e-mobility provider';
const NONCE    = 'Customer consent nonce must be 16 to 64 bytes of lowercase hex', KEY = 'Invalid ephemeral customer consent key';
const WINDOW   = 'Customer consent validity window must be positive and at most 15 minutes', SIZE = 'Invalid customer consent signature size';
const CONTEXT_OF_CONSENT = 'Unsupported customer consent context', CONTEXT_OF_RECEIPT = 'Unsupported customer consent receipt context';
const ROLE     = 'Unsupported customer consent receipt role', PROVIDER = 'Provider-countersigned consent receipt requires contract mode naming that provider';
const WITHIN   = 'Customer consent receipt must be countersigned within the consent validity window', COUNTER_SIZE = 'Invalid customer consent countersignature size';
const REUSED   = 'An RNO, CPO or EMSP key cannot serve as an ephemeral customer consent key', CUSTOMER = 'Invalid ephemeral customer consent signature';
const COVERS   = 'Customer consent receipt does not cover this EVSE, network or session start time';
const SIGNER   = 'Unauthorized, expired or compromised consent receipt countersigner', COUNTER = 'Invalid consent receipt countersignature';
const TERMS    = 'Customer consent receipt does not bind the exact selected session terms', PINNED = 'Customer consent receipt does not match the caller-pinned consent';
const EVALUATION = 'Invalid customer consent evaluation context';
const noText   = (property) => `The property '${property}' must be a text!`;
const unread   = (what, property) => `${what} must not name the property '${property}'!`;
const noTime   = (property, text, typescript = `must be written as yyyy-MM-ddTHH:mm:ss.fffZ, not '${text}'!`) =>
    by(`'${text}' is no UTC millisecond timestamp ('yyyy-MM-ddTHH:mm:ss.fffZ')!`, `The timestamp '${property}' ${typescript}`);


// ---- The scenario: who signs what

function scenario(evidence, start) {

    const operator  = evidence.chargingStationProof.roamingNetwork.chargingStationOperators[0];
    const tariff    = operator.chargingTariffs[0];
    const statement = evidence.priceStatements[0];
    const at        = (ms) => later(start, ms);

    const dated     = (key, more) => ({ ...key.json, ...more, notBefore: '2026-01-01T00:00:00.000Z', notAfter: '2030-01-01T00:00:00.000Z' });
    const providers = {
        valid:    { '@id': EMSP, name: { en: 'GDF Mobility' }, signingKeys: [ dated(EMSP_KEY, { usages: [ 'priceStatements', 'tariffs' ] }) ], identityKeys: [ dated(EMSP_IDENTITY, {}) ],
                    created: '2026-01-01T00:00:00.000Z', lastChange: '2026-01-01T00:00:00.000Z' },
    };
    providers['key-of-another-usage'] = { ...providers.valid, signingKeys: [ dated(EMSP_KEY, { usages: [ 'tariffs' ] }) ] };
    providers['key-of-every-usage']   = { ...providers.valid, signingKeys: [ dated(EMSP_KEY, {}) ] };
    providers['without-identity-keys'] = without(providers.valid, 'identityKeys');

    const offer     = { '@id': 'gdf-roaming-flat', name: { en: 'GDF Roaming' }, chargingTariff: { currency: 'EUR', elements: [ { priceComponents: [ { type: 'ENERGY', price: 1, stepSize: 1 } ] } ] },
                        chargingStationOperatorIds: [ CPO ], created: '2026-01-01T00:00:00.000Z', lastChange: '2026-01-01T00:00:00.000Z' };

    const TARIFF    = { chargingTariffId: tariff['@id'], tariffSHA256: hashedAs(tariff) };
    const STATEMENT = { priceStatementDigest: digestOf(statement), priceStatementSHA256: hashedAs(statement) };
    const OFFER     = { chargingTariffOfferId: offer['@id'], offerSHA256: hashedAs(offer) };

    /**
     * A receipt: a consent signed by the customer, countersigned. `consent` and `receipt` change what each signs, a property
     * undefined being left out; `customer` and `counter` are the keys, and `customerSigns` and `counterSigns` others that sign.
     */
    const receiptOf = ({ consent = {}, receipt = {}, customer = DRIVER, counter = CPO_KEY, customerSigns = customer, counterSigns = counter, value, terms = { ...TARIFF, ...STATEMENT } } = {}) => {
        const given   = (object) => Object.fromEntries(Object.entries(object).filter(([ , item ]) => item !== undefined));
        const content = given({ '@context': CONSENT_CONTEXT, roamingNetworkId: NETWORK, EVSEId: EVSE, chargingMode: 'adhoc', ...terms, nonce: '00112233445566778899aabbccddeeff', ephemeralKey: customer.json,
                                consentedAt: at(-20_000), notAfter: at(280_000), algorithm: customer.algorithm, ...consent });
        const signed  = given({ ...content, value: value ? value(customerSigns.sign(canonical(content))) : customerSigns.sign(canonical(content)) });
        const outer   = given({ '@context': RECEIPT_CONTEXT, consent: signed, role: CPO_ROLE, signer: CPO, countersignedAt: at(-19_000), algorithm: counter.algorithm, keyId: counter.json['@id'], ...receipt });
        return { ...outer, value: counterSigns.sign(canonical(outer)) };
    };
    /** One the e-mobility provider countersigns, of its own offer. */
    const roaming   = ({ consent = {}, receipt = {}, ...more } = {}) =>
        receiptOf({ counter: EMSP_KEY, terms: OFFER, consent: { chargingMode: 'contract', eMobilityProviderId: EMSP, ...consent }, receipt: { role: EMSP_ROLE, signer: EMSP, ...receipt }, ...more });

    return { operator, tariff, statement, offer, providers, at, start, receiptOf, roaming, TARIFF, STATEMENT, OFFER };

}


// ---- What a receipt is refused for as it is read: [ id, what, receipt, where, reason, { control, name } ]

/** Texts that are no publication identifier. */
const NO_IDENTIFIERS = [ [ 'empty',            'an empty text',                                                    ''                        ],
                         [ 'space-at-its-end', 'a text with a space at its end',                                   'DE*POI '                 ],
                         [ 'nel-at-its-end',   'a text with U+0085 at its end',                                    'DE*POI\u0085'            ],
                         [ 'bom-first',        'a text beginning with U+FEFF, which is no White_Space',            '\ufeffDE*POI'            ],
                         [ 'line-feed-inside', 'a text with a line feed in it',                                    'DE*\nPOI'                ],
                         [ '513-characters',   'a text of 513 characters, one more than the 512 there may be',     'D'.repeat(513)           ] ];

const kebab = (name) => name.replace('@', '').replace(/SHA256/u, '-sha256').replace(/EVSEId/u, 'evse-id').replace(/([a-z])([A-Z])/gu, '$1-$2').toLowerCase();

function readRows({ at, receiptOf, roaming, OFFER, TARIFF, STATEMENT }) {

    const rows     = [];
    const row      = (id, what, receipt, where, reason, more = {}) => rows.push({ id, what, receipt, where: [ ...where, '/value' ], reason, ...more });
    const consent  = (id, what, change, reason, more = {}) =>
        row(id, what, receiptOf({ consent: change }), [ ...Object.keys(change).map(name => `/consent/${name}`), '/consent/value' ], reason, more);
    const receipt  = (id, what, change, reason) => row(id, what, receiptOf({ receipt: change }), Object.keys(change).map(name => `/${name}`), reason);

    // The consent: what it names, and how.
    consent('consent-unknown-property',    'whose consent names a customerId',                                 { customerId: 'Alice' },                                 unread('Customer consent', 'customerId'));
    consent('consent-contract-id',         'whose consent names the contract of the customer, null',           { contractId: null },                                    unread('Customer consent', 'contractId'));
    consent('consent-without-context',     'whose consent has no @context',                                    { '@context': undefined },                               CONTEXT_OF_CONSENT);
    consent('consent-context-v2',          'whose consent is of another @context, v2',                         { '@context': CONSENT_CONTEXT.replace('v1', 'v2') },     CONTEXT_OF_CONSENT);
    consent('consent-context-array',       'whose consent gives its @context as an array',                     { '@context': [ CONSENT_CONTEXT ] },                     CONTEXT_OF_CONSENT);
    for (const property of [ 'roamingNetworkId', 'EVSEId', 'algorithm' ]) {
        consent(`${kebab(property)}-missing`, `whose consent names no ${property}`,                            { [property]: undefined },                               IDENTITY);
        consent(`${kebab(property)}-number`,  `whose consent gives a number for its ${property}`,              { [property]: 1 },                                       IDENTITY);
    }
    for (const [ id, what, text ] of NO_IDENTIFIERS)
        consent(`evse-id-${id}`,           `whose consent gives ${what} for its EVSEId`,                       { EVSEId: text },                                        IDENTITY);
    consent('network-id-space-first',      'whose consent gives a text beginning with a space for its roamingNetworkId', { roamingNetworkId: ' CHARGY-POI-DEMO' },      IDENTITY);
    consent('algorithm-space-at-its-end',  'whose consent names the algorithm "Ed25519 "',                     { algorithm: 'Ed25519 ' },                               IDENTITY);
    consent('charging-mode-missing',       'whose consent names no chargingMode',                              { chargingMode: undefined },                             MODE);
    consent('charging-mode-null',          'whose consent gives null for its chargingMode',                    { chargingMode: null },                                  MODE);
    consent('charging-mode-subscription',  'whose consent is of the chargingMode "subscription"',              { chargingMode: 'subscription' },                        MODE);
    consent('charging-mode-uppercase',     'whose consent is of the chargingMode "AdHoc"',                     { chargingMode: 'AdHoc' },                               MODE);
    const contract = { control: 'contract-of-a-provider' };
    const provider = (id, what, value, reason) => row(id, what, receiptOf({ consent: { chargingMode: 'contract', eMobilityProviderId: value } }), [ '/consent/eMobilityProviderId', '/consent/value' ], reason, contract);
    provider('provider-id-empty',          'whose consent names an empty text for its e-mobility provider',    '',                                                      IDENTITY);
    provider('provider-id-null',           'whose consent gives null for its e-mobility provider',             null,                                                    IDENTITY);
    provider('provider-id-number',         'whose consent gives a number for its e-mobility provider',         1,                                                       IDENTITY);
    consent('adhoc-provider-id-null',      'whose consent, paid ad hoc, gives null for an e-mobility provider', { eMobilityProviderId: null },                          IDENTITY);

    // What it binds: pairs, and hashes of 64 lowercase hexadecimal digits.
    consent('tariff-without-hash',         'whose consent names a charging tariff without its hash',           { tariffSHA256: undefined },                             BINDINGS);
    consent('tariff-hash-without-id',      'whose consent gives the hash of a charging tariff it does not name', { chargingTariffId: undefined },                       BINDINGS);
    consent('statement-digest-alone',      'whose consent gives the digest of a price statement without the hash of its signed JSON', { priceStatementSHA256: undefined }, BINDINGS);
    consent('statement-hash-alone',        'whose consent gives the hash of a price statement without its digest', { priceStatementDigest: undefined },                 BINDINGS);
    consent('statement-without-tariff',    'whose consent binds a price statement, but no charging tariff',    { chargingTariffId: undefined, tariffSHA256: undefined }, BINDINGS);
    const offered = { control: 'of-everything' };
    const all     = { ...TARIFF, ...STATEMENT, ...OFFER };
    const offering = (id, what, change, reason, more = offered) => row(id, what, receiptOf({ terms: { ...all, ...change } }), [ ...Object.keys(change).map(name => `/consent/${name}`), '/consent/value' ], reason, more);
    offering('offer-without-hash',         'whose consent names an offer without its hash',                    { offerSHA256: undefined },                              BINDINGS);
    offering('offer-hash-without-id',      'whose consent gives the hash of an offer it does not name',        { chargingTariffOfferId: undefined },                    BINDINGS);
    offering('statement-of-an-offer',      'whose consent binds a price statement and an offer, but no charging tariff', { chargingTariffId: undefined, tariffSHA256: undefined }, BINDINGS);
    row('of-nothing',                      'whose consent binds neither a charging tariff nor an offer',       receiptOf({ terms: {} }), [ ...Object.keys({ ...TARIFF, ...STATEMENT }).map(name => `/consent/${name}`), '/consent/value' ], BINDINGS);
    offering('offer-id-space-at-its-end',  'whose consent gives a text with a space at its end for its offer', { chargingTariffOfferId: 'gdf-roaming-flat ' },          IDENTITY);
    offering('offer-id-null',              'whose consent gives null for its offer',                           { chargingTariffOfferId: null },                         IDENTITY);
    consent('tariff-id-empty',             'whose consent gives an empty text for its charging tariff',        { chargingTariffId: '' },                                IDENTITY);
    consent('tariff-id-null',              'whose consent gives null for its charging tariff',                 { chargingTariffId: null },                              IDENTITY);
    for (const [ property, given, change ] of [ [ 'tariffSHA256', TARIFF.tariffSHA256, consent ], [ 'priceStatementDigest', STATEMENT.priceStatementDigest, consent ], [ 'priceStatementSHA256', STATEMENT.priceStatementSHA256, consent ], [ 'offerSHA256', OFFER.offerSHA256, offering ] ]) {
        change(`${kebab(property)}-uppercase`, `whose consent writes its ${property} in uppercase digits`,     { [property]: given.toUpperCase() },                     BINDINGS);
        change(`${kebab(property)}-63-digits`, `whose consent gives a ${property} of 63 digits`,               { [property]: given.slice(1) },                          BINDINGS);
        change(`${kebab(property)}-line-feed`, `whose consent gives a ${property} with a line feed after its 64 digits`, { [property]: `${given}\n` },                  BINDINGS);
        change(`${kebab(property)}-null`,      `whose consent gives null for its ${property}`,                 { [property]: null },                                    BINDINGS);
    }

    // The nonce and the key of the session.
    for (const [ id, what, nonce ] of [ [ 'missing', 'no nonce', undefined ], [ 'number', 'a number for its nonce', 11223344556677 ], [ 'uppercase', 'a nonce in uppercase digits', '00112233445566778899AABBCCDDEEFF' ],
                                        [ 'odd', 'a nonce of 33 digits', '00112233445566778899aabbccddeeff0' ], [ '65-bytes', 'a nonce of 65 bytes, one more than there may be', 'ab'.repeat(65) ],
                                        [ 'not-hexadecimal', 'a nonce of 32 characters, one of them no hexadecimal digit', '00112233445566778899aabbccddeefg' ],
                                        [ 'line-feed', 'a nonce with a line feed at its end', '00112233445566778899aabbccddeeff\n' ] ])
        consent(`nonce-${id}`,             `whose consent gives ${what}`,                                      { nonce },                                               NONCE);
    const ephemeral = (id, what, change, where) => row(`ephemeral-${id}`, `whose ephemeral key ${what}`, receiptOf({ consent: { ephemeralKey: change(DRIVER.json) } }), [ `/consent/ephemeralKey${where}`, '/consent/value' ], KEY);
    const cose = Buffer.from(DRIVER.json.key, 'base64');
    ephemeral('missing',                   'is not given',                                                     () => undefined,                                         '');
    ephemeral('text',                      'is given as a text, its COSE key alone',                           key => key.key,                                          '');
    ephemeral('null',                      'is null',                                                          () => null,                                              '');
    ephemeral('without-id',                'has no @id',                                                       key => without(key, '@id'),                              '/@id');
    ephemeral('without-key',               'gives its @id alone',                                              key => without(key, 'key'),                              '/key');
    ephemeral('of-another-id',             'is identified by the thumbprint of another key',                   key => ({ ...key, '@id': STRANGER.json['@id'] }),        '/@id');
    ephemeral('id-uppercase',              'writes its @id in uppercase digits',                               key => ({ ...key, '@id': key['@id'].toUpperCase() }),    '/@id');
    ephemeral('with-not-before',           'says from when on it is valid',                                    key => ({ ...key, notBefore: at(-20_000) }),             '/notBefore');
    ephemeral('with-not-after',            'says until when it is valid',                                      key => ({ ...key, notAfter: at(280_000) }),              '/notAfter');
    ephemeral('with-usages',               'says what it may sign',                                            key => ({ ...key, usages: [ 'priceStatements' ] }),      '/usages');
    ephemeral('with-context',              'has the JSON-LD context of a public key',                          key => ({ ...key, '@context': `${CONTEXT}publicKey` }),  '/@context');
    ephemeral('base64-unpadded',           'is written in Base64 without its padding',                         key => ({ ...key, key: key.key.replace(/=+$/u, '') }),   '/key');
    ephemeral('base64-line-feed',            'is written in Base64 with a line feed at its end',                 key => ({ ...key, key: `${key.key}\n` }),                '/key');
    ephemeral('cut-short',                 'lacks its last byte',                                              key => ({ ...key, key: cose.subarray(0, -1).toString('base64') }), '/key');
    ephemeral('private',                   'contains its private part as well',                                key => ({ ...key, key: Buffer.concat([ Buffer.of(0xa4), cose.subarray(1), Buffer.from('235820', 'hex'), Buffer.alloc(32, 171) ]).toString('base64') }), '/key');

    // Its times: written to the millisecond in UTC, a window of 15 minutes at most.
    for (const property of [ 'consentedAt', 'notAfter' ]) {
        const written = property === 'consentedAt' ? at(-20_000) : at(280_000);
        consent(`${kebab(property)}-missing`,      `whose consent has no ${property}`,                         { [property]: undefined },                               noText(property));
        consent(`${kebab(property)}-number`,       `whose consent gives its ${property} as a number`,          { [property]: time(written) },                           noText(property));
        consent(`${kebab(property)}-without-ms`,   `whose consent writes its ${property} without milliseconds`, { [property]: written.replace('.000Z', 'Z') },          noTime(property, written.replace('.000Z', 'Z')));
        consent(`${kebab(property)}-with-offset`,  `whose consent writes its ${property} with an offset`,      { [property]: written.replace('Z', '+00:00') },          noTime(property, written.replace('Z', '+00:00')));
        consent(`${kebab(property)}-no-day`,       `whose consent names the 31st of June for its ${property}`, { [property]: written.replace('-06-01', '-06-31') },     noTime(property, written.replace('-06-01', '-06-31'), `'${written.replace('-06-01', '-06-31')}' is no point in time!`));
    }
    consent('window-of-0-ms',              'whose consent ends when it is given',                              { notAfter: at(-20_000) },                               WINDOW);
    consent('window-backwards',            'whose consent ends 1 ms before it is given',                       { notAfter: at(-20_001) },                               WINDOW);
    consent('window-900001-ms',            'whose consent is valid for 15 minutes and 1 ms',                   { notAfter: at(-20_000 + 900_001) },                     WINDOW);

    for (const [ id, what, value ] of [ [ 'missing', 'no signature of the customer', undefined ], [ 'empty', 'an empty text for the signature of the customer', '' ], [ 'null', 'null for the signature of the customer', null ],
                                        [ 'number', 'a number for the signature of the customer', 1 ], [ '131073-characters', 'a signature of the customer of 131,073 characters, one more than there may be', 'A'.repeat(131_073) ] ])
        row(`consent-value-${id}`,         `whose consent gives ${what}`,                                      receiptOf({ value: () => value }), [ '/consent/value' ], SIZE);

    // The receipt around it.
    receipt('unknown-property',            'that names the customer besides',                                  { customer: 'Alice' },                                   unread('Customer consent receipt', 'customer'));
    receipt('without-context',             'without its @context',                                             { '@context': undefined },                               CONTEXT_OF_RECEIPT);
    receipt('context-of-the-consent',      'of the @context of a consent',                                     { '@context': CONSENT_CONTEXT },                         CONTEXT_OF_RECEIPT);
    receipt('without-consent',             'without the consent it countersigns',                              { consent: undefined },                                  'Customer consent must be a JSON object');
    receipt('consent-null',                'that gives null for the consent it countersigns',                  { consent: null },                                       'Customer consent must be a JSON object');
    receipt('consent-text',                'that gives the consent it countersigns as a text',                 { consent: canonical(receiptOf().consent) },             'Customer consent must be a JSON object');
    receipt('role-missing',                'that names no role',                                               { role: undefined },                                     ROLE);
    receipt('role-network-operator',       'of the role roamingNetworkOperator',                               { role: 'roamingNetworkOperator' },                      ROLE);
    receipt('role-uppercase',              'of the role ChargingStationOperator, its first letter in uppercase', { role: 'ChargingStationOperator' },                   ROLE);
    for (const property of [ 'signer', 'algorithm', 'keyId' ]) {
        receipt(`receipt-${kebab(property)}-missing`, `that names no ${property}`,                             { [property]: undefined },                               RECEIPT_IDENTITY);
        receipt(`receipt-${kebab(property)}-empty`,   `that gives an empty text for its ${property}`,          { [property]: '' },                                      RECEIPT_IDENTITY);
        receipt(`receipt-${kebab(property)}-null`,    `that gives null for its ${property}`,                   { [property]: null },                                    RECEIPT_IDENTITY);
    }
    receipt('signer-space-at-its-end',     'that gives a text with a space at its end for its signer',         { signer: 'DE*POI ' },                                   RECEIPT_IDENTITY);
    receipt('provider-of-adhoc',           'the e-mobility provider countersigns, its consent paid ad hoc',    { role: EMSP_ROLE, signer: EMSP },                       PROVIDER);
    row('provider-not-named',              'the e-mobility provider countersigns, its consent naming none',    roaming({ consent: { eMobilityProviderId: undefined } }), [ '/consent/eMobilityProviderId', '/consent/value' ], PROVIDER, { control: 'roaming' });
    row('provider-of-another-signer',      'the e-mobility provider countersigns, its signer another one than its consent names', roaming({ receipt: { signer: OTHER_EMSP } }), [ '/signer' ], PROVIDER, { control: 'roaming' });
    receipt('countersigned-at-missing',    'that does not say when it was countersigned',                      { countersignedAt: undefined },                          noText('countersignedAt'));
    receipt('countersigned-at-null',       'that gives null for when it was countersigned',                    { countersignedAt: null },                               noText('countersignedAt'));
    receipt('countersigned-at-without-ms', 'that says without milliseconds when it was countersigned',         { countersignedAt: at(-19_000).replace('.000Z', 'Z') },  noTime('countersignedAt', at(-19_000).replace('.000Z', 'Z')));
    receipt('countersigned-at-with-offset', 'that says with an offset when it was countersigned',              { countersignedAt: at(-19_000).replace('Z', '+00:00') }, noTime('countersignedAt', at(-19_000).replace('Z', '+00:00')));
    receipt('countersigned-1-ms-before',   'countersigned 1 ms before the consent was given',                  { countersignedAt: at(-20_001) },                        WITHIN);
    receipt('countersigned-1-ms-after',    'countersigned 1 ms after the consent ended',                       { countersignedAt: at(280_001) },                        WITHIN);
    for (const [ id, what, value ] of [ [ 'missing', 'without its countersignature', undefined ], [ 'empty', 'that gives an empty text for its countersignature', '' ], [ 'null', 'that gives null for its countersignature', null ],
                                        [ '131073-characters', 'that gives a countersignature of 131,073 characters, one more than there may be', 'A'.repeat(131_073) ] ])
        rows.push({ id: `value-${id}`, what, receipt: value === undefined ? without(receiptOf(), 'value') : { ...receiptOf(), value }, where: [ '/value' ], reason: COUNTER_SIZE });

    return rows;

}

/** What is taken as it is read: [ id, what, receipt ]. */
const readTaken = ({ at, receiptOf, roaming, OFFER, TARIFF, STATEMENT }) => [
    [ 'valid',                    'of the CPO, of a charging tariff and a price statement',                                      receiptOf() ],
    [ 'roaming',                  'of an e-mobility provider, of its offer alone',                                               roaming() ],
    [ 'contract-of-a-provider',   'of the CPO, its consent naming the e-mobility provider of a contract',                        receiptOf({ consent: { chargingMode: 'contract', eMobilityProviderId: EMSP } }) ],
    [ 'contract-of-nobody',       'of the CPO, its consent of a contract, naming no e-mobility provider',                        receiptOf({ consent: { chargingMode: 'contract' } }) ],
    [ 'of-everything',            'of a charging tariff, a price statement and an offer',                                        receiptOf({ terms: { ...TARIFF, ...STATEMENT, ...OFFER } }) ],
    [ 'of-a-tariff',              'of a charging tariff alone',                                                                  receiptOf({ terms: TARIFF }) ],
    [ 'of-an-offer',              'of the CPO, of an offer alone, paid ad hoc',                                                  receiptOf({ terms: OFFER }) ],
    [ 'of-a-tariff-and-an-offer', 'of a charging tariff and an offer',                                                           receiptOf({ terms: { ...TARIFF, ...OFFER } }) ],
    [ 'window-of-15-minutes',     'whose consent is valid for 15 minutes, as long as it may be',                                 receiptOf({ consent: { notAfter: at(-20_000 + 900_000) } }) ],
    [ 'window-of-1-ms',           'whose consent is valid for 1 ms, countersigned as it ends',                                   receiptOf({ consent: { notAfter: at(-19_999) }, receipt: { countersignedAt: at(-19_999) } }) ],
    [ 'nonce-of-17-bytes',        'whose consent has a nonce of 17 bytes',                                                       receiptOf({ consent: { nonce: 'ab'.repeat(17) } }) ],
    [ 'nonce-of-64-bytes',        'whose consent has a nonce of 64 bytes, as long as it may be',                                 receiptOf({ consent: { nonce: 'ab'.repeat(64) } }) ],
    [ 'evse-id-512-characters',   'whose consent names an EVSEId of 512 characters, as long as it may be',                       receiptOf({ consent: { EVSEId: 'D'.repeat(512) } }) ],
    [ 'es256',                    'whose customer signs in ES256',                                                               receiptOf({ customer: DRIVER_256 }) ],
    [ 'with-the-consent',         'countersigned when the consent was given',                                                    receiptOf({ receipt: { countersignedAt: at(-20_000) } }) ],
    [ 'signatures-not-verified',  'whose signatures are no Base64: as it is read they are not verified',                         { ...receiptOf({ value: () => '?' }), value: '?' } ],
    [ 'value-131072-characters',  'of a countersignature of 131,072 characters, as long as it may be',                           { ...receiptOf(), value: 'A'.repeat(131_072) } ],
];


// ---- What a receipt read fails for as it is verified for a session, and what is taken of it: the receipt, what the verifier
//      asks for (`use`), and the detail of the verdict.

/** The CPO's price statement for a session paid ad hoc; and the offer of an e-mobility provider, for one of a contract. */
const HERE  = { tariff: true, statement: true, request: { chargingMode: 'adhoc' } };
const THERE = { offer: true, provider: 'valid', request: { chargingMode: 'contract', providerId: EMSP } };

function verdictRows(parts) {

    const { at, receiptOf, roaming, OFFER, TARIFF, STATEMENT } = parts;
    const rows  = [];
    const row   = (id, what, receipt, use, detail, more = {}) => rows.push({ id, what, receipt, use: { ...use, request: { ...use.request } }, detail, ...more });
    const taken = (id, what, receipt, use = HERE, more = {}) => row(id, what, receipt, use, null, more);
    const ask   = (use, request, more = {}) => ({ ...use, ...more, request: Object.fromEntries(Object.entries({ ...use.request, ...request }).filter(([ , value ]) => value !== undefined)) });
    const valid = receiptOf(), travelling = roaming();
    const other = (text) => sha256(utf8(`customer-consents, ${text}`));

    taken('valid',                          'A receipt of the CPO for the charging tariff and the price statement of a session',                     valid);
    taken('roaming',                        'A receipt of the e-mobility provider for its offer',                                                    travelling, THERE);

    // No receipt.
    row('text',                             'A text instead of a receipt',                                                                           'receipt',            HERE, 'Customer consent receipt must be a JSON object', { unread: true });
    row('array',                            'A receipt within an array',                                                                             [ valid ],            HERE, 'Customer consent receipt must be a JSON object', { unread: true });
    row('null',                             'null instead of a receipt, which is no receipt left out',                                               null,                 HERE, 'Customer consent receipt must be a JSON object', { unread: true, name: 'consent-receipt-null' });
    row('not-read',                         'A receipt which can not be read, its consent valid for 15 minutes and 1 ms',                            receiptOf({ consent: { notAfter: at(-20_000 + 900_001) } }), HERE, WINDOW, { unread: true });

    // The key of the customer is nobody else's.
    row('key-of-the-cpo',                   'A receipt whose customer signs with another key of the CPO than the one countersigning it',             receiptOf({ customer: OTHER_USAGE }), HERE, REUSED);
    row('key-of-the-provider',              'A receipt of the e-mobility provider whose customer signs with its signing key',                        roaming({ customer: EMSP_KEY }), THERE, REUSED);
    row('identity-key-of-the-provider',     'A receipt of the e-mobility provider whose customer signs with its identity key',                       roaming({ customer: EMSP_IDENTITY }), THERE, REUSED);
    row('provider-key-of-a-cpo-receipt',    'A receipt of the CPO whose customer signs with the signing key of the e-mobility provider of the session',
        receiptOf({ customer: EMSP_KEY, consent: { chargingMode: 'contract', eMobilityProviderId: EMSP } }), ask(HERE, { chargingMode: 'contract', providerId: EMSP }, { provider: 'valid' }), REUSED);
    row('key-excluded',                     'A receipt whose customer signs with a key of the roaming network operator, which the verifier names as excluded', receiptOf({ customer: RNO_KEY }), ask(HERE, { excludedKeyMaterial: [ RNO_KEY.json['@id'] ] }), REUSED);
    taken('another-key-excluded',           'A receipt, the verifier excluding the key of the roaming network operator, not the one of its customer', valid, ask(HERE, { excludedKeyMaterial: [ RNO_KEY.json['@id'] ] }));

    // What the customer signed.
    row('customer-signature-of-another-key', 'A receipt whose consent is signed with another key than it gives',                                     receiptOf({ customerSigns: STRANGER }), HERE, CUSTOMER);
    row('customer-signature-of-another-consent', 'A receipt whose consent was given another nonce once the customer had signed it, countersigned as it is', (() => {
        const signed = receiptOf().consent;
        return receiptOf({ consent: { nonce: 'ab'.repeat(16) }, value: () => signed.value });
    })(), HERE, CUSTOMER);
    row('customer-algorithm-es256',         'A receipt whose consent names ES256 for the Ed25519 key of the customer',                               receiptOf({ consent: { algorithm: 'ES256' } }), HERE, CUSTOMER);
    row('customer-algorithm-lowercase',     'A receipt whose consent names the algorithm "ed25519"',                                                 receiptOf({ consent: { algorithm: 'ed25519' } }), HERE, CUSTOMER);
    row('customer-algorithm-of-nobody',     'A receipt whose consent names an algorithm nobody knows',                                               receiptOf({ consent: { algorithm: 'RS1' } }), HERE, CUSTOMER);
    row('customer-signature-unpadded',      'A receipt whose customer\'s signature is written in Base64 without its padding',                        receiptOf({ value: value => value.replace(/=+$/u, '') }), HERE, CUSTOMER);
    row('customer-signature-cut-short',     'A receipt whose customer\'s signature lacks its last byte',                                             receiptOf({ value: value => Buffer.from(value, 'base64').subarray(0, -1).toString('base64') }), HERE, CUSTOMER);
    taken('es256',                          'A receipt whose customer signs in ES256',                                                               receiptOf({ customer: DRIVER_256 }));

    // The session: its network, its EVSE and its start.
    row('of-another-network',               'A receipt of another roaming network',                                                                  receiptOf({ consent: { roamingNetworkId: 'CHARGY-OTHER' } }), HERE, COVERS);
    row('of-another-evse',                  'A receipt of another EVSE',                                                                             receiptOf({ consent: { EVSEId: 'DE*POI*E1*2' } }), HERE, COVERS);
    row('of-the-evse-in-lowercase',         'A receipt naming its EVSE in lowercase',                                                                receiptOf({ consent: { EVSEId: 'de*poi*e1*1' } }), HERE, COVERS);
    row('countersigned-1-ms-after-the-start', 'A receipt countersigned 1 ms after the session started',                                              receiptOf({ receipt: { countersignedAt: at(1) } }), HERE, COVERS);
    taken('countersigned-at-the-start',     'A receipt countersigned when the session started',                                                      receiptOf({ receipt: { countersignedAt: at(0) } }));
    row('started-1-ms-after-its-end',       'A session started 1 ms after the consent ended',                                                        valid, ask(HERE, { chargingStarted: at(280_001) }), COVERS);
    taken('started-at-its-end',             'A session started when the consent ended',                                                              valid, ask(HERE, { chargingStarted: at(280_000) }));

    // Who countersigned it, and with which key.
    row('of-another-operator',              'A receipt of another charging station operator, signed with the key of this one',                       receiptOf({ receipt: { signer: 'DE*OTHER' } }), HERE, SIGNER);
    row('of-an-unknown-key',                'A receipt countersigned with a key the station proof does not give',                                    receiptOf({ counter: STRANGER }), HERE, SIGNER);
    row('of-a-key-of-another-usage',        'A receipt countersigned with a key of the CPO which may sign its infrastructure alone',                 receiptOf({ counter: OTHER_USAGE }), HERE, SIGNER);
    row('of-a-key-beginning-later',         'A receipt countersigned with a key of the CPO which is valid from 1 ms after the start on, the session started then', receiptOf({ counter: BEGUN }), ask(HERE, { chargingStarted: at(1) }), SIGNER);
    taken('of-a-key-beginning-with-it',     'A receipt countersigned with a key of the CPO in its first millisecond, the session started then',      receiptOf({ counter: BEGUN, receipt: { countersignedAt: at(1) } }), ask(HERE, { chargingStarted: at(1) }));
    row('of-a-key-ended-at-the-start',      'A receipt countersigned with a key of the CPO which ended 1 ms before the session started',             receiptOf({ counter: ENDING }), ask(HERE, { chargingStarted: at(30_001) }), SIGNER);
    taken('of-a-key-ending-with-the-start', 'A receipt countersigned with a key of the CPO ending when the session started',                         receiptOf({ counter: ENDING }), ask(HERE, { chargingStarted: at(30_000) }));
    row('of-a-compromised-key',             'A receipt countersigned when its key was already compromised, from that millisecond on',                valid, { ...HERE, revocations: [ { keyId: CPO_KEY.json['@id'], invalidFrom: at(-19_000) } ] }, SIGNER);
    taken('of-a-key-compromised-later',     'A receipt whose key was compromised 1 ms after it was countersigned',                                   valid, { ...HERE, revocations: [ { keyId: CPO_KEY.json['@id'], invalidFrom: at(-18_999) } ] });
    taken('of-another-compromised-key',     'A receipt, another key of the CPO being compromised',                                                   valid, { ...HERE, revocations: [ { keyId: OTHER_USAGE.json['@id'], invalidFrom: at(-3_600_000) } ] });
    row('roaming-of-another-provider',      'A receipt of the e-mobility provider for a session of another one',                                     travelling, ask(THERE, { providerId: OTHER_EMSP }), SIGNER);
    row('roaming-of-no-provider',           'A receipt of an e-mobility provider, the verifier knowing none',                                        travelling, ask(THERE, { providerId: undefined }, { provider: undefined }), SIGNER);
    row('roaming-without-its-keys',         'A receipt of the e-mobility provider of the session, the verifier having no key of it',                 travelling, ask(THERE, {}, { provider: undefined }), SIGNER);
    taken('roaming-of-the-provider-alone',  'A receipt of the e-mobility provider the verifier gives, not naming it besides',                        travelling, ask(THERE, { providerId: undefined }));
    row('roaming-of-the-key-of-the-cpo',    'A receipt of the e-mobility provider countersigned with the key of the CPO',                            roaming({ counter: CPO_KEY }), THERE, SIGNER);
    row('roaming-of-an-identity-key',       'A receipt of the e-mobility provider countersigned with its identity key',                              roaming({ counter: EMSP_IDENTITY }), THERE, SIGNER);
    row('roaming-of-a-key-of-another-usage', 'A receipt of the e-mobility provider whose key may sign charging tariffs alone',                       travelling, { ...THERE, provider: 'key-of-another-usage' }, SIGNER);
    taken('roaming-without-identity-keys',  'A receipt of the e-mobility provider, which has no identity keys',                                      travelling, { ...THERE, provider: 'without-identity-keys' });
    taken('roaming-of-a-key-of-every-usage', 'A receipt of the e-mobility provider whose key names no usages',                                       travelling, { ...THERE, provider: 'key-of-every-usage' });
    row('roaming-of-a-compromised-key',     'A receipt of the e-mobility provider whose key was compromised before',                                 travelling, { ...THERE, revocations: [ { keyId: EMSP_KEY.json['@id'], invalidFrom: at(-20_000) } ] }, SIGNER);

    // The countersignature, which covers the signature of the customer as well.
    row('countersignature-of-another-key',  'A receipt countersigned with another key than it names',                                                receiptOf({ counterSigns: STRANGER }), HERE, COUNTER);
    row('countersignature-of-another-time', 'A receipt whose countersignedAt was moved by 1 ms once it was countersigned',                           { ...valid, countersignedAt: at(-18_999) }, HERE, COUNTER);
    row('countersignature-algorithm-es256', 'A receipt naming ES256 for the Ed25519 key of the CPO',                                                 receiptOf({ receipt: { algorithm: 'ES256' } }), HERE, COUNTER);
    row('countersignature-unpadded',        'A receipt whose countersignature is written in Base64 without its padding',                             { ...valid, value: valid.value.replace(/=+$/u, '') }, HERE, COUNTER);
    row('countersignature-of-the-twin',     'A receipt whose customer\'s signature in ES256 was replaced by its twin (n - s), which verifies as well, once it was countersigned', (() => {
        const receipt = receiptOf({ customer: DRIVER_256 }), value = Buffer.from(receipt.consent.value, 'base64');
        return { ...receipt, consent: { ...receipt.consent, value: Buffer.concat([ value.subarray(0, 32), bytesOf(P256.n - bigintOf(value.subarray(32)), 32) ]).toString('base64') } };
    })(), HERE, COUNTER);

    // What the customer consented to is what the session is billed by.
    taken('mode-not-asked',                 'A receipt, the verifier not asking for a charging mode',                                                valid, ask(HERE, { chargingMode: undefined }));
    row('of-another-mode',                  'A receipt of a contract for a session paid ad hoc',                                                     receiptOf({ consent: { chargingMode: 'contract' } }), HERE, TERMS);
    taken('cpo-of-a-contract',              'A receipt of the CPO for a session of a contract with the e-mobility provider it names',                receiptOf({ consent: { chargingMode: 'contract', eMobilityProviderId: EMSP } }), ask(HERE, { chargingMode: 'contract', providerId: EMSP }));
    row('cpo-of-another-provider',          'A receipt of the CPO naming another e-mobility provider than the session',                              receiptOf({ consent: { chargingMode: 'contract', eMobilityProviderId: EMSP } }), ask(HERE, { chargingMode: 'contract', providerId: OTHER_EMSP }), TERMS);
    row('cpo-of-no-provider',               'A receipt of the CPO of a contract naming no e-mobility provider, the session of one',                  receiptOf({ consent: { chargingMode: 'contract' } }), ask(HERE, { chargingMode: 'contract', providerId: EMSP }), TERMS);
    taken('cpo-provider-not-asked',         'A receipt of the CPO naming an e-mobility provider, the verifier not asking for one',                   receiptOf({ consent: { chargingMode: 'contract', eMobilityProviderId: EMSP } }), ask(HERE, { chargingMode: 'contract' }));
    const terms = { ...TARIFF, ...STATEMENT };
    row('of-another-tariff-id',             'A receipt naming another charging tariff, its hash the one of the session',                             receiptOf({ terms: { ...terms, chargingTariffId: 'DE*POI*T2' } }), HERE, TERMS);
    row('of-another-tariff-hash',           'A receipt naming the charging tariff of the session, of another content',                               receiptOf({ terms: { ...terms, tariffSHA256: other('a tariff') } }), HERE, TERMS);
    row('of-another-statement-digest',      'A receipt of another digest than that of the price statement of the session',                           receiptOf({ terms: { ...terms, priceStatementDigest: other('a digest') } }), HERE, TERMS);
    row('of-another-statement-hash',        'A receipt of the price statement of the session signed otherwise',                                      receiptOf({ terms: { ...terms, priceStatementSHA256: other('a price statement') } }), HERE, TERMS);
    row('of-another-offer-id',              'A receipt of the e-mobility provider naming another offer, its hash the one of the session',            roaming({ terms: { ...OFFER, chargingTariffOfferId: 'gdf-roaming-night' } }), THERE, TERMS);
    row('of-another-offer-hash',            'A receipt of the e-mobility provider naming the offer of the session, of another content',              roaming({ terms: { ...OFFER, offerSHA256: other('an offer') } }), THERE, TERMS);
    row('statement-not-consented-to',       'A receipt of a charging tariff alone, the session billed by a price statement',                         receiptOf({ terms: TARIFF }), HERE, TERMS);
    row('statement-not-given',              'A receipt of a price statement, the session having none',                                               valid, { ...HERE, statement: false }, TERMS);
    row('tariff-not-given',                 'A receipt of a charging tariff alone, the session having none, but an offer',                           receiptOf({ terms: { ...TARIFF, ...OFFER } }), { ...HERE, tariff: false, statement: false, offer: true }, TERMS);
    row('offer-not-consented-to',           'A receipt of a charging tariff and a price statement, the session of an offer as well',                 valid, { ...HERE, offer: true }, TERMS);
    row('offer-not-given',                  'A receipt of an offer besides, the session of none',                                                    receiptOf({ terms: { ...terms, ...OFFER } }), HERE, TERMS);
    taken('of-everything',                  'A receipt of the charging tariff, the price statement and the offer of a session',                      receiptOf({ terms: { ...terms, ...OFFER } }), { ...HERE, offer: true });
    taken('of-a-tariff',                    'A receipt of the charging tariff of a session without a price statement',                               receiptOf({ terms: TARIFF }), { ...HERE, statement: false });

    // What the app of the driver holds of it.
    const KEY_PIN = { expectedEphemeralKeyThumbprint: DRIVER.json['@id'] }, RECEIPT_PIN = { expectedReceiptSHA256: hashedAs(valid) };
    taken('pinned-key',                     'A receipt of the key the app of the driver made',                                                       valid, { ...HERE, policy: KEY_PIN });
    taken('pinned-receipt',                 'The receipt the app of the driver was given',                                                           valid, { ...HERE, policy: RECEIPT_PIN });
    taken('pinned-both',                    'The receipt the app of the driver was given, of the key it made',                                       valid, { ...HERE, policy: { ...KEY_PIN, ...RECEIPT_PIN } });
    taken('pinned-nothing',                 'A receipt under a policy which pins nothing',                                                           valid, { ...HERE, policy: {} });
    row('pinned-to-another-key',            'A receipt of another key than the app of the driver made',                                              valid, { ...HERE, policy: { expectedEphemeralKeyThumbprint: STRANGER.json['@id'] } }, PINNED);
    row('pinned-to-another-receipt',        'Another receipt than the app of the driver was given, of the same key',                                 valid, { ...HERE, policy: { ...KEY_PIN, expectedReceiptSHA256: hashedAs(travelling) } }, PINNED);
    row('pinned-to-the-receipt-unsigned',   'A receipt pinned by the SHA-256 of what is countersigned, without the countersignature',                valid, { ...HERE, policy: { expectedReceiptSHA256: hashedAs(without(valid, 'value')) } }, PINNED);

    return rows;

}

/**
 * What the keys of an e-mobility provider given as JSON are refused for, as those of one in the content of a roaming network
 * (4.1; decided by Achim, O21): [ id, what, provider, where, reason, deviation ]. The reason is what both say of the content.
 */
function providerRows({ providers: { valid } }) {
    const [ key ] = valid.signingKeys, [ identityKey ] = valid.identityKeys;
    return [
        [ 'signing-key-twice',         'gives a signing key twice',                                       { ...valid, signingKeys:  [ key, key ] },                                    '/signingKeys/1',          'must not be given twice!',                            'provider-keys-csharp'     ],
        [ 'identity-key-twice',        'gives an identity key twice',                                     { ...valid, identityKeys: [ identityKey, identityKey ] },                    '/identityKeys/1',         'must not be given twice!',                            'provider-keys-csharp'     ],
        [ 'key-unknown-property',      'gives a signing key naming a colour',                             { ...valid, signingKeys:  [ { ...key, colour: 'blue' } ] },                  '/signingKeys/0/colour',   "must not name the property 'colour'!",                'provider-keys-typescript' ],
        [ 'identity-keys-null',        'gives null for its identity keys',                                { ...valid, identityKeys: null },                                            '/identityKeys',           'must be a JSON array!',                               'provider-keys-typescript' ],
        [ 'signing-keys-object',       'gives its signing key without an array',                          { ...valid, signingKeys:  key },                                             '/signingKeys',            'must be a JSON array!'                                                           ],
        [ 'key-of-both-kinds',         'gives its signing key as an identity key as well',                { ...valid, identityKeys: [ without(key, 'usages') ] },                      '/identityKeys/0',         'must not be both a signing and an identity key!',     'provider-keys-both'       ],
        [ 'identity-key-of-usages',    'gives an identity key naming what it signs',                      { ...valid, identityKeys: [ { ...identityKey, usages: [ 'party' ] } ] },     '/identityKeys/0/usages',  'names no usages: they are of signing keys!',          'provider-keys-both'       ],
        [ 'calibration-certificates',  'gives a signing key that may sign calibration certificates, which a calibration laboratory alone does', { ...valid, signingKeys: [ { ...key, usages: [ 'calibrationCertificates', ...key.usages ] } ] }, '/signingKeys/0/usages', "may not name the usage 'calibrationCertificates'!", 'provider-keys-both' ],
    ];
}

/** What a policy is refused for: [ id, what, policy, where, reason ], against one pinning the key and the receipt. */
function policyRows({ receiptOf }) {
    const pins = { expectedEphemeralKeyThumbprint: DRIVER.json['@id'], expectedReceiptSHA256: hashedAs(receiptOf()) };
    return { pins, rows: [
        [ 'unknown-property',      'names a nonce expected as well',                                  { ...pins, expectedNonce: '00' },                                                       '/expectedNonce',                  unread('Customer consent policy', 'expectedNonce') ],
        [ 'text',                  'is a text, the thumbprint alone',                                 pins.expectedEphemeralKeyThumbprint,                                                    '',                                'Customer consent policy must be a JSON object' ],
        [ 'key-uppercase',         'writes the thumbprint of the key in uppercase digits',            { ...pins, expectedEphemeralKeyThumbprint: pins.expectedEphemeralKeyThumbprint.toUpperCase() }, '/expectedEphemeralKeyThumbprint', EVALUATION ],
        [ 'key-63-digits',         'gives a thumbprint of the key of 63 digits',                      { ...pins, expectedEphemeralKeyThumbprint: pins.expectedEphemeralKeyThumbprint.slice(1) },       '/expectedEphemeralKeyThumbprint', EVALUATION ],
        [ 'key-null',              'gives null for the thumbprint of the key',                        { ...pins, expectedEphemeralKeyThumbprint: null },                                      '/expectedEphemeralKeyThumbprint', by(EVALUATION, noText('expectedEphemeralKeyThumbprint')) ],
        [ 'key-number',            'gives a number for the thumbprint of the key',                    { ...pins, expectedEphemeralKeyThumbprint: 1 },                                         '/expectedEphemeralKeyThumbprint', by(EVALUATION, noText('expectedEphemeralKeyThumbprint')) ],
        [ 'receipt-empty',         'gives an empty text for the digest of the receipt',               { ...pins, expectedReceiptSHA256: '' },                                                 '/expectedReceiptSHA256',          EVALUATION ],
        [ 'receipt-line-feed',     'gives the digest of the receipt with a line feed at its end',     { ...pins, expectedReceiptSHA256: `${pins.expectedReceiptSHA256}\n` },                  '/expectedReceiptSHA256',          EVALUATION ],
        [ 'receipt-null',          'gives null for the digest of the receipt',                        { ...pins, expectedReceiptSHA256: null },                                               '/expectedReceiptSHA256',          by(EVALUATION, noText('expectedReceiptSHA256')) ],
    ] };
}


// ---- The control: what is calculated here a second time, in the order and the words of WWCP_POI3

const refuse   = (message) => { throw new RangeError(message); };
const isObject = (value) => value !== null && typeof value === 'object' && !Array.isArray(value);
const isHex    = (text) => typeof text === 'string' && /^[0-9a-f]{64}$/u.test(text) && text.length === 64;
const only     = (object, what, names) => Object.keys(object).forEach(name => names.includes(name) || refuse(unread(what, name)));
const identity = (object, name, message) => isPublicationId(object[name], 512) || refuse(message);
const timeOf   = (object, name) => {
    const text = object[name];
    if (typeof text !== 'string')
        refuse(noText(name));
    if (!/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/u.test(text) || Number.isNaN(time(text)) || new Date(text).toISOString() !== text)
        refuse(csharp(noTime(name, text)));
    return time(text);
};
const isSize   = (value) => typeof value === 'string' && value.length >= 1 && value.length <= 131_072;

/** Whether it is a public COSE key of Ed25519 or ES256 and nothing more, its thumbprint its @id. */
function isEphemeralKey(json) {
    if (!isObject(json) || Object.keys(json).sort().join() !== '@id,key' || typeof json.key !== 'string')
        return false;
    const bytes = Buffer.from(json.key, 'base64');
    if (bytes.toString('base64') !== json.key || sha256(bytes) !== json['@id'])
        return false;
    try { decodeCbor(bytes); } catch { return false; }
    return [ DRIVER_256, ...[ 171, 42, 161, 172, 173, 187 ].map(keyOfSeed) ].some(key => key.json.key === json.key);
}

/** The receipt as it is read: when it was countersigned, and the times of its consent. */
function readControl(json) {

    if (!isObject(json))                                          refuse('Customer consent receipt must be a JSON object!');
    only(json, 'Customer consent receipt', [ '@context', 'consent', 'role', 'signer', 'countersignedAt', 'algorithm', 'keyId', 'value' ]);
    if (json['@context'] !== RECEIPT_CONTEXT)                     refuse(CONTEXT_OF_RECEIPT);

    const consent = json.consent;
    if (!isObject(consent))                                       refuse('Customer consent must be a JSON object!');
    only(consent, 'Customer consent', [ '@context', 'roamingNetworkId', 'EVSEId', 'chargingMode', 'chargingTariffId', 'tariffSHA256', 'priceStatementDigest', 'priceStatementSHA256', 'chargingTariffOfferId', 'offerSHA256',
                                        'eMobilityProviderId', 'nonce', 'ephemeralKey', 'consentedAt', 'notAfter', 'algorithm', 'value' ]);
    if (consent['@context'] !== CONSENT_CONTEXT)                  refuse(CONTEXT_OF_CONSENT);
    for (const name of [ 'roamingNetworkId', 'EVSEId', 'algorithm' ])
        identity(consent, name, IDENTITY);
    if (consent.chargingMode !== 'adhoc' && consent.chargingMode !== 'contract') refuse(MODE);
    if (consent.eMobilityProviderId !== undefined) {
        identity(consent, 'eMobilityProviderId', IDENTITY);
        if (consent.chargingMode === 'adhoc')                     refuse(ADHOC);
    }

    const has = (name) => consent[name] !== undefined;
    if (has('chargingTariffId') !== has('tariffSHA256') || has('priceStatementDigest') !== has('priceStatementSHA256') || has('chargingTariffOfferId') !== has('offerSHA256') ||
        (has('priceStatementDigest') && !has('chargingTariffId')) || (!has('tariffSHA256') && !has('offerSHA256')))
        refuse(BINDINGS);
    for (const name of [ 'chargingTariffId', 'chargingTariffOfferId' ].filter(has))
        identity(consent, name, IDENTITY);
    for (const name of [ 'tariffSHA256', 'priceStatementDigest', 'priceStatementSHA256', 'offerSHA256' ].filter(has))
        if (!isHex(consent[name]))                                refuse(BINDINGS);

    if (typeof consent.nonce !== 'string' || !/^[0-9a-f]+$/u.test(consent.nonce) || consent.nonce.endsWith('\n') || consent.nonce.length % 2 !== 0 || consent.nonce.length < 32 || consent.nonce.length > 128) refuse(NONCE);
    if (!isEphemeralKey(consent.ephemeralKey))                    refuse(KEY);
    const consentedAt = timeOf(consent, 'consentedAt'), notAfter = timeOf(consent, 'notAfter');
    if (notAfter <= consentedAt || notAfter - consentedAt > 900_000) refuse(WINDOW);
    if (!isSize(consent.value))                                   refuse(SIZE);

    if (json.role !== CPO_ROLE && json.role !== EMSP_ROLE)        refuse(ROLE);
    for (const name of [ 'signer', 'algorithm', 'keyId' ])
        identity(json, name, RECEIPT_IDENTITY);
    if (json.role === EMSP_ROLE && (consent.chargingMode !== 'contract' || consent.eMobilityProviderId !== json.signer)) refuse(PROVIDER);
    const countersignedAt = timeOf(json, 'countersignedAt');
    if (countersignedAt < consentedAt || countersignedAt > notAfter) refuse(WITHIN);
    if (!isSize(json.value))                                      refuse(COUNTER_SIZE);

    return { consent, notAfter, countersignedAt };

}

/** The keys of a provider as those of a party of the content (4.1). */
function providerControl(json) {
    for (const name of [ 'signingKeys', 'identityKeys' ].filter(name => json[name] !== undefined)) {
        if (!Array.isArray(json[name]))                           refuse(`The ${name} must be a JSON array!`);
        for (const key of json[name])
            only(key, `The public key '${key['@id']}'`, [ '@id', '@context', 'key', 'notBefore', 'notAfter', 'holder', 'usages' ]);
        if (json[name].some(key => canonical(key.usages ?? []) !== canonical([ ...new Set(key.usages ?? []) ].sort()))) refuse('The usages of a public key are written in their ordinal order!');
        if (new Set(json[name].map(key => key['@id'])).size !== json[name].length) refuse(`A key of the ${name} must not be given twice!`);
    }
    const signing = json.signingKeys ?? [], identities = json.identityKeys ?? [];
    if (signing.some(key => identities.some(other => other['@id'] === key['@id']))) refuse('A key must not be both a signing and an identity key!');
    if (identities.some(key => key.usages !== undefined))         refuse('An identity key names no usages: they are of signing keys!');
    if (signing.some(key => key.usages?.includes('calibrationCertificates'))) refuse("A signing key may not name the usage 'calibrationCertificates'!");
}

/** A signature, in an algorithm of its key, written in canonical Base64. */
const signs = (algorithm, key, text, value) => algorithm === (key.startsWith('owEB') ? 'Ed25519' : 'ES256') && Buffer.from(value, 'base64').toString('base64') === value && Buffer.from(value, 'base64').length === 64 && verifiesWith(algorithm, key, text, value) === true;

/** The detail a receipt fails for, null for one that holds. */
function verdictControl(parts, receipt, use) {

    const { operator, tariff, statement, offer, providers } = parts, { request, policy } = use;
    const invalid = (detail) => detail;
    let read;
    try { read = readControl(receipt); } catch (error) { if (error instanceof RangeError) return error.message; throw error; }

    const { consent, countersignedAt, notAfter } = read, started = time(request.chargingStarted ?? parts.start);
    const provider   = use.provider === undefined ? undefined : providers[use.provider], providerId = request.providerId ?? provider?.['@id'];
    const excluded   = [ ...operator.signingKeys, ...operator.identityKeys ?? [], ...provider?.signingKeys ?? [], ...provider?.identityKeys ?? [] ].map(key => key['@id']).concat(request.excludedKeyMaterial ?? []);

    if (excluded.includes(consent.ephemeralKey['@id']))           return invalid(REUSED);
    if (!signs(consent.algorithm, consent.ephemeralKey.key, canonical(without(consent, 'value')), consent.value)) return invalid(CUSTOMER);
    if (consent.roamingNetworkId !== NETWORK || consent.EVSEId !== EVSE || countersignedAt > started || started > notAfter) return invalid(COVERS);

    const keys       = receipt.role === CPO_ROLE ? operator.signingKeys : provider?.signingKeys ?? [];
    const key        = keys.find(item => item['@id'] === receipt.keyId);
    if (receipt.signer !== (receipt.role === CPO_ROLE ? operator['@id'] : providerId) || key === undefined || [ countersignedAt, started ].some(at => at < time(key.notBefore) || at > time(key.notAfter)) ||
        !(key.usages ?? [ 'priceStatements' ]).includes('priceStatements') || (use.revocations ?? []).some(item => item.keyId === key['@id'] && countersignedAt >= time(item.invalidFrom)))
        return invalid(SIGNER);
    if (!signs(receipt.algorithm, key.key, canonical(without(receipt, 'value')), receipt.value)) return invalid(COUNTER);

    const terms      = { ...(use.tariff ? { chargingTariffId: tariff['@id'], tariffSHA256: hashedAs(tariff) } : {}), ...(use.statement ? { priceStatementDigest: digestOf(statement), priceStatementSHA256: hashedAs(statement) } : {}),
                         ...(use.offer ? { chargingTariffOfferId: offer['@id'], offerSHA256: hashedAs(offer) } : {}) };
    if ((request.chargingMode !== undefined && consent.chargingMode !== request.chargingMode) || (providerId !== undefined && consent.eMobilityProviderId !== providerId) ||
        [ 'chargingTariffId', 'tariffSHA256', 'priceStatementDigest', 'priceStatementSHA256', 'chargingTariffOfferId', 'offerSHA256' ].some(name => consent[name] !== terms[name]))
        return invalid(TERMS);
    if ((policy?.expectedEphemeralKeyThumbprint ?? consent.ephemeralKey['@id']) !== consent.ephemeralKey['@id'] || (policy?.expectedReceiptSHA256 ?? hashedAs(receipt)) !== hashedAs(receipt))
        return invalid(PINNED);
    return null;

}


// ---- The documents and the vectors

const verdictName = (row) => `verify-${row.id}`;

/** The receipts by name, those read and those verified (verify-*), with the offer, the e-mobility providers and the policies a verifier holds. */
function customerConsentDocument({ evidence, start }) {
    const parts    = scenario(evidence, start), policies = policyRows(parts);
    const verdicts = verdictRows(parts);
    return copyOf({
        receipts:  Object.fromEntries([ ...readTaken(parts).map(([ id, , receipt ]) => [ id, receipt ]), ...readRows(parts).map(row => [ row.id, row.receipt ]), ...verdicts.map(row => [ verdictName(row), row.receipt ]) ]),
        offers:    { valid: parts.offer },
        statements: { 'without-sequence': without(parts.statement, 'sequence') },
        evidences: { 'receipt-null': { ...evidence, consentReceipt: null } },
        providers: { ...parts.providers, ...Object.fromEntries(providerRows(parts).map(([ id, , provider ]) => [ id, provider ])) },
        policies:  { valid: policies.pins, ...Object.fromEntries(policies.rows.map(([ id, , policy ]) => [ id, policy ])), ...Object.fromEntries(verdicts.filter(row => row.use.policy !== undefined).map(row => [ verdictName(row), row.use.policy ])) },
    });
}

function customerConsentVectors({ accept, refuse: refused, ref, basis, evidence, evidenceRef, trust, start, sessionCase, sessionResult }) {

    quoted(SPEC, '`chargingMode == "adhoc"`, `nonce` not consisting of `16` to `64` bytes (`32` to `128` even-length lowercase', 'the nonce of a consent, 14.9');
    quoted(SPEC, 'parsing (4.1: no `holder`, `notBefore`, `notAfter` or `usages`), timestamps not written as in 5.4,', 'what an ephemeral key names, 14.9');
    quoted(SPEC, '`notAfter` ≤ `consentedAt` or `notAfter − consentedAt` > `900 s` (`15` minutes), or `value` outside `1..131072`', 'how long a consent is valid, 14.9');
    quoted(SPEC, '`chargingTariffId` and `tariffSHA256`; `chargingTariffOfferId` and `offerSHA256` MUST be given together or', 'the pairs of a consent, 14.9');
    quoted(SPEC, 'MUST equal `signer`), `signer`, `algorithm` and `keyId` MUST be publication identifiers, `countersignedAt`', 'what a receipt names, 14.9');
    quoted(SPEC, '- When no receipt is supplied, status is `"not-proven"` (`customerIdentity: "ephemeral-unlinked"`,', 'what no receipt proves, 14.9');
    quoted(SPEC, '- it parses as a `CustomerConsentReceipt`, `consent.ephemeralKey["@id"]` is disjoint from every RNO, CPO and', 'that the key of a customer is nobody else\'s, 14.9');
    quoted(SPEC, '`chargingStarted`, MUST allow signing `priceStatements` (4.1), MUST NOT be compromised at `countersignedAt`', 'the key countersigning a receipt, 14.9');

    const B          = basis('Customer consent receipts', 'CustomerConsentReceipt.cs');
    const parts      = scenario(evidence, start);
    const receiptRef = (name) => ref(FILE, `/receipts/${name}`);
    const control    = (json) => { try { readControl(json); return undefined; } catch (error) { if (error instanceof RangeError) return error.message; throw error; } };
    const fits       = (found, reason) => typeof found === 'string' && found.replace(/!$/u, '').includes(csharp(reason).replace(/!$/u, ''));
    const wrong      = (id, found, reason) => { throw new Error(`customer-consents: ${id} gives ${JSON.stringify(found)}, not ${JSON.stringify(csharp(reason))}`); };

    const takenByName = new Map(readTaken(parts).map(([ id, , receipt ]) => [ id, receipt ]));
    for (const [ id, what, receipt ] of readTaken(parts)) {
        const found = control(receipt);
        if (found !== undefined)
            wrong(id, found, 'nothing');
        accept({ id: `customerConsentReceipt-taken-${id}`, kind: 'customerConsentReceipt', basis: B, description: `A customer consent receipt ${what}, read alone. Its digest: the SHA-256 of its canonical JSON, its countersignature included.`, receipt: receiptRef(id),
                 result: { digest: hashedAs(receipt), ephemeralKeyId: receipt.consent.ephemeralKey['@id'], role: receipt.role, signer: receipt.signer } });
    }
    for (const { id, what, receipt, where, reason, control: of = 'valid', name } of readRows(parts)) {
        const found = control(receipt);
        if (!fits(found, reason))
            wrong(id, found, reason);
        if (!takenByName.has(of))
            throw new Error(`customer-consents: ${id} has no control ${of}`);
        refused({ id: `customerConsentReceipt-refused-${id}`, kind: 'customerConsentReceipt', basis: B, description: `A customer consent receipt ${what}.`, receipt: receiptRef(id), control: { receipt: receiptRef(of) },
                  ...reasons(reason), ...(name === undefined ? {} : deviation(name)), changes: [ '/receipt/pointer' ], documentChanges: where });
    }

    const at          = (pointer) => evidenceRef(pointer);
    const sessionOf   = (receiptName, use, policyName) => ({
        trust, proof: at('/chargingStationProof'), receipt: receiptRef(receiptName),
        ...(use.tariff    ? { tariff:         at('/chargingStationProof/roamingNetwork/chargingStationOperators/0/chargingTariffs/0') } : {}),
        ...(use.statement ? { priceStatement: at('/priceStatements/0') } : {}),
        ...(use.offer     ? { offer:          ref(FILE, '/offers/valid') } : {}),
        ...(use.provider === undefined ? {} : { provider: ref(FILE, `/providers/${use.provider}`) }),
        request: { evseId: EVSE, chargingStarted: start, ...use.request },
        ...(policyName === undefined && use.revocations === undefined ? {} : { policy: { ...(use.revocations === undefined ? {} : { revocations: use.revocations }), ...(policyName === undefined ? {} : { consentPolicy: ref(FILE, `/policies/${policyName}`) }) } }),
    });

    for (const row of verdictRows(parts)) {
        const { id, what, receipt, use, detail, name } = row;
        const found = verdictControl(parts, receipt, use);
        if (detail === null ? found !== null : !fits(found, detail))
            wrong(verdictName(row), found, detail ?? 'nothing');
        const pinned = use.policy !== undefined && Object.keys(use.policy).length > 0;
        const result = detail === null
                           ? { status: pinned ? 'driver-pinned-receipt-verified' : 'bilateral-receipt-verified', customerIdentity: 'ephemeral-unlinked', driverOrigin: pinned ? 'caller-pinned' : 'unpinned',
                               role: receipt.role, signer: receipt.signer, ephemeralKeyThumbprint: receipt.consent.ephemeralKey['@id'], receiptDigest: hashedAs(receipt) }
                           : { status: 'invalid', customerIdentity: 'ephemeral-unlinked', driverOrigin: 'unpinned', role: null, signer: null,
                               ephemeralKeyThumbprint: row.unread ? null : receipt.consent.ephemeralKey['@id'], receiptDigest: null };
        accept({ id: `customerConsentVerification-${detail === null ? 'holds' : 'fails'}-${id}`, kind: 'customerConsentVerification', basis: B, description: `${what}: ${result.status}.`,
                 ...sessionOf(verdictName(row), use, use.policy === undefined ? undefined : verdictName(row)), ...(detail === null ? {} : { diagnosis: detail }), ...(name === undefined ? {} : deviation(name)), result });
    }

    for (const [ id, what, , where, reason ] of policyRows(parts).rows)
        refused({ id: `consentPolicy-refused-${id}`, kind: 'customerConsentVerification', basis: B, description: `A policy of the app of a driver that ${what}.`, ...sessionOf('verify-valid', HERE, id), control: sessionOf('verify-valid', HERE, 'valid'),
                  ...reasons(reason), changes: [ '/policy/consentPolicy/pointer' ], documentChanges: [ where ] });

    for (const provider of Object.values(parts.providers))
        providerControl(provider);
    for (const [ id, what, provider, where, reason, name ] of providerRows(parts)) {
        let found;
        try { providerControl(provider); } catch (error) { if (!(error instanceof RangeError)) throw error; found = error.message; }
        if (!fits(found, reason))
            wrong(id, found, reason);
        refused({ id: `consentProvider-refused-${id}`, kind: 'customerConsentVerification', basis: B, description: `A receipt of an e-mobility provider given as JSON that ${what}.`, ...sessionOf('verify-roaming', { ...THERE, provider: id }),
                  control: sessionOf('verify-roaming', THERE), reason, ...(name === undefined ? {} : deviation(name)), changes: [ '/provider/pointer' ], documentChanges: [ where ] });
    }

    // The same of the price of a session, whose evidence gives null for its receipt.
    accept({ id: 'consent-session-receipt-null', kind: 'sessionPrice', basis: B, description: 'The price of a session whose evidence gives null for its consentReceipt, which is no receipt left out: invalid, the price itself bound.',
             ...sessionCase(ref(FILE, '/evidences/receipt-null')), diagnosis: 'Customer consent receipt must be a JSON object', ...deviation('consent-receipt-null'), result: sessionResult('invalid') });

    // What a verifier is asked with: a session starting after it is verified, and a price statement that is none.
    const asked = (chargingStarted) => ({ ...sessionOf('verify-valid', { ...HERE, request: { ...HERE.request, chargingStarted } }), trust: { ...trust, at: start } });
    refused({ id: 'customerConsentVerification-refused-started-later', kind: 'customerConsentVerification', basis: B, description: 'A receipt verified for a session starting 1 ms after the time it is verified at.',
              ...asked(later(start, 1)), control: asked(start), reason: EVALUATION, changes: [ '/request/chargingStarted' ] });
    refused({ id: 'customerConsentVerification-refused-statement-without-sequence', kind: 'customerConsentVerification', basis: B, description: 'A receipt verified for a price statement that has no sequence, and so is none.',
              ...sessionOf('verify-valid', HERE), priceStatement: ref(FILE, '/statements/without-sequence'), control: sessionOf('verify-valid', HERE), reason: EVALUATION, changes: [ '/priceStatement/file', '/priceStatement/pointer' ], documentChanges: [ '/sequence' ] });

}

export { FILE as CUSTOMER_CONSENT_FILE, customerConsentDocument, customerConsentVectors };
