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


// Independent price publication policies and receipts (SPECIFICATION.md 14.6): what a witness publication policy and a receipt
// are refused for as they are read, and which receipts count for the price of a session. The documents
// (chargy/POIPrices/witness-publications.json) are those of POIPublication of ChargyWebApp changed: a policy of two witnesses,
// one of them the run's, and receipts signed again with public seeds, 181 of the witness of the run and 185 of another one.
// Whatever a policy or a receipt is refused for, and what counts, is calculated here a second time.

import { CONTEXT, CSHARP, SPEC, TYPESCRIPT, deviation, without } from '../lib/config.mjs';
import { coseKeyOf, ed25519, sha256, utf8, verifiesWith } from '../lib/crypto.mjs';
import { isPublicHTTPS, isPublicationId } from '../lib/discovery-control.mjs';
import { canonical, copyOf, parseRaw } from '../lib/encoding.mjs';
import { quoted } from '../lib/io.mjs';

const FILE            = 'POIPrices/witness-publications.json';
const POLICY_CONTEXT  = `${CONTEXT.replace('roamingNetwork/', '')}witnessPublicationPolicy/v1`;
const RECEIPT_CONTEXT = `${CONTEXT.replace('roamingNetwork/', '')}pricePublicationReceipt/v1`;
const WIDE            = 'publication-policy-number-beyond-64-bit', WRITTEN_TIME = 'publication-time-as-written';

const NETWORK_OTHER = 'CHARGY-OTHER';
const time          = (text) => Date.parse(text);
const later         = (text, ms) => new Date(time(text) + ms).toISOString();
const ed            = (byte) => ed25519(Buffer.alloc(32, byte).toString('hex'));
const changed       = (value, change) => { const copy = copyOf(value); return change(copy) ?? copy; };

/** The same reason as WWCP_POI3 and WWCP_POI.TS word it, where they do not share it. */
const by      = (csharp, typescript) => ({ [CSHARP]: csharp, [TYPESCRIPT]: typescript });
const noText  = (property, csharp = 'Invalid publication identity!') => by(csharp, `The property '${property}' must be a text!`);
const noTime  = (property, typescript) => by(`The '${property}' must be an ISO 8601 timestamp!`, typescript);
const KEYS    = 'Invalid witness key list', IDENTITY = 'Invalid publication identity', SCOPES = 'Explicit witness network scopes required';
const HTTPS   = 'Publication sources require public HTTPS without credentials or fragments', HOST = 'Publication sources require a public DNS hostname';
const SIGNED  = 'A publication receipt must be signed within one minute after observation';
const DIGEST  = 'Invalid publication receipt digest', OFFER = 'Invalid signed-price or tariff digest', ASSERTION = 'Unsupported publication receipt assertion';

/** Texts that are no publication identifier. */
const NO_IDENTIFIERS = [ [ 'empty',            'an empty text',                                                            ''                          ],
                         [ 'space-at-its-end', 'a text with a space at its end',                                           'WITNESS-1 '                ],
                         [ 'nel-at-its-end',   'a text with U+0085 at its end, white space and a control character',       'WITNESS-1\u0085'           ],
                         [ 'em-space-first',   'a text beginning with U+2003, an em space',                                '\u2003WITNESS-1'           ],
                         [ 'bom-first',        'a text beginning with U+FEFF, which is no White_Space',                    '\ufeffWITNESS-1'           ],
                         [ 'line-feed-inside', 'a text with a line feed in it',                                            'WITNESS\n1'                ],
                         [ 'del-inside',       'a text with U+007F in it',                                                 'WITNESS\u007f1'            ],
                         [ 'c1-inside',        'a text with U+009F in it',                                                 'WITNESS\u009f1'            ],
                         [ '513-characters',   'a text of 513 characters, one more than the 512 there may be',             'W'.repeat(513)             ],
                         [ '514-code-units',   'a text of 257 characters beyond U+FFFF, each of two UTF-16 code units',    '\u{1f50c}'.repeat(257)     ] ];

/** URLs that are no public source: how, as written, and what for. */
const NO_SOURCES = [ [ 'http',                    'of http',                                                   'http://prices.poi.example/T1',                    HTTPS ],
                     [ 'without-slashes',         'without its slashes, which a browser would add',            'https:prices.poi.example/T1',                     HTTPS ],
                     [ 'with-user',               'naming a user',                                             'https://user@prices.poi.example/T1',              HTTPS ],
                     [ 'with-password',           'naming a user and a password',                              'https://user:pass@prices.poi.example/T1',         HTTPS ],
                     [ 'with-fragment',           'with a fragment',                                           'https://prices.poi.example/T1#a',                 HTTPS ],
                     [ 'with-empty-fragment',     'with an empty fragment',                                    'https://prices.poi.example/T1#',                  HTTPS ],
                     [ 'with-backslash',          'with a backslash in its path',                              'https://prices.poi.example/a\\T1',                HTTPS ],
                     [ 'host-percent-encoded',    'whose host is percent-encoded',                             'https://prices%2epoi.example/T1',                 HTTPS ],
                     [ 'host-with-empty-label',   'whose host has an empty label',                             'https://prices..example/T1',                      HTTPS ],
                     [ 'without-host',            'without a host',                                            'https:///T1',                                     HTTPS ],
                     [ '2049-characters',         'of 2,049 characters, one more than there may be',           `https://prices.poi.example/${'a'.repeat(2022)}`,  HTTPS ],
                     [ 'port-65536',              'of the port 65536',                                         'https://prices.poi.example:65536/T1',             HOST  ],
                     [ 'host-without-dot',        'whose host has no dot',                                     'https://prices/T1',                               HOST  ],
                     [ 'localhost',               'of localhost',                                              'https://localhost/T1',                            HOST  ],
                     [ 'localhost-with-dot',      'of localhost with a dot at its end',                        'https://localhost./T1',                           HOST  ],
                     [ 'below-localhost',         'of a host below localhost, in uppercase',                   'https://prices.LOCALHOST/T1',                     HOST  ],
                     [ 'below-local',             'of a host below local',                                     'https://prices.local/T1',                         HOST  ],
                     [ 'ipv6',                    'of an IPv6 address',                                        'https://[2001:db8::1]/T1',                        HOST  ],
                     [ 'ipv4',                    'of an IPv4 address',                                        'https://192.0.2.1/T1',                            HOST  ],
                     [ 'ipv4-with-dot',           'of an IPv4 address with a dot at its end',                  'https://192.0.2.1./T1',                           HOST  ],
                     [ 'ipv4-as-one-number',      'of an IPv4 address written as one number',                  'https://3221225985/T1',                           HOST  ],
                     [ 'ipv4-hexadecimal',        'of an IPv4 address of a hexadecimal part',                  'https://0xc0.0.2.1/T1',                           HOST  ],
                     [ 'ipv4-of-two-parts',       'of an IPv4 address written in two parts',                   'https://192.513/T1',                              HOST  ],
                     [ 'ipv4-256',                'of the host 256.1.1.1, no IPv4 address',                    'https://256.1.1.1/T1',                            HOST  ],
                     [ 'host-of-five-numbers',    'of the host 1.2.3.4.5, whose last label is a number',       'https://1.2.3.4.5/T1',                            HOST  ],
                     [ 'host-ending-hexadecimal', 'of a host whose last label is a hexadecimal number',        'https://prices.0x1f/T1',                          HOST  ] ];

/** URLs that are public sources, however they are written. */
const SOURCES    = [ [ 'uppercase',        'whose scheme and host are in uppercase',         'HTTPS://PRICES.POI.EXAMPLE/T1'                         ],
                     [ 'with-port',        'of another port',                                'https://prices.poi.example:8443/T1'                    ],
                     [ 'with-dot',         'whose host has a dot at its end',                'https://prices.poi.example./T1'                        ],
                     [ 'with-query',       'with a query',                                   'https://prices.poi.example/?evse=DE*POI*E1*1'          ],
                     [ 'host-of-umlauts',  'whose host is written with an umlaut',           'https://preise.größe.example/T1'                       ],
                     [ 'number-label',     'of a host with a number for its first label',    'https://1.prices.example/T1'                           ],
                     [ '2048-characters',  'of 2,048 characters, the most there may be',     `https://prices.poi.example/${'a'.repeat(2021)}`        ] ];

const TIMES      = [ [ 'without-ms',  'without milliseconds',        (text) => text.replace('.000Z', 'Z'),      (what, text) => `The timestamp '${what}' must be written as yyyy-MM-ddTHH:mm:ss.fffZ, not '${text}'!`, WRITTEN_TIME ],
                     [ 'with-offset', 'with an offset for its Z',    (text) => text.replace('Z', '+00:00'),     (what, text) => `The timestamp '${what}' must be written as yyyy-MM-ddTHH:mm:ss.fffZ, not '${text}'!`, WRITTEN_TIME ],
                     [ 'of-no-day',   'of 30 February',              () => '2026-02-30T09:59:20.000Z',          (what, text) => `The timestamp '${what}' '${text}' is no point in time!` ] ];


// ---- The scenario: the policy, the receipts and the evidence they change

function scenario(evidence, runPolicy, start) {

    const keyOf   = (byte) => { const key = ed(byte), cose = coseKeyOf(key.publicKey); return { sign: key.sign, json: { '@id': sha256(Buffer.from(cose, 'base64')), key: cose, usages: [ 'witnessPublications' ] } }; };
    const A = keyOf(181), B = keyOf(185), C = keyOf(186), CPO = keyOf(161);
    const witness = (letter, key, more = {}) => ({ id: `WITNESS-${letter}`, organization: `Organization ${letter}`, role: 'price-publication-and-time', networks: [ evidence.chargingStationProof.roamingNetwork['@id'] ],
                                                   keys: [ key.json ], notBefore: '2026-01-01T00:00:00.000Z', notAfter: '2030-01-01T00:00:00.000Z', clockErrorMs: 2000,
                                                   endpoints: [ `https://witness-${letter.toLowerCase()}.example/receipts` ], ...more });
    const policy  = { '@context': POLICY_CONTEXT, requiredOrganizations: 2, witnesses: [ witness('A', A), witness('B', B) ] };

    // Anchored on the run: its receipt of organization A, signed again with the seed 181, is the one it published.
    const given   = evidence.publicationReceipts[0];
    const sign    = (content, key) => ({ ...content, value: key.sign(canonical(content)) });
    if (canonical(sign(without(given, 'value'), A)) !== canonical(given) || !runPolicy.witnesses[0].keys.some(key => key['@id'] === A.json['@id']))
        throw new Error('price-publication: the receipt of organization A of POIPublication is not the one of the seed 181');

    const receipt = (letter, key, more = {}) => {
        const content = { ...without(given, 'value'), witnessId: `WITNESS-${letter}`, keyId: key.json['@id'], ...more };
        return sign(content, key);
    };
    const rA = receipt('A', A), rB = receipt('B', B, { observedAt: later(start, -20_000), signedAt: later(start, -19_000) });
    const bare = without(evidence, 'witnessCandidates', 'publicationReceipts');

    const network = evidence.chargingStationProof.roamingNetwork;
    return { A, B, C, CPO, rno: network.operator['@id'], cpo: network.chargingStationOperators[0]['@id'], witness, policy, receipt, rA, rB, given, bare, start, createdAt: evidence.checkpoints[0].checkpoint.createdAt };

}


// ---- What a policy is refused for: [ id, description, change, what of it changes, reason, deviation ]

function policyRows({ B, witness }) {

    const first = (change) => (one) => { one.witnesses[0] = change(one.witnesses[0]) ?? one.witnesses[0]; };
    const W     = (property) => `/witnesses/0/${property}`;
    const ORGANIZATIONS = by('The required organizations of a witness publication policy are an integer from 1 to 16!', "The property 'requiredOrganizations' must be a whole number from 1 to 16!");
    const CLOCK         = by('The accepted clock error of a witness is an integer of milliseconds from 0 to 300000!', "The property 'clockErrorMs' must be a whole number from 0 to 300000!");
    const CAPACITY      = 'Witness policy exceeds its capacity', ROLE = 'A witness needs the explicit publication and time role', ENDPOINTS = 'Invalid witness receipt endpoints';
    const HUGE          = parseRaw('100000000000000000000');
    const noList        = (csharp, what) => by(csharp, `${what} must be a JSON array!`);

    const rows = [
        [ 'unknown-property',            'names a property policies do not have',                             one => { one.note = 'x'; },                                                   '/note',                  "itness publication policy must not name the property 'note'!" ],
        [ 'without-context',             'has no @context',                                                   one => without(one, '@context'),                                              '/@context',              'Unsupported witness publication policy' ],
        [ 'another-context',             'has the @context of a receipt',                                     one => { one['@context'] = RECEIPT_CONTEXT; },                                '/@context',              'Unsupported witness publication policy' ],
        [ 'without-organizations',       'does not say how many organizations it requires',                   one => without(one, 'requiredOrganizations'),                                 '/requiredOrganizations', ORGANIZATIONS ],
        [ 'organizations-0',             'requires no organization',                                          one => { one.requiredOrganizations = 0; },                                    '/requiredOrganizations', ORGANIZATIONS ],
        [ 'organizations-17',            'requires 17 organizations, one more than it may',                   one => { one.requiredOrganizations = 17; },                                   '/requiredOrganizations', ORGANIZATIONS ],
        [ 'organizations-text',          'requires "2" organizations, a text',                                one => { one.requiredOrganizations = '2'; },                                  '/requiredOrganizations', ORGANIZATIONS ],
        [ 'organizations-1.5',           'requires 1.5 organizations',                                        one => { one.requiredOrganizations = parseRaw('1.5'); },                      '/requiredOrganizations', ORGANIZATIONS ],
        [ 'organizations-beyond-64-bit', 'requires 10^20 organizations, more than 64 bits hold',              one => { one.requiredOrganizations = HUGE; },                                 '/requiredOrganizations', ORGANIZATIONS, WIDE ],
        [ 'without-witnesses',           'has no witnesses',                                                  one => without(one, 'witnesses'),                                             '/witnesses',             noList('Witness policy exceeds its capacity!', 'Publication witnesses') ],
        [ '33-witnesses',                'names 33 witnesses, one more than it may',                          one => { for (let n = 2; n < 33; n++) one.witnesses.push({ ...witness('B', B), id: `WITNESS-${n}` }); }, '/witnesses', CAPACITY ],
        [ 'witness-text',                'names a witness that is a text',                                    one => { one.witnesses.push('WITNESS-C'); },                                  '/witnesses',             'A publication witness must be a JSON object!' ],
        [ 'witness-unknown-property',    'names a property witnesses do not have',                            first(one => { one.note = 'x'; }),                                            W('note'),                "A publication witness must not name the property 'note'!" ],
        [ 'without-role',                'names a witness without a role',                                    first(one => without(one, 'role')),                                           W('role'),                ROLE ],
        [ 'another-role',                'names a witness of the role of checkpoint witnesses',               first(one => { one.role = 'witness'; }),                                      W('role'),                ROLE ],
        [ 'without-id',                  'names a witness without an id',                                     first(one => without(one, 'id')),                                             W('id'),                  noText('id') ],
        [ 'id-number',                   'names a witness whose id is a number',                              first(one => { one.id = 1; }),                                                W('id'),                  noText('id') ],
        ...NO_IDENTIFIERS.map(([ id, what, text ]) => [ `id-${id}`, `names a witness whose id is ${what}`,    first(one => { one.id = text; }),                                             W('id'),                  IDENTITY ]),
        [ 'without-organization',        'names a witness of no organization',                                first(one => without(one, 'organization')),                                   W('organization'),        noText('organization') ],
        [ 'organization-empty',          'names a witness whose organization is an empty text',               first(one => { one.organization = ''; }),                                     W('organization'),        IDENTITY ],
        [ 'id-twice',                    'names two witnesses of one id',                                     one => { one.witnesses[1].id = one.witnesses[0].id; },                        '/witnesses/1/id',        'Duplicate witness identity' ],
        [ 'without-networks',            'names a witness of no networks',                                    first(one => without(one, 'networks')),                                       W('networks'),            noList(`${SCOPES}!`, 'Witness network scopes') ],
        [ 'networks-empty',              'names a witness whose networks are empty',                          first(one => { one.networks = []; }),                                         W('networks'),            SCOPES ],
        [ 'networks-any',                'names a witness of any network, "*"',                               first(one => { one.networks.push('*'); }),                                    W('networks'),            SCOPES ],
        [ 'networks-empty-text',         'names a witness of a network of an empty text',                     first(one => { one.networks.push(''); }),                                     W('networks'),            SCOPES ],
        [ 'networks-number',             'names a witness of a network that is a number',                     first(one => { one.networks.push(1); }),                                      W('networks'),            SCOPES ],
        [ 'networks-twice',              'names a witness of a network twice',                                first(one => { one.networks.push(one.networks[0]); }),                        W('networks'),            SCOPES ],
        [ '33-networks',                 'names a witness of 33 networks, one more than there may be',        first(one => { for (let n = 1; n < 33; n++) one.networks.push(`rn${n}`); }),  W('networks'),            SCOPES ],
        [ 'without-keys',                'names a witness without keys',                                      first(one => without(one, 'keys')),                                           W('keys'),                KEYS ],
        [ 'keys-no-list',                'names a witness whose keys are an object',                          first(one => { one.keys = one.keys[0]; }),                                    W('keys'),                noList('Invalid witness key list!', 'The Witness publication keys') ],
        [ 'keys-empty',                  'names a witness whose keys are empty',                              first(one => { one.keys = []; }),                                             W('keys'),                KEYS ],
        [ 'nine-keys',                   'names a witness of nine keys, one more than there may be',          first(one => { for (let n = 0; n < 8; n++) one.keys.push(keyJSONOf(190 + n)); }), W('keys'),            KEYS ],
        [ 'key-twice',                   'gives a key of a witness twice',                                    first(one => { one.keys.push(copyOf(one.keys[0])); }),                        W('keys'),                by('Invalid witness key list!', 'A key of the Witness publication keys must not be given twice!') ],
        [ 'key-text',                    'names a witness by the identification of its key alone',            first(one => { one.keys = [ one.keys[0]['@id'] ]; }),                         W('keys'),                by('Invalid witness key list!', 'A key of the Witness publication keys must be a JSON object!') ],
        [ 'key-of-another-usage',        'names a witness of a key for price statements alone',               first(one => { one.keys[0].usages = [ 'priceStatements' ]; }),                W('keys/0/usages'),       'Witness key usage does not permit publication receipts' ],
        [ 'key-of-two-organizations',    'names two witnesses of two organizations with one key',             one => { one.witnesses[1].keys = copyOf(one.witnesses[0].keys); },            '/witnesses/1/keys',      'The same witness key cannot represent different organizations' ],
        ...[ 'notBefore', 'notAfter' ].flatMap(name => [
            [ `without-${name.toLowerCase()}`, `names a witness without its ${name}`,                         first(one => without(one, name)),                                             W(name),                  noTime(name, `The property '${name}' must be a text!`) ],
            ...TIMES.map(([ id, what, write, typescript, deviates ]) => [ `${name.toLowerCase()}-${id}`, `names a witness whose ${name} is written ${what}`, first(one => { one[name] = write(one[name]); }), W(name), noTime(name, typescript(name, write(name === 'notBefore' ? '2026-01-01T00:00:00.000Z' : '2030-01-01T00:00:00.000Z'))), deviates ]) ]),
        [ 'validity-of-no-time',         'names a witness valid from and until the same time',                first(one => { one.notAfter = one.notBefore; }),                              W('notAfter'),            'Invalid witness validity interval' ],
        [ 'without-clock-error',         'names a witness without its clock error',                           first(one => without(one, 'clockErrorMs')),                                   W('clockErrorMs'),        CLOCK ],
        [ 'clock-error-negative',        'names a witness of the clock error -1',                             first(one => { one.clockErrorMs = -1; }),                                     W('clockErrorMs'),        CLOCK ],
        [ 'clock-error-300001',          'names a witness of a clock error a millisecond above five minutes', first(one => { one.clockErrorMs = 300001; }),                                 W('clockErrorMs'),        CLOCK ],
        [ 'clock-error-text',            'names a witness whose clock error is the text "2000"',              first(one => { one.clockErrorMs = '2000'; }),                                 W('clockErrorMs'),        CLOCK ],
        [ 'clock-error-beyond-64-bit',   'names a witness of a clock error of 10^20, more than 64 bits hold', first(one => { one.clockErrorMs = HUGE; }),                                   W('clockErrorMs'),        CLOCK, WIDE ],
        [ 'without-endpoints',           'names a witness without its endpoints',                             first(one => without(one, 'endpoints')),                                      W('endpoints'),           noList('Invalid witness receipt endpoints!', 'Witness receipt endpoints') ],
        [ 'five-endpoints',              'names a witness of five endpoints, one more than there may be',     first(one => { for (let n = 1; n < 5; n++) one.endpoints.push(`https://witness-a.example/${n}`); }), W('endpoints'), ENDPOINTS ],
        [ 'endpoint-number',             'names a witness of an endpoint that is a number',                   first(one => { one.endpoints = [ 1 ]; }),                                     W('endpoints'),           ENDPOINTS ],
        [ 'endpoint-http',               'names a witness of an endpoint of http',                            first(one => { one.endpoints = [ 'http://witness-a.example/receipts' ]; }),   W('endpoints'),           HTTPS ],
        [ 'endpoint-localhost',          'names a witness of an endpoint of localhost',                       first(one => { one.endpoints = [ 'https://localhost/receipts' ]; }),          W('endpoints'),           HOST ],
    ];

    return rows;

}

const keyJSONOf = (byte) => { const cose = coseKeyOf(ed(byte).publicKey); return { '@id': sha256(Buffer.from(cose, 'base64')), key: cose, usages: [ 'witnessPublications' ] }; };


// ---- What a receipt is refused for as it is read: [ id, description, change, what of it changes, reason ]

const RECEIPT_ROWS = [
    [ 'unknown-property',          'names a property receipts do not have',                       one => { one.note = 'x'; },                                   '/note',             "rice publication receipt must not name the property 'note'!" ],
    [ 'without-context',           'has no @context',                                             one => without(one, '@context'),                              '/@context',         ASSERTION ],
    [ 'another-context',           'has the @context of a policy',                                one => { one['@context'] = POLICY_CONTEXT; },                 '/@context',         ASSERTION ],
    [ 'without-assertion',         'asserts nothing',                                             one => without(one, 'assertion'),                             '/assertion',        ASSERTION ],
    [ 'another-assertion',         'asserts something else',                                      one => { one.assertion = 'public-price-advertisement'; },     '/assertion',        ASSERTION ],
    ...[ 'roamingNetworkId', 'EVSEId', 'witnessId', 'algorithm', 'keyId' ].flatMap(name => [
        [ `without-${name.toLowerCase()}`, `has no ${name}`,                                      one => without(one, name),                                    `/${name}`,          noText(name) ],
        [ `${name.toLowerCase()}-empty`,   `names an empty text as its ${name}`,                  one => { one[name] = ''; },                                   `/${name}`,          IDENTITY ],
        [ `${name.toLowerCase()}-number`,  `names a number as its ${name}`,                       one => { one[name] = 1; },                                    `/${name}`,          noText(name) ] ]),
    ...NO_IDENTIFIERS.slice(1).map(([ id, what, text ]) => [ `witnessid-${id}`, `names as its witness ${what}`, one => { one.witnessId = text; },              '/witnessId',        IDENTITY ]),
    ...[ [ 'priceStatementDigest', DIGEST ], [ 'checkpointId', DIGEST ], [ 'priceStatementSHA256', OFFER ], [ 'tariffSHA256', OFFER ] ].flatMap(([ name, reason ]) => [
        [ `without-${name.toLowerCase()}`,   `has no ${name}`,                                    one => without(one, name),                                    `/${name}`,          noText(name, `${reason}!`) ],
        [ `${name.toLowerCase()}-uppercase`, `writes its ${name} in uppercase`,                   one => { one[name] = one[name].toUpperCase(); },              `/${name}`,          reason ],
        [ `${name.toLowerCase()}-62-digits`, `has a ${name} of 62 digits`,                        one => { one[name] = one[name].slice(2); },                   `/${name}`,          reason ] ]),
    [ 'pricestatementdigest-96-digits', 'has a priceStatementDigest of 96 digits, as a checkpoint may have', one => { one.priceStatementDigest += 'a'.repeat(32); }, '/priceStatementDigest', DIGEST ],
    [ 'without-source',            'has no publicSourceURL',                                      one => without(one, 'publicSourceURL'),                       '/publicSourceURL',  noText('publicSourceURL', HTTPS) ],
    ...NO_SOURCES.map(([ id, what, url, reason ]) => [ `source-${id}`, `names a public source ${what}`, one => { one.publicSourceURL = url; },                '/publicSourceURL',  reason ]),
    ...[ 'observedAt', 'signedAt' ].flatMap(name => [
        [ `without-${name.toLowerCase()}`, `has no ${name}`,                                      one => without(one, name),                                    `/${name}`,          noTime(name, `The property '${name}' must be a text!`) ],
        ...TIMES.map(([ id, what, write, typescript, deviates ]) => [ `${name.toLowerCase()}-${id}`, `writes its ${name} ${what}`, one => { one[name] = write(one[name]); }, `/${name}`, { time: name, typescript, write }, deviates ]) ]),
    [ 'signed-before-observed',    'was signed a millisecond before the observation',             one => { one.signedAt = later(one.observedAt, -1); },         '/signedAt',         SIGNED ],
    [ 'signed-60001-ms-later',     'was signed a millisecond more than a minute after the observation', one => { one.signedAt = later(one.observedAt, 60_001); }, '/signedAt',       SIGNED ],
];

const RECEIPTS_TAKEN = [
    [ 'signed-at-once',            'signed when it observed the price',                           one => { one.signedAt = one.observedAt; } ],
    [ 'signed-a-minute-later',     'signed a minute after the observation, the most there may be', one => { one.signedAt = later(one.observedAt, 60_000); } ],
    [ 'checkpoint-of-sha384',      'of a checkpoint identified with SHA-384',                     one => { one.checkpointId = 'a'.repeat(96); } ],
    [ 'checkpoint-of-sha512',      'of a checkpoint identified with SHA-512',                     one => { one.checkpointId = 'a'.repeat(128); } ],
    [ 'witness-512-characters',    'of a witness of 512 characters, the most there may be',       one => { one.witnessId = 'W'.repeat(512); } ],
    [ 'witness-with-space-inside', 'of a witness whose name has a space in it',                   one => { one.witnessId = 'WITNESS A'; } ],
    ...SOURCES.map(([ id, what, url ]) => [ `source-${id}`, `of a public source ${what}`,         one => { one.publicSourceURL = url; } ]),
];


// ---- Which receipts count: [ id, description, { policy, receipts }, verdict, organizations ]

function verdictRows({ A, B, C, CPO, rno, cpo, witness, policy, receipt, rA, rB, start, createdAt }) {

    const second    = (more, key = B) => ({ policy: { ...policy, witnesses: [ policy.witnesses[0], witness('B', key, more) ] } });
    const withKey   = (more) => second({ keys: [ { ...B.json, ...more } ] });
    const receipts  = (...list) => ({ receipts: list });
    const signedB   = (more, key = B) => receipt('B', key, { observedAt: rB.observedAt, signedAt: rB.signedAt, ...more });
    const lower     = later(rB.observedAt, -2000), upper = later(rB.signedAt, 2000);
    const ORG       = [ 'Organization A', 'Organization B' ];
    const YES = 'witnessed-before-signed-start', NO = 'not-proven', BAD = 'invalid';

    return [
        [ 'two-organizations',             'Receipts of both witnesses of the policy', {}, YES, ORG ],
        [ 'none-required-more',            'Receipts of both witnesses, the policy requiring three organizations', { policy: { ...policy, requiredOrganizations: 3 } }, NO, ORG ],
        [ 'no-witnesses',                  'Receipts of both witnesses, the policy naming none', { policy: { ...policy, witnesses: [] } }, NO, [] ],
        [ 'one-organization',              'Receipts of two witnesses of one organization, which counts once', second({ organization: 'Organization A' }), NO, [ 'Organization A' ] ],
        [ 'one-organization-one-key',      'A receipt of each of two witnesses of one organization with one key', { ...second({ organization: 'Organization A' }, A), ...receipts(rA, signedB({}, A)) }, NO, [ 'Organization A' ] ],
        [ 'witness-of-another-network',    'A receipt of a witness of another network alone: not trusted', second({ networks: [ NETWORK_OTHER ] }), NO, [ 'Organization A' ] ],
        [ 'witness-of-two-networks',       'A receipt of a witness of two networks', second({ networks: [ NETWORK_OTHER, ...policy.witnesses[0].networks ] }), YES, ORG ],
        [ 'key-of-another-witness',        'A receipt signed with the key of the other witness', receipts(rA, signedB({}, A)), BAD, [ 'Organization A' ] ],
        [ 'key-not-of-the-witness',        'A receipt signed with a key the policy does not give its witness', receipts(rA, signedB({}, C)), BAD, [ 'Organization A' ] ],
        [ 'key-of-another-id',             'A receipt naming the key of its witness, and signed with another one', receipts(rA, signedB({ keyId: B.json['@id'] }, C)), BAD, [ 'Organization A' ] ],
        [ 'second-key-of-the-witness',     'A receipt signed with the second key of its witness', second({ keys: [ C.json, B.json ] }), YES, ORG ],
        [ 'algorithm-of-another-key',      'A receipt signed in Ed25519 and naming ES256', receipts(rA, signedB({ algorithm: 'ES256' })), BAD, [ 'Organization A' ] ],
        [ 'value-no-base64',               'A receipt whose signature is no Base64', receipts(rA, { ...rB, value: '!!!' }), BAD, [ 'Organization A' ] ],
        [ 'receipt-text',                  'A receipt that is a text', receipts(rA, 'WITNESS-B'), BAD, [ 'Organization A' ] ],
        [ 'invalid-beside-enough',         'A receipt that is a text beside those of both witnesses: enough organizations count', receipts('WITNESS-C', rA, rB), YES, ORG ],
        [ 'invalid-one-required',          'A receipt that does not verify, the policy requiring one organization, which the other one is', { policy: { ...policy, requiredOrganizations: 1 }, ...receipts(rA, signedB({ keyId: B.json['@id'] }, C)) }, YES, [ 'Organization A' ] ],
        [ 'organization-of-the-operator',  'A receipt of a witness whose organization is the charging station operator', second({ organization: cpo }), BAD, [ 'Organization A' ] ],
        [ 'organization-of-the-network',   'A receipt of a witness whose organization is the roaming network operator', second({ organization: rno }), BAD, [ 'Organization A' ] ],
        [ 'witness-is-the-operator',       'A receipt of a witness named as the charging station operator', { ...second({ id: cpo }), ...receipts(rA, signedB({ witnessId: cpo })) }, BAD, [ 'Organization A' ] ],
        [ 'key-of-the-operator',           'A receipt of a witness signed with the key of the charging station operator, which the policy gives it', { ...second({}, CPO), ...receipts(rA, signedB({}, CPO)) }, BAD, [ 'Organization A' ] ],
        [ 'validity-from-its-observation', 'A witness valid from its observation, less its clock error', second({ notBefore: lower }), YES, ORG ],
        [ 'validity-from-later',           'A witness valid from a millisecond after its observation, less its clock error', second({ notBefore: later(lower, 1) }), BAD, [ 'Organization A' ] ],
        [ 'validity-until-later',          'A witness valid until a millisecond after its signature and clock error', second({ notAfter: later(upper, 1) }), YES, ORG ],
        [ 'validity-until-its-signature',  'A witness valid until its signature and clock error: the end is not of it', second({ notAfter: upper }), BAD, [ 'Organization A' ] ],
        [ 'key-from-its-observation',      'A key valid from the observation, less the clock error', withKey({ notBefore: lower }), YES, ORG ],
        [ 'key-from-later',                'A key valid from a millisecond after the observation, less the clock error', withKey({ notBefore: later(lower, 1) }), BAD, [ 'Organization A' ] ],
        [ 'key-until-its-signature',       'A key valid until the signature and the clock error, its end included', withKey({ notAfter: upper }), YES, ORG ],
        [ 'key-until-earlier',             'A key valid until a millisecond before the signature and the clock error', withKey({ notAfter: later(upper, -1) }), BAD, [ 'Organization A' ] ],
        [ 'clock-error-to-the-start',      'A receipt whose signature and clock error end at the start of the session: not before it', second({ clockErrorMs: time(start) - time(rB.signedAt) }), NO, [ 'Organization A' ] ],
        [ 'clock-error-before-the-start',  'A receipt whose signature and clock error end a millisecond before the start of the session', second({ clockErrorMs: time(start) - time(rB.signedAt) - 1 }), YES, ORG ],
        [ 'observed-with-the-checkpoint',  'A receipt of an observation its clock error before the checkpoint was made', receipts(rA, signedB({ observedAt: later(createdAt, -2000), signedAt: createdAt })), YES, ORG ],
        [ 'observed-before-the-checkpoint', 'A receipt of an observation a millisecond more than its clock error before the checkpoint was made', receipts(rA, signedB({ observedAt: later(createdAt, -2001), signedAt: createdAt })), BAD, [ 'Organization A' ] ],
        [ 'of-another-network',            'A receipt naming another roaming network', receipts(rA, signedB({ roamingNetworkId: NETWORK_OTHER })), BAD, [ 'Organization A' ] ],
        [ 'of-another-evse',               'A receipt naming another EVSE', receipts(rA, signedB({ EVSEId: 'DE*POI*E1*2' })), BAD, [ 'Organization A' ] ],
        [ '64-receipts',                   '64 receipts, the most there may be, 63 of them the same', receipts(rB, ...Array(63).fill(rA)), YES, ORG ],
    ];

}


// ---- What this module calculates a second time

const refuse   = (message) => { throw new Error(message); };
const isObject = (value) => value !== null && typeof value === 'object' && !Array.isArray(value);
const isWhole  = (value, min, max) => Number.isSafeInteger(value) && value >= min && value <= max;
const isTime   = (text) => typeof text === 'string' && /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/u.test(text) && !Number.isNaN(time(text)) && new Date(text).toISOString() === text;
const isHex    = (text, ...lengths) => typeof text === 'string' && lengths.includes(text.length) && /^[0-9a-f]+$/u.test(text);
const only     = (object, what, names) => Object.keys(object).forEach(name => names.includes(name) || refuse(`${what} must not name the property '${name}'!`));
const identity = (value) => isPublicationId(value, 512) || refuse('Invalid publication identity!');
/** A URL as it is written: `https://`, a host of nonempty labels or an IPv6 address, a port, a path and a query, nothing else. */
const WRITTEN  = /^https:\/\/(?:[^/?#\\@%.[\]:\s]+(?:\.[^/?#\\@%.[\]:\s]+)*\.?|\[[\da-f:.]*\])(?::\d*)?(?:[/?][^#\\]*)?$/iu;
/** A public source: written as one, its host a public one. */
const source   = (url) => {
    if (url === undefined || url.length > 2048 || !WRITTEN.test(url))
        refuse(`${HTTPS}!`);
    if (!isPublicHTTPS(url))
        refuse(`${HOST}!`);
};

/** A witness publication policy read, or an Error in the words of WWCP_POI3. */
function policyControl(text) {
    const policy = JSON.parse(text);
    only(policy, 'A witness publication policy', [ '@context', 'requiredOrganizations', 'witnesses' ]);
    if (policy['@context'] !== POLICY_CONTEXT)
        refuse('Unsupported witness publication policy!');
    if (!isWhole(policy.requiredOrganizations, 1, 16))
        refuse('The required organizations of a witness publication policy are an integer from 1 to 16!');
    if (!Array.isArray(policy.witnesses) || policy.witnesses.length > 32 || utf8(text).length > 1_048_576)
        refuse('Witness policy exceeds its capacity!');
    const ids = new Set(), organizations = new Map();
    for (const one of policy.witnesses) {
        if (!isObject(one))
            refuse('A publication witness must be a JSON object!');
        only(one, 'A publication witness', [ 'id', 'organization', 'role', 'networks', 'keys', 'notBefore', 'notAfter', 'clockErrorMs', 'endpoints' ]);
        if (one.role !== 'price-publication-and-time')
            refuse('A witness needs the explicit publication and time role!');
        identity(one.id);
        identity(one.organization);
        if (ids.has(one.id))
            refuse('Duplicate witness identity!');
        ids.add(one.id);
        if (!Array.isArray(one.networks) || one.networks.length < 1 || one.networks.length > 32 || new Set(one.networks).size !== one.networks.length ||
            one.networks.some(network => typeof network !== 'string' || network === '' || network === '*'))
            refuse('Explicit witness network scopes required!');
        if (!Array.isArray(one.keys) || one.keys.length < 1 || one.keys.length > 8 || !one.keys.every(isObject))
            refuse('Invalid witness key list!');
        for (const key of one.keys) {
            if (key['@id'] !== sha256(Buffer.from(key.key, 'base64')))
                refuse('The key is not identified by its content!');
            if (key.usages !== undefined && !key.usages.includes('witnessPublications'))
                refuse('Witness key usage does not permit publication receipts!');
            if ((organizations.get(key.key) ?? one.organization) !== one.organization)
                refuse('The same witness key cannot represent different organizations!');
            organizations.set(key.key, one.organization);
        }
        if (new Set(one.keys.map(key => key['@id'])).size !== one.keys.length)
            refuse('Invalid witness key list!');
        for (const name of [ 'notBefore', 'notAfter' ])
            if (!isTime(one[name]))
                refuse(`The '${name}' must be an ISO 8601 timestamp!`);
        if (time(one.notAfter) <= time(one.notBefore))
            refuse('Invalid witness validity interval!');
        if (!isWhole(one.clockErrorMs, 0, 300_000))
            refuse('The accepted clock error of a witness is an integer of milliseconds from 0 to 300000!');
        if (!Array.isArray(one.endpoints) || one.endpoints.length > 4 || one.endpoints.some(url => typeof url !== 'string'))
            refuse('Invalid witness receipt endpoints!');
        one.endpoints.forEach(source);
    }
    return policy;
}

/** A receipt read, or an Error in the words of WWCP_POI3. */
function receiptControl(text) {
    const receipt = JSON.parse(text);
    if (!isObject(receipt))
        refuse('A price publication receipt must be a JSON object!');
    only(receipt, 'A price publication receipt', [ '@context', 'assertion', 'roamingNetworkId', 'EVSEId', 'priceStatementDigest', 'priceStatementSHA256', 'tariffSHA256', 'checkpointId', 'witnessId',
                                                   'publicSourceURL', 'observedAt', 'signedAt', 'algorithm', 'keyId', 'value' ]);
    if (receipt['@context'] !== RECEIPT_CONTEXT || receipt.assertion !== 'public-price-retrieval')
        refuse('Unsupported publication receipt assertion!');
    for (const name of [ 'roamingNetworkId', 'EVSEId', 'witnessId', 'algorithm', 'keyId' ])
        identity(receipt[name]);
    if (typeof receipt.value !== 'string' || receipt.value.length < 1 || receipt.value.length > 131_072)
        refuse('Invalid publication signature size!');
    if (!isHex(receipt.priceStatementDigest, 64) || !isHex(receipt.checkpointId, 64, 96, 128))
        refuse('Invalid publication receipt digest!');
    if (!isHex(receipt.priceStatementSHA256, 64) || !isHex(receipt.tariffSHA256, 64))
        refuse('Invalid signed-price or tariff digest!');
    source(receipt.publicSourceURL);
    for (const name of [ 'observedAt', 'signedAt' ])
        if (!isTime(receipt[name]))
            refuse(`The '${name}' must be an ISO 8601 timestamp!`);
    const after = time(receipt.signedAt) - time(receipt.observedAt);
    if (after < 0 || after > 60_000)
        refuse(`${SIGNED}!`);
    return receipt;
}

/** What the receipts of an evidence count for, under the policy: 14.6, Verification. */
function verdictControl(evidence, policyJSON, start, now) {

    const policy     = policyControl(canonical(policyJSON));
    const station    = evidence.chargingStationProof.roamingNetwork, cpo = station.chargingStationOperators[0];
    const parties    = [ station.operator, ...evidence.checkpoints.map(entry => entry.operator), cpo ];
    const excluded   = new Set(parties.flatMap(party => [ ...(party.identityKeys ?? []), ...(party.signingKeys ?? []), ...(party.signingKeyCertificates ?? []).map(certificate => certificate.signingKey) ]).map(key => key.key));
    const names      = new Set(parties.map(party => party['@id']));
    const statement  = evidence.priceStatements[0], checkpoint = evidence.checkpoints[0].checkpoint;
    const counted    = new Set();
    let   invalid    = false;

    for (const raw of evidence.publicationReceipts) {
        try {
            const receipt = receiptControl(canonical(raw));
            const one     = policy.witnesses.find(item => item.id === receipt.witnessId);
            if (!one?.networks.includes(station['@id']))
                continue;
            const key     = one.keys.find(item => item['@id'] === receipt.keyId) ?? refuse('key');
            const lower   = time(receipt.observedAt) - one.clockErrorMs, upper = time(receipt.signedAt) + one.clockErrorMs;
            if (names.has(one.id) || names.has(one.organization) || excluded.has(key.key))
                refuse('party');
            if (lower < time(one.notBefore) || upper >= time(one.notAfter) || lower < time(key.notBefore ?? one.notBefore) || upper > time(key.notAfter ?? one.notAfter))
                refuse('validity');
            if (time(receipt.signedAt) > now || receipt.roamingNetworkId !== station['@id'] || receipt.EVSEId !== evidence.EVSEId || receipt.priceStatementSHA256 !== sha256(utf8(canonical(statement))))
                refuse('foreign');
            if (receipt.checkpointId !== checkpoint['@id'] || time(checkpoint.createdAt) > time(receipt.observedAt) + one.clockErrorMs)
                refuse('checkpoint');
            if (receipt.algorithm !== 'Ed25519' || verifiesWith(receipt.algorithm, key.key, canonical(without(receipt, 'value')), receipt.value) !== true)
                refuse('signature');
            if (upper < start)
                counted.add(one.organization);
        }
        catch { invalid = true; }
    }

    return [ counted.size >= policy.requiredOrganizations ? 'witnessed-before-signed-start' : invalid ? 'invalid' : 'not-proven', [ ...counted ].sort() ];

}


/** The document: policies, receipts and evidences by their names. */
function pricePublicationDocument({ evidence, policy: runPolicy, start }) {

    const parts    = scenario(evidence, runPolicy, start);
    const policies = { valid: parts.policy }, receipts = { valid: parts.rA }, evidences = {};
    const signed   = (content) => ({ ...content, value: parts.A.sign(canonical(content)) });

    for (const [ id, , change ] of policyRows(parts))
        policies[id] = changed(parts.policy, change);
    for (const [ id, , change ] of [ ...RECEIPT_ROWS, ...RECEIPTS_TAKEN ])
        receipts[id] = signed(changed(without(parts.rA, 'value'), change));
    receipts['without-value'] = without(parts.rA, 'value');
    receipts['value-empty']   = { ...parts.rA, value: '' };

    for (const [ id, , { policy, receipts: list } ] of verdictRows(parts)) {
        if (policy !== undefined)
            policies[`for-${id}`] = policy;
        if (list !== undefined)
            evidences[id] = { ...parts.bare, publicationReceipts: list };
    }
    evidences.valid           = { ...parts.bare, publicationReceipts: [ parts.rA, parts.rB ] };
    evidences['65-receipts']  = { ...parts.bare, publicationReceipts: [ parts.rB, ...Array(64).fill(parts.rA) ] };

    return { policies, receipts, evidences };

}

/** The vectors of the document. */
function pricePublicationVectors({ accept, refuse: refused, ref, at, basis, sessionCase, result, evidence, policy: runPolicy, start, now }) {

    quoted(SPEC, '- **Publication identifier:** a string of `1` to `512` characters, counted in UTF-16 code units. It MUST NOT contain', 'what a publication identifier is, 14.6');
    quoted(SPEC, '- **Public source URL:** an absolute `https` URL of at most `2,048` characters, written with `https://`,', 'what a public source URL is, 14.6');
    quoted(SPEC, 'address in any spelling. A host whose last label is a number, decimal or hexadecimal after `0x`, is an IPv4', 'the numeric hosts of a public source, 14.6');
    quoted(SPEC, '- Exact top-level properties `@context`, `requiredOrganizations` (integer `1..16`) and `witnesses` (`0..32`', 'what a policy names, 14.6');
    quoted(SPEC, 'strings, never `"*"`), `keys` (`1..8` distinct `POIPublicKey`s that may sign `witnessPublications`, 4.1;', 'the networks and keys of a witness, 14.6');
    quoted(SPEC, 'and `observedAt` ≤ `signedAt` ≤ `observedAt + 60 s` (signed within one minute of observation).', 'when a receipt is signed, 14.6');
    quoted(SPEC, '`upper` < `witness.notAfter`, and `key` is valid at both `lower` and `upper`; `signedAt` ≤ `now`;', 'the validity of a witness and its key, 14.6');
    quoted(SPEC, '- A valid receipt with `upper` ≥ `chargingStarted` is recorded as `"after-start"` (`signedAt + clockErrorMs`', 'that a receipt is of before the start, 14.6');

    const B       = basis('Independent price publication receipts', 'PricePublication.cs');
    const parts   = scenario(evidence, runPolicy, start);
    const doc     = (path) => at(FILE, `/${path}`);
    const reasons = (reason) => typeof reason === 'string' ? { reason } : { reasons: reason };
    const csharp  = (reason) => typeof reason === 'string' ? reason : reason[CSHARP];
    /** That the control refuses it for the same reason, and takes what it is compared with. */
    const checked = (id, control, refusedJSON, takenJSON, reason) => {
        control(canonical(takenJSON));
        let error;
        try { control(canonical(refusedJSON)); } catch (thrown) { error = thrown.message; }
        if (error === undefined || !error.includes(csharp(reason)))
            throw new Error(`price-publication: ${id} is refused with "${csharp(reason)}", the generator ${error === undefined ? 'takes it' : `refuses it with "${error}"`}`);
    };

    const withPolicy = (name, evidenceName = 'valid') => ({ ...sessionCase(ref(FILE, `/evidences/${evidenceName}`)), policy: { publicationPolicy: ref(FILE, `/policies/${name}`) } });

    for (const [ id, what, , path, reason, name ] of policyRows(parts)) {
        checked(id, policyControl, doc(`policies/${id}`), doc('policies/valid'), reason);
        refused({ id: `publicationPolicy-refused-${id}`, kind: 'sessionPrice', basis: B, description: `Refuses a witness publication policy that ${what}.`, ...withPolicy(id), control: withPolicy('valid'),
                  ...reasons(reason), ...(name === undefined ? {} : deviation(name)), changes: [ '/policy/publicationPolicy/pointer' ], documentChanges: [ path ] });
    }

    const receiptOf = (name) => ({ receipt: ref(FILE, `/receipts/${name}`) });
    const refuseReceipt = (id, what, path, reason, name) => {
        checked(id, receiptControl, doc(`receipts/${id}`), doc('receipts/valid'), reason);
        refused({ id: `publicationReceipt-refused-${id}`, kind: 'publicationReceipt', basis: B, description: `Refuses a price publication receipt that ${what}.`, ...receiptOf(id), control: receiptOf('valid'),
                  ...reasons(reason), ...(name === undefined ? {} : deviation(name)), changes: [ '/receipt/pointer' ], documentChanges: path });
    };
    for (const [ id, what, , path, given, name ] of RECEIPT_ROWS)
        refuseReceipt(id, what, [ path, '/value' ], given.time === undefined ? given : noTime(given.time, given.typescript(given.time, given.write(parts.rA[given.time]))), name);
    refuseReceipt('without-value', 'has no signature', [ '/value' ], noText('value', 'Invalid publication signature size!'));
    refuseReceipt('value-empty',   'has an empty text for its signature', [ '/value' ], 'Invalid publication signature size');

    for (const [ id, what ] of RECEIPTS_TAKEN) {
        receiptControl(canonical(doc(`receipts/${id}`)));
        accept({ id: `publicationReceipt-${id}`, kind: 'publicationReceipt', basis: B, description: `A price publication receipt ${what}. Its digest: the SHA-256 of its canonical JSON.`,
                 ...receiptOf(id), result: { digest: sha256(utf8(canonical(doc(`receipts/${id}`)))) } });
    }

    for (const [ id, what, { policy, receipts }, verdict, organizations ] of verdictRows(parts)) {
        const policyName = policy === undefined ? 'valid' : `for-${id}`, evidenceName = receipts === undefined ? 'valid' : id;
        const calculated = verdictControl(doc(`evidences/${evidenceName}`), doc(`policies/${policyName}`), time(start), time(now));
        if (canonical(calculated) !== canonical([ verdict, organizations ]))
            throw new Error(`price-publication: ${id} gives ${canonical([ verdict, organizations ])}, the generator ${canonical(calculated)}`);
        accept({ id: `publication-counts-${id}`, kind: 'sessionPrice', basis: B, description: `${what}: ${verdict}.`, ...withPolicy(policyName, evidenceName), result: result(verdict, organizations) });
    }

    refused({ id: 'sessionPrice-refused-65-receipts', kind: 'sessionPrice', basis: B, description: 'Refuses the price evidence of a session giving 65 publication receipts, one more than it may.',
              ...withPolicy('valid', '65-receipts'), control: withPolicy('valid', '64-receipts'), reason: 'Too many publication receipts or recommendations',
              changes: [ '/evidence/pointer' ], documentChanges: [ '/publicationReceipts' ] });

}

export { FILE as PRICE_PUBLICATION_FILE, pricePublicationDocument, pricePublicationVectors };
