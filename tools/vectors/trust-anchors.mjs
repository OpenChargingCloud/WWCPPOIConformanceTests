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

import { CONTEXT, CSHARP, SPEC, TYPESCRIPT, deviation, fail, without } from '../lib/config.mjs';
import { BASE45, fromBase45 } from '../lib/crypto.mjs';
import { canonical, cborHead, cborOf } from '../lib/encoding.mjs';
import { quoted } from '../lib/io.mjs';


// ---- Trust anchors by themselves (8.6): as JSON, as the text of a QR code and as a URL, taken or refused as they are read
//
// A vector gives the trust anchor as `form` says: "json", its JSON text, or "text", what is scanned: the text of its QR
// code or its URL. A trust anchor taken is given as its canonical JSON and its QR code, both calculated here.

const PREFIX = 'WWCP/TA-2:';

function toBase45(bytes) {
    let text = '';
    for (let i = 0; i < bytes.length; i += 2) {
        let value = i + 1 < bytes.length ? bytes[i] << 8 | bytes[i + 1] : bytes[i];
        for (let digits = i + 1 < bytes.length ? 3 : 2; digits > 0; digits--) {
            text += BASE45[value % 45];
            value = Math.floor(value / 45);
        }
    }
    if (!fromBase45(text).equals(Buffer.from(bytes)))
        fail(`Base45 of ${Buffer.from(bytes).toString('hex')}: not read back`);
    return text;
}

/** What is encoded already, in place of a value. */
const encode = (value) => Buffer.isBuffer(value) ? value : cborOf(value);
const bytes  = (hex) => { const data = Buffer.from(hex, 'hex'); return Buffer.concat([ cborHead(2, data.length), data ]); };
const array  = (items) => Buffer.concat([ cborHead(4, items.length), ...items.map(encode) ]);
/** A map of the given entries, in the bytewise order of their keys, or as given. */
const map    = (entries, ordered = true) => {
    const encoded = entries.map(([ key, value ]) => [ encode(key), encode(value) ]);
    if (ordered)
        encoded.sort(([ left ], [ right ]) => Buffer.compare(left, right));
    return Buffer.concat([ cborHead(5, encoded.length), ...encoded.flat() ]);
};
const qrCode = (data) => PREFIX + toBase45(data);

/** The text of the QR code of a trust anchor given as JSON, one entry of keys per holder. */
const anchorQRCodeOf = (json) => qrCode(map(Object.entries(json).map(([ key, value ]) => [ key, key === 'keys' ? array(value.map(holder => Array.isArray(holder) ? array(holder.map(bytes)) : bytes(holder))) : value ])));


/** @param identities the `@id`s of four identity keys */
function trustAnchorVectors(identities) {

    const BASIS   = `${SPEC}, 8.6, Trust anchor; WWCP_POI3 RoamingNetworkTrustAnchor.TryParse; WWCP_POI.TS TrustAnchor`;
    const S       = (text, what) => quoted(SPEC, text, what);
    const vectors = [];

    const [ a, b, c, d ] = [ ...identities ].sort();
    const HUB     = 'https://hub.example/poi/RNs/rn1';
    const MIRROR  = 'https://mirror.example/poi/RNs/rn1';
    const context = CONTEXT + 'trustAnchor/v2';
    const full    = { '@id': 'rn1', '@context': context, urls: [ HUB, MIRROR ], keys: [ a, [ b, c ] ], minConsensus: 2, name: { en: 'Example' }, description: { en: 'An example' } };

    // ---- What a trust anchor says, as each form writes it

    /** The CBOR of a trust anchor: the keys and values of its JSON, the @ids as their 32 bytes. */
    const entriesOf = (json) => Object.entries(json).map(([ key, value ]) => [ key, key === 'keys' ? array(value.map(holder => Array.isArray(holder) ? array(holder.map(bytes)) : bytes(holder))) : value ]);
    const cbor      = (json, changes = {}) => map(Object.entries({ ...Object.fromEntries(entriesOf(json)), ...changes }).filter(([ , value ]) => value !== undefined));
    const url       = (json) => `${json.urls[0]}?keys=${json.keys.map(holder => [ holder ].flat().join(';')).join(',')}` +
                                (json.minConsensus > 1 ? `&minConsensus=${json.minConsensus}` : '') + json.urls.slice(1).map(further => `&alsoAt=${encodeURIComponent(further)}`).join('');

    // ---- Taken: its canonical JSON and its QR code

    const taken = (id, description, form, trustAnchor, says) =>
        vectors.push({ id: `trust-anchor-${id}`, description, basis: BASIS, expected: 'accepted', form, trustAnchor, json: canonical(says), qrCode: qrCode(cbor(says)) });

    const spoken   = without(full, 'name', 'description');
    const ofOne    = { '@id': 'rn1', '@context': context, urls: [ HUB ], keys: [ a ] };
    const json     = (value) => JSON.stringify(value);

    taken('json',                  'A trust anchor of two URLs and two holders, the second of two keys, with a quorum, a name and a description.', 'json', json(full), full);
    taken('qr-code',               'The same as the text of its QR code.',                                             'text', qrCode(cbor(full)), full);
    taken('url',                   'The same as a URL, which holds neither its name nor its description.',             'text', url(full), spoken);
    taken('json-of-one',           'One URL and one key: no minConsensus is one of 1.',                                'json', json(ofOne), ofOne);
    taken('json-quorum-1',         'The same writing its minConsensus of 1.',                                          'json', json({ ...ofOne, minConsensus: 1 }), ofOne);
    taken('url-quorum-1',          'A URL writing its minConsensus of 1.',                                             'text', `${HUB}?keys=${a}&minConsensus=1`, ofOne);
    taken('qr-code-quorum-1',      'A QR code writing its minConsensus of 1.',                                         'text', qrCode(cbor({ ...ofOne, minConsensus: 1 })), ofOne);
    taken('json-without-context',  'Without its @context.',                                                            'json', json(without(ofOne, '@context')), ofOne);
    taken('qr-code-without-context', 'A QR code without its @context.',                                                'text', qrCode(cbor(without(ofOne, '@context'))), ofOne);
    taken('json-out-of-order',     'The holders and the keys of one given out of order: put in the order of their @ids.', 'json', json({ ...full, keys: [ [ c, b ], a ] }), full);
    taken('url-out-of-order',      'The same in a URL.',                                                               'text', url({ ...full, keys: [ [ c, b ], a ] }), spoken);
    taken('json-key-in-array',     'A holder of one key, given as an array of it.',                                    'json', json({ ...ofOne, keys: [ [ a ] ] }), ofOne);
    taken('url-surrounded',        'A URL with a space before and a line break after it, as something scanned.',       'text', ` ${url(ofOne)}\r\n`, ofOne);
    taken('qr-code-surrounded',    'A QR code with a space before and a line break after it.',                         'text', ` ${qrCode(cbor(ofOne))}\r\n`, ofOne);
    taken('url-scheme-upper-case', 'A URL written HTTPS://.',                                                          'text', url(ofOne).replace('https', 'HTTPS'), { ...ofOne, urls: [ HUB.replace('https', 'HTTPS') ] });
    taken('url-http',              'A URL of http.',                                                                   'text', url(ofOne).replace('https', 'http'), { ...ofOne, urls: [ HUB.replace('https', 'http') ] });
    taken('url-further-parameter', 'A URL with a parameter a trust anchor does not know.',                             'text', `${url(ofOne)}&lang=de`, ofOne);
    taken('url-keys-escaped',      'A URL whose comma and semicolon are escaped.',                                     'text', url(spoken).replace(',', '%2C').replace(';', '%3B'), spoken);
    taken('url-trailing-slash',    'A roaming network named with a slash at its end.',                                 'json', json({ ...ofOne, urls: [ HUB + '/' ] }), { ...ofOne, urls: [ HUB + '/' ] });
    taken('json-property-unknown', 'A property a trust anchor does not know is passed over.',                          'json', json({ ...ofOne, comment: 'more' }), ofOne);

    taken('url-with-fragment',     'A URL with a fragment behind its query.',                                          'text', `${url(ofOne)}#rn1`, ofOne);
    taken('url-id-escaped',        'A roaming network written with an escaped letter, r%6E1.',                         'json', json({ ...ofOne, urls: [ HUB.replace('rn1', 'r%6E1') ] }), { ...ofOne, urls: [ HUB.replace('rn1', 'r%6E1') ] });
    taken('qr-code-property-unknown', 'A QR code with a property a trust anchor does not know.',                       'text', qrCode(cbor({ ...ofOne, comment: 'more' })), ofOne);

    // ---- Refused, each by a control that is taken

    const refused = (id, description, form, trustAnchor, control, reason, deviates) =>
        vectors.push({ id: `trust-anchor-${id}`, description, basis: BASIS, expected: 'refused', form, trustAnchor, control, ...(typeof reason === 'string' ? { reason } : { reasons: reason }),
                       ...(deviates === undefined ? {} : deviation(deviates)) });

    const inJSON  = (id, description, changes, reason, deviates) => refused(`json-${id}`, description, 'json', json(Object.fromEntries(Object.entries({ ...full, ...changes }).filter(([ , value ]) => value !== undefined))), json(full), reason, deviates);
    const inQR    = (id, description, changes, reason, deviates) => refused(`qr-code-${id}`, description, 'text', qrCode(cbor(full, changes)), qrCode(cbor(full)), reason, deviates);
    const inText  = (id, description, text, reason, control = url(full), deviates) => refused(id, description, 'text', text, control, reason, deviates);

    const URLS       = 'A trust anchor names the absolute URLs of its roaming network!';
    const KEYS       = 'A trust anchor names the identity keys of the roaming network operator by their @ids, per holder!';
    const KEY_IDS    = 'A trust anchor names at least one identity key by its @id, 64 lowercase hexadecimal digits, each once, and every holder with at least one!';
    const QUORUM     = 'The minConsensus of a trust anchor must be a whole number from 1 to 255!';
    const CONTEXTS   = `The JSON-LD context of a trust anchor must be '${context}'!`;
    const TEXTS      = 'The name and the description of a trust anchor are multilingual texts!';
    const HOLDERS    = (quorum, holders) => `The minConsensus ${quorum} of a trust anchor needs identity keys of as many holders, not of ${holders}!`;
    const NETWORKS   = "The URLs of a trust anchor name one roaming network, not 'rn1' and 'rn2'!";
    const NO_URLS    = { [CSHARP]: URLS, [TYPESCRIPT]: 'The urls of a trust anchor must be a JSON array!' };
    const NO_KEYS    = { [CSHARP]: KEYS, [TYPESCRIPT]: 'The keys of a trust anchor must be a JSON array!' };
    const NONE       = "A trust anchor is the text of its QR code, 'WWCP/TA-2:' and the Base45 of its CBOR, or its URL!";
    const OF_NETWORK = (text) => `The URL '${text}' of a trust anchor is not the one of a roaming network, ~/RNs/{RN_Id}, without a query!`;
    const WITHOUT_QUERY = 'of a roaming network, ~/RNs/{RN_Id}, without a query!';
    const NO_CBOR    = (csharp, typescript) => ({ [CSHARP]: `The QR code of a trust anchor is no CBOR: ${csharp}`, [TYPESCRIPT]: `Invalid deterministic CBOR: ${typescript}` });

    inJSON('context-v1',           'The @context of the first version.',                 { '@context': CONTEXT + 'trustAnchor/v1' }, CONTEXTS);
    inJSON('context-null',         'The @context is null.',                              { '@context': null }, CONTEXTS);
    inJSON('context-array',        'The @context is an array of the right one.',         { '@context': [ context ] }, CONTEXTS);
    inJSON('id-missing',           'No @id.',                                            { '@id': undefined }, { [CSHARP]: "Missing JSON property '@id'!", [TYPESCRIPT]: 'The roaming network of a trust anchor must be a text!' });
    inJSON('id-empty',             'The @id is empty.',                                  { '@id': '' }, { [CSHARP]: "Invalid 'roaming network identification'!", [TYPESCRIPT]: "The trust anchor of the roaming network '' names the URL of 'rn1'!" });
    inJSON('id-of-another',        'The @id is of another roaming network than its URLs.', { '@id': 'rn2' }, "The trust anchor of the roaming network 'rn2' names the URL of 'rn1'!");
    inJSON('urls-missing',         'No urls.',                                           { urls: undefined }, NO_URLS);
    inJSON('urls-text',            'The urls are one URL, not an array.',                { urls: HUB }, NO_URLS);
    inJSON('urls-empty',           'The urls are an empty array.',                       { urls: [] }, 'A trust anchor names at least one URL of its roaming network!');
    inJSON('url-number',           'A URL is a number.',                                 { urls: [ HUB, 1 ] }, URLS);
    inJSON('url-empty',            'A URL is an empty text.',                            { urls: [ HUB, '' ] }, URLS);
    inJSON('url-relative',         'A URL without a scheme and a host.',                 { urls: [ HUB, '/poi/RNs/rn1' ] }, URLS);
    inJSON('url-ftp',              'A URL of ftp.',                                      { urls: [ HUB, 'ftp://mirror.example/poi/RNs/rn1' ] }, "The URL 'ftp://mirror.example/poi/RNs/rn1' of a trust anchor is no http or https URL");
    inJSON('url-twice',            'A URL is given twice.',                              { urls: [ HUB, HUB ] }, 'A trust anchor names each URL of its roaming network once!');
    inJSON('url-with-query',       'A URL with a query.',                                { urls: [ HUB, MIRROR + '?lang=de' ] }, WITHOUT_QUERY);
    inJSON('url-with-fragment',    'A URL with a fragment.',                             { urls: [ HUB, MIRROR + '#rn1' ] }, WITHOUT_QUERY);
    inJSON('url-empty-query',      'A URL ending with a question mark.',                 { urls: [ HUB, MIRROR + '?' ] }, WITHOUT_QUERY);
    inJSON('url-empty-fragment',   'A URL ending with a number sign.',                   { urls: [ HUB, MIRROR + '#' ] }, WITHOUT_QUERY);
    inJSON('url-rns-lower-case',   'A URL writing the path rns in lower case.',          { urls: [ HUB, 'https://mirror.example/poi/rns/rn1' ] }, OF_NETWORK('https://mirror.example/poi/rns/rn1'));
    inJSON('url-of-the-server',    'A URL of the server, not of a roaming network.',     { urls: [ HUB, 'https://mirror.example/poi' ] }, OF_NETWORK('https://mirror.example/poi'));
    inJSON('url-of-no-network',    'A URL ending with RNs/.',                            { urls: [ HUB, 'https://mirror.example/poi/RNs/' ] }, OF_NETWORK('https://mirror.example/poi/RNs/'));
    inJSON('url-below-network',    'A URL of the head of the roaming network.',          { urls: [ HUB, MIRROR + '/head' ] }, OF_NETWORK(MIRROR + '/head'));
    inJSON('url-of-another',       'The second URL is of another roaming network.',      { urls: [ HUB, 'https://mirror.example/poi/RNs/rn2' ] }, NETWORKS);
    inJSON('keys-missing',         'No keys.',                                           { keys: undefined }, NO_KEYS);
    inJSON('keys-text',            'The keys are one @id, not an array.',                { keys: a, minConsensus: undefined }, NO_KEYS);
    inJSON('keys-empty',           'The keys are an empty array.',                       { keys: [] }, KEY_IDS);
    inJSON('key-number',           'A key is a number.',                                 { keys: [ a, 1 ] }, KEYS);
    inJSON('holder-without-keys',  'A holder of an empty array of keys.',                { keys: [ a, [] ] }, KEYS);
    inJSON('holder-key-number',    'A key of a holder of two is a number.',              { keys: [ a, [ b, 1 ] ] }, KEYS);
    inJSON('key-63-digits',        'An @id of 63 digits.',                               { keys: [ a, b.slice(1) ] }, KEY_IDS);
    inJSON('key-65-digits',        'An @id of 65 digits.',                               { keys: [ a, b + '0' ] }, KEY_IDS);
    inJSON('key-upper-case',       'An @id in upper case.',                              { keys: [ a, b.toUpperCase() ] }, KEY_IDS);
    inJSON('key-no-digit',         'An @id with a letter that is no hexadecimal digit.', { keys: [ a, 'g' + b.slice(1) ] }, KEY_IDS);
    inJSON('key-line-break',       'An @id with a line break after it.',                 { keys: [ a, b + '\n' ] }, KEY_IDS);
    inJSON('key-of-two-holders',   'A key of two holders.',                              { keys: [ a, [ a, b ] ] }, KEY_IDS);
    inJSON('key-twice',            'A key given twice for one holder.',                  { keys: [ a, [ b, b ] ] }, KEY_IDS);
    inJSON('quorum-0',             'A minConsensus of 0.',                               { minConsensus: 0 }, QUORUM);
    inJSON('quorum-negative',      'A minConsensus of -1.',                              { minConsensus: -1 }, QUORUM);
    inJSON('quorum-256',           'A minConsensus of 256.',                             { minConsensus: 256 }, QUORUM);
    inJSON('quorum-255-of-2',      'A minConsensus of 255, the largest there is, of two holders.', { minConsensus: 255 }, HOLDERS(255, 2));
    inJSON('quorum-3-of-2',        'A minConsensus of 3, the number of the keys, of two holders.', { minConsensus: 3 }, HOLDERS(3, 2));
    inJSON('quorum-fraction',      'A minConsensus of 1.5.',                             { minConsensus: 1.5 }, QUORUM);
    refused('json-quorum-decimal', 'A minConsensus written 2.0.', 'json', json(full).replace('"minConsensus":2', '"minConsensus":2.0'), json(full), QUORUM);
    inJSON('quorum-text',          'A minConsensus given as a text.',                    { minConsensus: '2' }, QUORUM);
    inJSON('quorum-null',          'A minConsensus of null.',                            { minConsensus: null }, QUORUM);
    inJSON('quorum-true',          'A minConsensus of true.',                            { minConsensus: true }, QUORUM);
    inJSON('name-text',            'The name is a text, of no language.',                { name: 'Example' }, TEXTS);
    inJSON('name-null',            'The name is null.',                                  { name: null }, TEXTS);
    inJSON('name-number',          'The English name is a number.',                      { name: { en: 1 } }, TEXTS);
    inJSON('description-array',    'The description is an array.',                       { description: [ 'An example' ] }, TEXTS);

    // ---- The QR code: Base45 of deterministic CBOR

    const scanned = qrCode(cbor(full));
    inText('text-empty',           'An empty text.',                                     '', NONE, scanned);
    inText('text-json',            'The JSON of a trust anchor, where a QR code or a URL is read.', json(full), NONE, scanned);
    inText('text-version-1',       'A QR code of the first version.',                    scanned.replace('TA-2', 'TA-1'), "A trust anchor of another version, 'WWCP/TA-1:', is not read: its QR code starts with 'WWCP/TA-2:'!", scanned);
    inText('text-version-22',      'A QR code of version 22.',                           scanned.replace('TA-2', 'TA-22'), "A trust anchor of another version, 'WWCP/TA-22:', is not read: its QR code starts with 'WWCP/TA-2:'!", scanned);
    inText('text-lower-case',      'A QR code whose prefix is written in lower case.',   scanned.replace('WWCP/TA', 'wwcp/ta'), NONE, scanned);
    inText('qr-code-no-base45',    'A QR code with a character Base45 does not have.',   scanned.slice(0, 40) + '_' + scanned.slice(41), 'The QR code of a trust anchor is not Base45', scanned);
    inText('qr-code-cut-off',      'A QR code without its last three characters.',       scanned.slice(0, -3), 'The QR code of a trust anchor is not Base45: ', scanned);
    inText('qr-code-empty',        'The prefix alone.',                                  PREFIX, NO_CBOR('Unexpected end of CBOR data at position 0!', 'The input ended in the middle of a data item. (at byte 0)'), scanned);
    inText('qr-code-more',         'A byte after the CBOR.',                             qrCode(Buffer.concat([ cbor(full), Buffer.of(0) ])), NO_CBOR('1 unexpected trailing byte(s) after the CBOR data item!', '1 bytes follow the decoded item. (at byte 333)'), scanned);
    inText('qr-code-array',        'The CBOR is an array of the trust anchor.',          qrCode(array([ cbor(full) ])), 'The CBOR representation of a trust anchor must be a map!', scanned);
    inText('qr-code-key-number',   'A key of the map is a number.',                      qrCode(map([ ...entriesOf(full), [ 1, 'more' ] ])), 'The CBOR representation of a trust anchor must be a map with text keys!', scanned);
    inText('qr-code-key-twice',    'The map names the minConsensus twice, 1 and 2.',     qrCode(map([ ...entriesOf({ ...full, minConsensus: 1 }), [ 'minConsensus', 2 ] ])), NO_CBOR('Duplicate CBOR map key "minConsensus"!', 'A map contains the same key twice.'), scanned);
    inText('qr-code-tagged',       'The map behind the tag of self-described CBOR, 55799.', qrCode(Buffer.concat([ Buffer.from('d9d9f7', 'hex'), cbor(full) ])), 'The CBOR representation of a trust anchor must be a map!', scanned);
    inQR('id-no-utf-8',            'The @id is no valid UTF-8.',                         { '@id': Buffer.from('63726eff', 'hex') }, NO_CBOR('Invalid UTF-8 within the text string at position 6!', 'A text string is not valid UTF-8. (at byte 6)'));
    inQR('context-v1',             'The @context of the first version, in a QR code.',   { '@context': CONTEXT + 'trustAnchor/v1' }, CONTEXTS);
    inQR('context-null',           'The @context is null, in a QR code.',                { '@context': null }, CONTEXTS);
    inQR('id-missing',             'No @id, in a QR code.',                              { '@id': undefined }, 'A trust anchor names its roaming network by its identification!');
    inQR('id-number',              'The @id is a number, in a QR code.',                 { '@id': 1 }, 'A trust anchor names its roaming network by its identification!');
    inQR('id-of-another',          'The @id is of another roaming network than its URLs, in a QR code.', { '@id': 'rn2' }, "The trust anchor of the roaming network 'rn2' names the URL of 'rn1'!");
    inQR('urls-missing',           'No urls, in a QR code.',                             { urls: undefined }, URLS);
    inQR('urls-text',              'The urls are one URL, in a QR code.',                { urls: HUB }, URLS);
    inQR('url-number',             'A URL is a number, in a QR code.',                   { urls: [ HUB, 1 ] }, URLS);
    inQR('keys-missing',           'No keys, in a QR code.',                             { keys: undefined }, 'The identity keys of a trust anchor must be an array, one entry per holder!');
    inQR('keys-bytes',             'The keys are one thumbprint, in a QR code.',         { keys: bytes(a), minConsensus: undefined }, 'The identity keys of a trust anchor must be an array, one entry per holder!');
    const THUMBPRINTS = 'The identity keys of a trust anchor must be their SHA-256 thumbprints, 32 bytes each, per holder!';
    inQR('key-text',               'A key is the text of its @id, as in the JSON, not its 32 bytes.', { keys: array([ bytes(a), b ]) }, THUMBPRINTS);
    inQR('key-31-bytes',           'A key of 31 bytes.',                                 { keys: array([ bytes(a), bytes(b.slice(2)) ]) }, THUMBPRINTS);
    inQR('key-33-bytes',           'A key of 33 bytes.',                                 { keys: array([ bytes(a), bytes(b + '00') ]) }, THUMBPRINTS);
    inQR('holder-without-keys',    'A holder of an empty array of keys, in a QR code.',  { keys: array([ bytes(a), array([]) ]) }, KEY_IDS);
    inQR('key-of-two-holders',     'A key of two holders, in a QR code.',                { keys: array([ bytes(a), array([ bytes(a), bytes(b) ]) ]) }, KEY_IDS);
    inQR('quorum-0',               'A minConsensus of 0, in a QR code.',                 { minConsensus: 0 }, QUORUM);
    inQR('quorum-256',             'A minConsensus of 256, in a QR code.',               { minConsensus: 256 }, QUORUM);
    inQR('quorum-negative',        'A minConsensus of -1, in a QR code.',                { minConsensus: -1 }, QUORUM);
    inQR('quorum-float',           'A minConsensus of 2.0 as a float of 16 bits, in a QR code.', { minConsensus: Buffer.from('f94000', 'hex') }, QUORUM);
    inQR('quorum-text',            'A minConsensus given as a text, in a QR code.',      { minConsensus: '2' }, QUORUM);
    inQR('quorum-null',            'A minConsensus of null, in a QR code.',              { minConsensus: null }, QUORUM);
    inQR('quorum-3-of-2',          'A minConsensus of 3 of two holders, in a QR code.',  { minConsensus: 3 }, HOLDERS(3, 2));
    inQR('name-text',              'The name is a text, in a QR code.',                  { name: 'Example' }, { [CSHARP]: 'A multi-language string must be a CBOR map!', [TYPESCRIPT]: TEXTS });
    inQR('name-number',            'The English name is a number, in a QR code.',        { name: { en: 1 } }, { [CSHARP]: "The text of the language 'en' must be a CBOR text!", [TYPESCRIPT]: TEXTS });

    /** What a URL of a trust anchor must not hold. */
    const NOT_ALLOWED = (text) => `The URL '${text}' of a trust anchor must not contain white space, control characters or a backslash!`;

    // ---- Read as it is written (O13, decided by Achim on 2026-12-29): one trust anchor has one QR code, one roaming network one name

    const NAMES         = (id, network) => `The trust anchor of the roaming network '${id}' names the URL of '${network}'!`;
    const NOT_THE_ONE   = (typescript) => ({ [CSHARP]: 'The QR code of a trust anchor is no deterministic CBOR: ', [TYPESCRIPT]: `Invalid deterministic CBOR: ${typescript}` });
    /** The QR code with one part of its CBOR, hexadecimal, written otherwise. */
    const rewritten     = (from, to) => {
        const parts = cbor(full).toString('hex').split(from);
        return parts.length === 2 ? qrCode(Buffer.from(parts.join(to), 'hex')) : fail(`trust anchor: ${from} is not once in its CBOR`);
    };
    const quorumKey     = cborOf('minConsensus').toString('hex');
    const network       = cborOf('rn1').toString('hex');

    inText('qr-code-out-of-order',    'The keys of the map in the order of the JSON.',        qrCode(map(entriesOf(full), false)),                NOT_THE_ONE('The keys of a map are not in bytewise lexicographic order.'), scanned);
    inText('qr-code-long-integer',    'The minConsensus of 2 in two bytes, where one does.',  rewritten(`${quorumKey}02`, `${quorumKey}1802`),    NOT_THE_ONE('The argument 2 is not written in the shortest form.'), scanned);
    inText('qr-code-long-length',     'The length of the @id in two bytes, where one does.',  rewritten(network, `7803${network.slice(2)}`),      NOT_THE_ONE('The argument 3 is not written in the shortest form.'), scanned);
    inText('qr-code-indefinite-text', 'The @id as a text of indefinite length.',              rewritten(network, `7f${network}ff`),               NOT_THE_ONE('An indefinite-length item, which a deterministic encoding does not contain.'), scanned);

    inJSON('id-number',            'The @id is the number 1, its URL the one of the roaming network 1.', { '@id': 1, urls: [ 'https://hub.example/poi/RNs/1' ] }, 'The roaming network of a trust anchor must be a text!');
    inJSON('id-upper-case',        'The @id RN1 beside the URLs of rn1.',                { '@id': 'RN1' }, NAMES('RN1', 'rn1'));
    inQR('id-upper-case',          'The @id RN1 beside the URLs of rn1, in a QR code.',  { '@id': 'RN1' }, NAMES('RN1', 'rn1'));
    inJSON('id-with-spaces',       'The @id with a space before and after it.',          { '@id': ' rn1 ' }, NAMES(' rn1 ', 'rn1'));
    inJSON('url-upper-case-id',    'The second URL is the one of RN1.',                  { urls: [ HUB, 'https://mirror.example/poi/RNs/RN1' ] }, "The URLs of a trust anchor name one roaming network, not 'rn1' and 'RN1'!");
    inJSON('url-id-with-space',    'The second URL is the one of rn1 and an escaped space.', { urls: [ HUB, MIRROR + '%20' ] }, "The URLs of a trust anchor name one roaming network, not 'rn1' and 'rn1 '!");
    inJSON('url-after-space',      'A URL with a space before it.',                      { urls: [ HUB, ` ${MIRROR}` ] }, NOT_ALLOWED(` ${MIRROR}`));

    const broken = (id, description, name) => {
        const urls = [ `https://hub.example/poi/RNs/${name}` ];
        inJSON(id, description, { '@id': name, urls }, OF_NETWORK(urls[0]));
    };
    broken('url-broken-escape',    'The roaming network rn%1, of a percent sign and one digit.',         'rn%1');
    broken('url-escape-no-utf-8',  'The roaming network rn%FF, an escaped byte that is no valid UTF-8.', 'rn%FF');
    inText('url-key-broken-escape', 'A percent sign after the last key.',                `${HUB}?keys=${a},${b}%`, KEY_IDS);

    // ---- The URL

    const PARAMETER = 'A trust anchor names its minConsensus at most once, as a whole number from 1 to 255!';
    const keysOf    = `keys=${a},${b};${c}`;
    const ONCE      = 'A trust anchor names the identity keys once: ?keys=…!';
    inText('url-without-query',    'The URL of the roaming network alone.',              HUB, ONCE);
    inText('url-keys-twice',       'The keys given twice.',                              `${HUB}?keys=${a}&keys=${b}`, ONCE);
    inText('url-keys-without-value', 'The keys without a value.',                        `${HUB}?keys`, ONCE);
    inText('url-keys-empty',       'The keys empty.',                                    `${HUB}?keys=`, KEY_IDS);
    inText('url-keys-in-fragment', 'The keys in the fragment, not in the query.',        `${HUB}#?keys=${a}`, ONCE);
    inText('url-keys-upper-case',  'The parameter written Keys.',                        `${HUB}?K${keysOf.slice(1)}`, ONCE);
    inText('url-holder-empty',     'A comma after the last key.',                        `${HUB}?keys=${a},`, KEY_IDS);
    inText('url-key-upper-case',   'A key in upper case.',                               `${HUB}?keys=${a},${b.toUpperCase()}`, KEY_IDS);
    inText('url-quorum-twice',     'The minConsensus given twice.',                      `${HUB}?${keysOf}&minConsensus=2&minConsensus=2`, PARAMETER);
    inText('url-quorum-0',         'A minConsensus of 0, in a URL.',                     `${HUB}?${keysOf}&minConsensus=0`, { [CSHARP]: HOLDERS(0, 2), [TYPESCRIPT]: PARAMETER });
    inText('url-quorum-256',       'A minConsensus of 256, in a URL.',                   `${HUB}?${keysOf}&minConsensus=256`, PARAMETER);
    inText('url-quorum-02',        'A minConsensus written 02.',                         `${HUB}?${keysOf}&minConsensus=02`, PARAMETER);
    inText('url-quorum-sign',      'A minConsensus written +2.',                         `${HUB}?${keysOf}&minConsensus=+2`, PARAMETER);
    inText('url-quorum-empty',     'A minConsensus of no digit.',                        `${HUB}?${keysOf}&minConsensus=`, PARAMETER);
    inText('url-quorum-escaped',   'A minConsensus of 2 written %32.',                   `${HUB}?${keysOf}&minConsensus=%32`, PARAMETER);
    inText('url-quorum-3-of-2',    'A minConsensus of 3 of two holders, in a URL.',      `${HUB}?${keysOf}&minConsensus=3`, HOLDERS(3, 2));
    inText('url-also-at-another',  'A further URL of another roaming network.',          `${HUB}?${keysOf}&alsoAt=${encodeURIComponent('https://mirror.example/poi/RNs/rn2')}`, NETWORKS);
    inText('url-also-at-itself',   'A further URL that is the first one.',               `${HUB}?${keysOf}&alsoAt=${encodeURIComponent(HUB)}`, 'A trust anchor names each URL of its roaming network once!');
    inText('url-also-at-relative', 'A further URL without a scheme and a host.',         `${HUB}?${keysOf}&alsoAt=${encodeURIComponent('/poi/RNs/rn1')}`, "A further URL of a trust anchor, '/poi/RNs/rn1', is no URL!");
    inText('url-also-at-ftp',      'A further URL of ftp.',                              `${HUB}?${keysOf}&alsoAt=${encodeURIComponent('ftp://mirror.example/poi/RNs/rn1')}`, "The URL 'ftp://mirror.example/poi/RNs/rn1' of a trust anchor is no http or https URL");
    inText('url-of-the-server',    'The URL of the server, not of a roaming network.',   `https://hub.example/poi?${keysOf}`, OF_NETWORK('https://hub.example/poi'));
    inText('url-ftp',              'A URL of ftp, where a trust anchor is scanned.',     `ftp://hub.example/poi/RNs/rn1?${keysOf}`, NONE);

    // ---- The hosts of its URLs
    S('name. The host MUST be written in ASCII and not percent-encoded, an internationalized one in', 'how the host of a trust anchor is written');
    const anchorOf = (...hosts) => ({ ...ofOne, urls: hosts.map(host => `https://${host}/poi/RNs/rn1`) });
    const host = (id, description, ...hosts) =>
        taken(`host-${id}`, description, 'json', json(anchorOf(...hosts)), anchorOf(...hosts));
    const refusedHost = (id, description, control, ...hosts) => {
        const refusedOne = hosts.find(name => !/^[\x00-\x7f]*$/.test(name) || name.includes('%')) ?? fail(`trust-anchor-host-${id}: every host is written as 8.6 asks for`);
        refused(`host-${id}`, description, 'json', json(anchorOf(...hosts)), json(anchorOf(...control)),
                `The host of the URL 'https://${refusedOne}/poi/RNs/rn1' of a trust anchor must be written in ASCII, an internationalized one in Punycode, 'xn--…'!`);
    };
    host('punycode',             'The host xn--bcher-kva.example, bücher.example in Punycode.',                             'xn--bcher-kva.example');
    host('port',                 'A host with a port.',                                                                     'hub.example:8443');
    host('ipv4',                 'An IPv4 address.',                                                                        '192.0.2.1');
    host('ipv6',                 'An IPv6 address in brackets.',                                                            '[2001:db8::1]');
    refusedHost('umlaut',        'The host bücher.example, not in Punycode.',                                               [ 'xn--bcher-kva.example' ],  'bücher.example');
    refusedHost('umlaut-second', 'The second of two URLs with the host bücher.example.',                                    [ 'hub.example', 'xn--bcher-kva.example' ], 'hub.example', 'bücher.example');
    refusedHost('kelvin-sign',   'A host with a Kelvin sign, U+212A, which some take for the letter k.',                    [ 'kiosk.example' ],          '\u212Aiosk.example');
    refusedHost('full-stop',     'A host with an ideographic full stop, U+3002, which some take for a dot.',                [ 'hub.example' ],            'hub\u3002example');
    refusedHost('percent',       'A host with a percent-encoded letter, h%75b.example for hub.example.',                    [ 'hub.example' ],            'h%75b.example');
    refusedHost('percent-umlaut', 'The host bücher.example percent-encoded.',                                               [ 'xn--bcher-kva.example' ],  'b%C3%BCcher.example');

    // ---- What a URL of it is written with (8.6 since WWCP_POI 94d02a9): a host, a port from 1 to 65535, no white space, no
    //      control characters and no backslash
    S('without a dot at its end, an IPv4 address, or an IPv6 address in brackets without a zone', 'what the host of a trust anchor is');
    S('It MUST NOT contain white space, control characters or a `\\`; in a path they are percent-encoded.', 'what a URL of a trust anchor must not contain');
    S('and U+007F to U+009F. A trust anchor naming another URL MUST be refused, so that every verifier asks the same host.', 'which characters are control characters');
    const HOST_PORT  = (text) => `The URL '${text}' of a trust anchor must name a valid host and, if any, a port from 1 to 65535!`;
    const second     = (id, description, further, reason, deviates) => refused(`url-${id}`, description, 'json', json({ ...ofOne, urls: [ HUB, further ] }), json({ ...ofOne, urls: [ HUB, MIRROR ] }), reason, deviates);

    host('trailing-dot',         'A host with a dot at its end.',                                                           'hub.example.');
    host('label-63',             'A label of 63 characters, the longest there is.',                                         `${'h'.repeat(63)}.example`);
    host('port-1',               'The port 1.',                                                                             'hub.example:1');
    host('port-65535',           'The port 65535, the last there is.',                                                      'hub.example:65535');
    host('ipv6-port',            'An IPv6 address in brackets with a port.',                                                '[2001:db8::1]:8443');
    for (const [ id, description, name ] of [
             [ 'label-empty',        'A host with an empty label between two dots.',              'mirror..example'       ],
             [ 'label-empty-first',  'A host beginning with a dot.',                              '.mirror.example'       ],
             [ 'label-empty-last',   'A host with two dots at its end.',                          'mirror.example..'      ],
             [ 'underscore',         'A host with an underscore.',                                'mirror_1.example'      ],
             [ 'hyphen-first',       'A host beginning with a hyphen.',                           '-mirror.example'       ],
             [ 'hyphen-last',        'A label of a host ending with a hyphen.',                   'mirror-.example'       ],
             [ 'label-64',           'A label of a host of 64 characters, one more than RFC 1123 has.', `${'m'.repeat(64)}.example` ],
             [ 'port-alone',         'A port without a host.',                                    ':8443'                 ],
             [ 'ipv6-zone',          'An IPv6 address with a zone, which is one of a machine alone.', '[fe80::1%25eth0]'  ],
             [ 'ipv6-no-brackets',   'An IPv6 address without brackets.',                         '2001:db8::1'           ],
             [ 'ipv6-more',          'A letter behind the brackets of an IPv6 address.',          '[2001:db8::1]x'        ],
             [ 'port-0',             'The port 0.',                                               'mirror.example:0'      ],
             [ 'port-empty',         'A colon without a port.',                                   'mirror.example:'       ],
             [ 'port-leading-zero',  'The port 08443.',                                           'mirror.example:08443'  ],
             [ 'port-sign',          'The port +80.',                                             'mirror.example:+80'    ],
             [ 'port-65536',         'The port 65536, one too many.',                             'mirror.example:65536'  ],
             [ 'port-letter',        'The port 8a.',                                              'mirror.example:8a'     ] ])
        second(`host-${id}`, description, `https://${name}/poi/RNs/rn1`, HOST_PORT(`https://${name}/poi/RNs/rn1`));
    second('host-none', 'A URL without a host.', 'https:///poi/RNs/rn1', HOST_PORT('https:///poi/RNs/rn1'));

    for (const [ id, description, character ] of [
             [ 'space',              'A space in the path of a URL.',                                              ' '      ],
             [ 'tab',                'A tab in the path of a URL.',                                                '\t'     ],
             [ 'no-break-space',     'A no-break space, U+00A0, in the path of a URL.',                            '\u00A0' ],
             [ 'line-separator',     'A line separator, U+2028, in the path of a URL.',                            '\u2028' ],
             [ 'ideographic-space',  'An ideographic space, U+3000, in the path of a URL.',                        '\u3000' ],
             [ 'byte-order-mark',    'A byte order mark, U+FEFF, in the path of a URL, white space to JavaScript.', '\uFEFF' ] ])
        second(id, description, `https://mirror.example/p${character}i/RNs/rn1`, NOT_ALLOWED(`https://mirror.example/p${character}i/RNs/rn1`));
    for (const [ id, description, character ] of [
             [ 'null-character',     'The character U+0000 in the path of a URL.',                                 '\u0000' ],
             [ 'control-1f',         'The control character U+001F in the path of a URL.',                         '\u001F' ],
             [ 'control-7f',         'The control character U+007F in the path of a URL.',                         '\u007F' ],
             [ 'next-line',          'The control character U+0085, next line, in the path of a URL: white space to Unicode, not to JavaScript.', '\u0085' ],
             [ 'control-9f',         'The control character U+009F in the path of a URL.',                         '\u009F' ],
             [ 'backslash',          'A backslash in the path of a URL, which a browser reads as a slash.',        '\\'     ] ])
        second(id, description, `https://mirror.example/p${character}i/RNs/rn1`, NOT_ALLOWED(`https://mirror.example/p${character}i/RNs/rn1`));
    second('backslash-after-host', 'A backslash behind the host, which a browser takes for the end of the host.', 'https://mirror.example\\@hub.example/poi/RNs/rn1', NOT_ALLOWED('https://mirror.example\\@hub.example/poi/RNs/rn1'));

    for (const [ id, description, path ] of [
             [ 'path-escaped',       'A space and a backslash in the path, percent-encoded.',                      'p%20o%5Ci' ],
             [ 'path-umlaut',        'A path not in ASCII: 8.6 asks that of the host alone.',                      'pöi'       ],
             [ 'path-zero-width',    'A zero width space, U+200B, in the path, which is no white space to Unicode.', 'p\u200Bi' ] ]) {
        const anchor = { ...ofOne, urls: [ HUB, `https://mirror.example/${path}/RNs/rn1` ] };
        taken(`url-${id}`, description, 'json', json(anchor), anchor);
    }

    // The same in the other forms: read by themselves, checked alike.
    const portZero  = 'https://mirror.example:0/poi/RNs/rn1';
    const backslash = 'https://mirror.example/p\\i/RNs/rn1';
    inQR('url-port-0',      'The second URL names the port 0, in a QR code.',                 { urls: [ HUB, portZero ] },  HOST_PORT(portZero));
    inQR('url-backslash',   'A backslash in the path of the second URL, in a QR code.',       { urls: [ HUB, backslash ] }, NOT_ALLOWED(backslash));
    inText('url-scanned-port-0', 'The port 0 in a URL that is scanned.',                           `${HUB.replace('hub.example', 'hub.example:0')}?${keysOf}`, `must name a valid host and, if any, a port from 1 to 65535!`, url(full));
    inText('url-scanned-backslash', 'A backslash in the path of a URL that is scanned.',              `${HUB.replace('/poi/', '/p\\i/')}?${keysOf}`, `must not contain white space, control characters or a backslash!`, url(full));
    inText('url-also-at-port-0',    'A further URL of the port 0.',                           `${HUB}?${keysOf}&alsoAt=${encodeURIComponent(portZero)}`,  HOST_PORT(portZero),   url(full));
    inText('url-also-at-backslash', 'A further URL with a backslash in its path.',            `${HUB}?${keysOf}&alsoAt=${encodeURIComponent(backslash)}`, NOT_ALLOWED(backslash), url(full));
    for (const [ id, description, escape ] of [
             [ 'broken-escape',  'A further URL ending with a percent sign.',                             '%'   ],
             [ 'escape-no-utf-8', 'A further URL ending with an escaped byte that is no valid UTF-8, %FF.', '%FF' ] ])
        inText(`url-also-at-${id}`, description, `${HUB}?${keysOf}&alsoAt=${encodeURIComponent(MIRROR)}${escape}`, `A further URL of a trust anchor, '${encodeURIComponent(MIRROR)}${escape}', is no URL!`);

    // ---- A URL of it names no user (O17, decided by Achim on 2026-12-30), as the `urls` of a roaming network name none (2)
    S('without user information, a query, a fragment or a trailing slash, the preferred one first; left out when it names', 'that the URLs of a roaming network name no user information');
    S('`bücher.example`. A URL MUST NOT name user information, also not an empty', 'that a URL of a trust anchor names no user information');
    const NO_USER  = (text) => `The URL '${text}' of a trust anchor must not name user information!`;
    const withUser = (user, url = MIRROR) => url.replace('https://', `https://${user}@`);
    for (const [ id, description, user ] of [
             [ 'user',              'The second URL names a user.',                                                             'user'          ],
             [ 'user-password',     'The second URL names a user and a password.',                                              'user:password' ],
             [ 'user-empty',        'The second URL has an @ before its host and no user.',                                      ''             ],
             [ 'user-like-a-host',  'The user of the second URL is written as the host of the first: a reader takes it for the one asked.', 'hub.example' ] ])
        second(id, description, withUser(user), NO_USER(withUser(user)));
    inQR('url-user',              'The second URL names a user, in a QR code.', { urls: [ HUB, withUser('user') ] }, NO_USER(withUser('user')));
    inText('url-scanned-user',    'A URL that is scanned names a user.',        `${withUser('user', HUB)}?${keysOf}`, 'of a trust anchor must not name user information!', url(full));
    inText('url-also-at-user',    'A further URL names a user.',                `${HUB}?${keysOf}&alsoAt=${encodeURIComponent(withUser('user'))}`, NO_USER(withUser('user')), url(full));

    // ---- A host whose last label is a number is an IPv4 address of four decimal numbers without leading zeros, or refused (O17,
    //      decided by Achim on 2026-12-31), as 14.6 has it of a public source URL, and 8.6 since WWCP_POI 95731e9. A browser refuses each of them or asks another host.
    S('as four decimal numbers from 0 to 255 without leading zeros, also at the end of an IPv6 address, e.g.', 'how an IPv4 address is written');
    S('and a host whose last label, a dot at its end left out, is a number, decimal or hexadecimal', 'which host is an IPv4 address or none');
    S('after `0x`, or `0x` alone, is an IPv4 address or none', 'that a last label 0x is a number');
    const onHost    = (name) => `https://${name}/poi/RNs/rn1`;
    const browserOf = (name) => { try { return new URL(onHost(name)).hostname; } catch { return undefined; } };
    for (const [ id, description, name, asked ] of [
             [ 'ipv4-256',            'The first number of an IPv4 address is 256, one too many.',                                 '256.1.1.1',    undefined   ],
             [ 'ipv4-256-last',       'The last number of an IPv4 address is 256, one too many.',                                  '192.0.2.256',  undefined   ],
             [ 'ipv4-leading-zero',   'A leading zero in an IPv4 address, which a browser leaves out.',                            '192.0.2.01',   '192.0.2.1' ],
             [ 'ipv4-octal',          'A leading zero in an IPv4 address, which a browser reads as an octal number: 010 as 8.',    '192.0.2.010',  '192.0.2.8' ],
             [ 'ipv4-three-numbers',  'Three numbers, of which a browser makes the IPv4 address 192.0.0.2.',                       '192.0.2',      '192.0.0.2' ],
             [ 'ipv4-five-numbers',   'Five numbers, one more than an IPv4 address has.',                                          '192.0.2.1.5',  undefined   ],
             [ 'ipv4-one-number',     'An IPv4 address as one number, which a browser reads as 192.0.2.1.',                        '3221225985',   '192.0.2.1' ],
             [ 'ipv4-hexadecimal',    'An IPv4 address as one hexadecimal number, which a browser reads as 192.0.2.1.',            '0xc0000201',   '192.0.2.1' ],
             [ 'ipv4-hexadecimal-last', 'The last number of an IPv4 address is hexadecimal.',                                      '192.0.2.0x1',  '192.0.2.1' ],
             [ 'ipv4-name',           'A name whose last label is a number, which is no IPv4 address.',                            'mirror.1',     undefined   ],
             [ 'ipv4-256-dot',        'The first number of an IPv4 address is 256, and a dot is at its end.',                      '256.1.1.1.',   undefined   ] ]) {
        if (browserOf(name) !== asked || asked === name)
            fail(`trust-anchor-url-host-${id}: a browser reads '${name}' as ${browserOf(name)}, not as ${asked}`);
        second(`host-${id}`, description, onHost(name), HOST_PORT(onHost(name)));
    }
    const LENIENT = 'host-0x-or-ipv4-in-ipv6';
    // `0x` alone, which the WHATWG URL standard reads as 0, and an IPv4 address ending an IPv6 one: 8.6 since WWCP_POI 464e0a1.
    for (const [ id, description, name, deviates ] of [
             [ 'last-label-0x',          'A name whose last label is 0x alone, which a browser reads as the number 0.',                 'mirror.0x', LENIENT ],
             [ 'last-label-0x-dot',      'A name whose last label is 0x alone, and a dot is at its end.',                               'mirror.0x.', LENIENT ],
             [ 'ipv6-ipv4-leading-zero', 'A leading zero in the IPv4 address at the end of an IPv6 address.',                           '[::ffff:192.0.2.01]', LENIENT ],
             [ 'ipv6-ipv4-256',          'The last number of the IPv4 address at the end of an IPv6 address is 256, one too many.',     '[::ffff:192.0.2.256]'        ],
             [ 'ipv6-ipv4-twice',        'An IPv6 address with an IPv4 address at its end and another one before it.',                  '[::192.0.2.1:192.0.2.1]'     ] ]) {
        if (browserOf(name) !== undefined)
            fail(`trust-anchor-url-host-${id}: a browser reads '${name}' as ${browserOf(name)}, but should refuse it`);
        second(`host-${id}`, description, onHost(name), HOST_PORT(onHost(name)), deviates);
    }
    host('ipv6-ipv4',            'An IPv6 address with an IPv4 address at its end.',                                        '[::ffff:192.0.2.1]');
    const no256 = onHost('256.1.1.1');
    inQR('url-host-ipv4-256',           'The second URL has the host 256.1.1.1, in a QR code.', { urls: [ HUB, no256 ] }, HOST_PORT(no256));
    inText('url-scanned-host-ipv4-256', 'The host 256.1.1.1 in a URL that is scanned.',         `${HUB.replace('hub.example', '256.1.1.1')}?${keysOf}`, 'must name a valid host and, if any, a port from 1 to 65535!', url(full));
    inText('url-also-at-host-ipv4-256', 'A further URL with the host 256.1.1.1.',               `${HUB}?${keysOf}&alsoAt=${encodeURIComponent(no256)}`, HOST_PORT(no256), url(full));
    for (const [ id, description, name ] of [
             [ 'ipv4-lowest',         'The IPv4 address 0.0.0.0, the lowest there is: four zeros, none of them leading.',          '0.0.0.0'           ],
             [ 'ipv4-highest',        'The IPv4 address 255.255.255.255, the highest there is.',                                   '255.255.255.255'   ],
             [ 'number-first',        'A name whose first label is a number.',                                                     '1.example'         ],
             [ 'ipv4-in-a-name',      'A name beginning like an IPv4 address: its last label is no number.',                       '192.0.2.01.example' ],
             [ 'last-label-digits-and-letter', 'A name whose last label begins with digits and is no number.',                     'mirror.1a'         ],
             [ 'last-label-0xg',      'A name whose last label begins like a hexadecimal number and is none.',                     'mirror.0xg'        ] ]) {
        if (browserOf(name) !== name)
            fail(`trust-anchor-host-${id}: a browser reads '${name}' as ${browserOf(name)}`);
        host(id, description, name);
    }

    return vectors;

}


export { anchorQRCodeOf, trustAnchorVectors };
