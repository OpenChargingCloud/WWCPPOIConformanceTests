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


// What a key statement of a roaming network operator is refused for (SPECIFICATION.md 8.6), beside the chains of trust.mjs: as it
// is read, and as its signatures are verified, each of a key statement alone, signed by both holders of a quorum of two and checked
// against both; and what the proof of a charging station is refused for of the key statement, the identity keys and the certificates
// of signing keys its operator gives. One change of a control each, signed again, so that nothing else is wrong of it. What each is
// refused for is calculated here a second time, in the words of WWCP_POI3 (`readKey`, `readStatement`, `readCertificate`).

import { CONTEXT, CONTEXTS, CSHARP, TYPESCRIPT, deviation, fail, without } from '../lib/config.mjs';
import { sha256 } from '../lib/crypto.mjs';
import { RAW, canonical } from '../lib/encoding.mjs';

const by     = (csharp, typescript) => ({ [CSHARP]: csharp, [TYPESCRIPT]: typescript });
const ofCS   = (reason) => typeof reason === 'string' ? reason : reason[CSHARP];
const isText = (value) => typeof value === 'string';
const isTime = (value) => isText(value) && /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/u.test(value) && !Number.isNaN(Date.parse(value)) && new Date(value).toISOString() === value;
const isBare = (value) => value !== null && typeof value === 'object' && !Array.isArray(value);
const given  = (value) => isText(value) && value.length > 0;

const STATEMENT_CONTEXT = CONTEXTS.keyStatement, CERTIFICATE_CONTEXT = CONTEXTS.certificate, KEY_CONTEXT = CONTEXT + 'publicKey/v1';
const STATEMENT         = [ '@context', 'roamingNetworkId', 'roamingNetworkOperatorId', 'identityKeys', 'minConsensus', 'signedAt', 'validUntil', 'signatures' ];
const KEY               = [ '@context', '@id', 'key', 'notBefore', 'notAfter', 'holder', 'usages' ];
const SIGNATURE         = [ 'algorithm', 'keyId', 'value' ];
const CERTIFICATE       = [ '@context', 'roamingNetworkOperatorId', 'signingKey', 'signedAt', 'algorithm', 'keyId', 'value' ];
const USAGES            = [ 'calibrationCertificates', 'legalEvents', 'party', 'priceStatements', 'statusStatements', 'tariffs' ];

/** What a control finds: the reason something is refused for, one sentence or one of each implementation. */
class Refusal extends Error { constructor(reason) { super(ofCS(reason)); this.reason = reason; } }
const refuse = (reason) => { throw new Refusal(reason); };
const found  = (run)    => { try { run(); } catch (error) { if (error instanceof Refusal) return error.reason; throw error; } return undefined; };


// ---- The controls: a key (4.1), a key statement and a certificate (8.6) as they are read

function readKey(key) {

    const id = key['@id'];

    for (const [ property, what ] of [ [ '@id', 'The public key identification' ], [ 'key', 'The public key' ] ])
        if (key[property] !== undefined && !isText(key[property]))
            refuse(`${what} must be a text!`);

    if (key['@context'] !== undefined && key['@context'] !== KEY_CONTEXT)
        refuse(`The JSON-LD context of the public key '${id ?? ''}' must be '${KEY_CONTEXT}'!`);

    if (id === undefined || key.key === undefined)
        refuse('A public key needs its identification and its key!');

    const bytes = Buffer.from(key.key, 'base64');

    if (bytes.toString('base64') !== key.key)
        refuse('A public key must be given as canonical Base64!');

    if (!bytes.toString('hex').startsWith('a301012006215820') || bytes.length !== 40)
        refuse('Invalid COSE key');

    for (const property of [ 'notBefore', 'notAfter' ])
        if (key[property] !== undefined && !isTime(key[property]))
            refuse(`The ${property} of the key '${id}' must be written as yyyy-MM-ddTHH:mm:ss.fffZ, not '${key[property]}'!`);

    if (key.holder !== undefined && !isText(key.holder))
        refuse('The holder of a public key must be a text!');

    if (key.holder !== undefined && (key.holder.length === 0 || key.holder.trim() !== key.holder))
        refuse(`The holder of the public key '${id}' must be a nonempty text without leading or trailing white space!`);

    if (key.usages !== undefined) {

        if (!Array.isArray(key.usages) || key.usages.length === 0 || !key.usages.every(isText))
            refuse(`The usages of the public key '${id}' must be a nonempty JSON array of texts!`);

        const unknown = key.usages.find(usage => !USAGES.includes(usage));

        if (unknown !== undefined)
            refuse(`The usage '${unknown}' of the public key '${id}' is unknown: it is one of `);

        if (new Set(key.usages).size !== key.usages.length)
            refuse(`The public key '${id}' names each of its usages once!`);

        if ([ ...key.usages ].sort().join() !== key.usages.join())
            refuse(`The usages of the public key '${id}' are written in their ordinal order!`);

    }

    if (key.notBefore !== undefined && key.notAfter !== undefined && key.notBefore > key.notAfter)
        refuse('Invalid public key: A public key must not expire before it becomes valid!');

    if (sha256(bytes) !== id)
        refuse(`The identification '${id}' of a public key is not its thumbprint '${sha256(bytes)}'!`);

}

/** An identity key a key statement names: as one of a party in the content of a roaming network (4.1), only what POI knows of it, and no usages. */
function readIdentityKey(key) {

    readKey(key);

    const unknown = Object.keys(key).find(property => !KEY.includes(property));

    if (unknown !== undefined)
        refuse(`The public key '${key['@id']}' must not name the property '${unknown}'!`);

    if (key.usages !== undefined)
        refuse('names no usages: they are of signing keys!');

}

/** A roaming network or its operator, as both read a mandatory identification. */
function readId(json, property, csharp, typescript) {
    if (json[property] === undefined)
        refuse(`Missing JSON property '${property}'!`);
    if (!isText(json[property]))
        refuse(by(`Invalid '${csharp}'!`, `${typescript} must be a text!`));
    if (json[property].trim().length === 0 || json[property].trim() !== json[property])
        refuse(`Invalid '${csharp}'!`);
}

function readStatement(statement) {

    if (statement['@context'] !== undefined && statement['@context'] !== STATEMENT_CONTEXT)
        refuse(`The JSON-LD context of the key statement must be '${STATEMENT_CONTEXT}'!`);

    readId(statement, 'roamingNetworkId',         'roaming network identification',          'The roaming network of a key statement');
    readId(statement, 'roamingNetworkOperatorId', 'roaming network operator identification', 'The roaming network operator of a key statement');

    const keys = statement.identityKeys ?? (statement.identityKeys === undefined ? [] : 'null');

    if (!Array.isArray(keys))
        refuse('The identityKeys of a key statement must be a JSON array!');

    if (keys.some(key => !isBare(key) || found(() => readIdentityKey(key)) !== undefined))
        refuse('Invalid key in the identityKeys of a key statement!');

    if (keys.length === 0)
        refuse('A key statement requires its identityKeys!');

    if (!isTime(statement.signedAt) || !isTime(statement.validUntil))
        refuse('The signedAt and validUntil of a key statement must be written as yyyy-MM-ddTHH:mm:ss.fffZ!');

    if (!Number.isInteger(statement.minConsensus) || statement.minConsensus < 1 || statement.minConsensus > 255)
        refuse('A key statement requires its minConsensus, a whole number from 1 to 255!');

    if (!Array.isArray(statement.signatures) || statement.signatures.length === 0)
        refuse('A key statement requires its signatures!');

    if (!statement.signatures.every(signature => isBare(signature) && given(signature.algorithm) && given(signature.keyId) && given(signature.value)))
        refuse('Every signature of a key statement requires an algorithm, a key identification and a value!');

    const unknown = Object.keys(statement).find(property => !STATEMENT.includes(property));

    if (unknown !== undefined)
        refuse(`A key statement must not name the property '${unknown}'!`);

    const besides = statement.signatures.flatMap(Object.keys).find(property => !SIGNATURE.includes(property));

    if (besides !== undefined)
        refuse(`A signature of a key statement must not name the property '${besides}'!`);

    const ids = keys.map(key => key['@id']);

    if (new Set(ids).size !== ids.length)
        refuse('Invalid key statement: An identity key of a key statement must not be given twice!');

    if ([ ...ids ].sort().join() !== ids.join())
        refuse('The identity keys of a key statement are written in the order of their @ids!');

    if (statement.validUntil < statement.signedAt)
        refuse("Invalid key statement: A key statement is not valid until before it was signed. (Parameter 'ValidUntil')");

    if (new Set(statement.signatures.map(signature => signature.keyId)).size !== statement.signatures.length)
        refuse("Invalid key statement: An identity key signs a key statement once. (Parameter 'Signatures')");

}

/** Of the certificate of the signing key of Beta: what the proof is refused for as it is read. */
function readCertificate(certificate) {

    if (certificate['@context'] !== undefined && certificate['@context'] !== CERTIFICATE_CONTEXT)
        refuse(`The JSON-LD context of a signing key certificate must be '${CERTIFICATE_CONTEXT}'!`);

    readId(certificate, 'roamingNetworkOperatorId', 'roaming network operator identification', 'The roaming network operator of a certificate');

    if (!isBare(certificate.signingKey) || found(() => readKey(certificate.signingKey)) !== undefined || Object.keys(certificate.signingKey).some(property => !KEY.includes(property)))
        refuse('A signing key certificate requires the signingKey it certifies!');

    if (!isTime(certificate.signedAt))
        refuse('The signedAt of a signing key certificate must be written as yyyy-MM-ddTHH:mm:ss.fffZ!');

    if (!given(certificate.algorithm) || !given(certificate.keyId) || !given(certificate.value))
        refuse('A signing key certificate requires the algorithm, the key identification and the value of its signature!');

    const unknown = Object.keys(certificate).find(property => !CERTIFICATE.includes(property));

    if (unknown !== undefined)
        refuse(`A certificate of a signing key must not name the property '${unknown}'!`);

}


// ---- A key statement alone, of a quorum of two (chain-statement-*)

/**
 * `control(statements, trusted, options)` is the chain control of trust.mjs, `push` takes a vector of `keyStatementChains`,
 * `signedBy(signer, context, fields)` signs, `alpha` and `beta` are the identity keys of the quorum.
 */
export function keyStatementRefusals({ control, push, signedBy, alpha, beta, alpha2, basis }) {

    const NONE    = 'None of the 1 key statements is signed by the trusted identity keys: ';
    const NO_KEY  = 'Invalid key in the identityKeys of a key statement!';
    const AT      = '2026-10-21T00:00:00.000Z';
    const SIGNED  = '2026-10-17T00:00:00.000Z';
    const inOrder = (keys) => [ ...keys ].sort((left, right) => left['@id'] < right['@id'] ? -1 : 1);

    /** The statement of both, its content changed, signed again by both: as the content is written, unless `signed` says what they signed. */
    const statementOf = (change = {}, { signed, signers = [ alpha, beta ] } = {}) => {
        const fields = { roamingNetworkId: 'rn1', roamingNetworkOperatorId: 'DE*RNO', identityKeys: inOrder([ alpha.json, beta.json ]), minConsensus: 2,
                         signedAt: SIGNED, validUntil: '2027-10-17T00:00:00.000Z', ...change };
        for (const [ property, value ] of Object.entries(fields)) if (value === undefined) delete fields[property];
        return { ...fields, signatures: signers.map(signer => signedBy(signer, CONTEXT + 'keyStatement/v3', signed ?? without(fields, '@context'))) };
    };

    const row = (taken) => (name, description, statement, { trusted = [ [ alpha.id ], [ beta.id ] ], at = AT, reason, deviates, text = (given) => given } = {}) => {

        const id = `chain-statement-${taken ? 'taken' : 'refused'}-${name}`;
        let holderOf, calculated = found(() => readStatement(statement));

        if (calculated === undefined)
            try { holderOf = control([ { ...without(statement, '@context'), identityKeys: statement.identityKeys.map(key => without(key, '@context')) } ], trusted, { minConsensus: 1, at }); }
            catch (error) { calculated = error.message; }

        if ((calculated === undefined) !== taken)
            fail(`trust ${id}: the control ${calculated === undefined ? 'takes it' : `refuses it: ${ofCS(calculated)}`}`);

        // Where the control words it otherwise than both do, e.g. a signature that does not verify, `reason` says each: one of them follows the control.
        const why     = reason === undefined ? calculated : reason[CSHARP] === reason[TYPESCRIPT] ? reason[CSHARP] : reason;
        const follows = (of) => reason[of].startsWith((typeof calculated === 'string' ? calculated : calculated[of]).replace('a signature is invalid', ''));
        if (reason !== undefined && !follows(CSHARP) && !follows(TYPESCRIPT))
            fail(`trust ${id}: the reasons "${reason[CSHARP]}" and "${reason[TYPESCRIPT]}" do not follow the one of the control, "${ofCS(calculated)}"`);

        push({ id, description, basis, expected: taken ? 'accepted' : 'refused',
               ...(taken ? {} : typeof why === 'string' ? { reason: why } : { reasons: why }), ...(deviates === undefined ? {} : deviation(deviates)),
               keyStatements: text(canonical({ keyStatements: [ statement ] })), trustedHolders: trusted, at, ...(taken ? { holderOf } : {}) });

    };

    const taken = row(true), refused = row(false);

    /** One property given in several ways, each refused. */
    const ways = (of, what, rows, build) => { for (const [ name, how, value, more ] of rows) refused(`${of}-${name}`, `${what} ${how}.`, build(value), more); };

    taken('control', 'A key statement of Alpha and Beta, a quorum of two, signed by both, against both trusted: the control of chain-statement-refused-*.', statementOf());
    taken('context', 'The same naming its JSON-LD context, which it is signed with in any case.', { '@context': STATEMENT_CONTEXT, ...statementOf() });

    ways('context', 'The JSON-LD context of a key statement', [
        [ 'of-another-version', 'of another version',  STATEMENT_CONTEXT.replace('/v3', '/v2') ],
        [ 'of-a-certificate',   'of a certificate',    CERTIFICATE_CONTEXT ],
        [ 'null',               'null',                null ],
        [ 'array',              'in an array',         [ STATEMENT_CONTEXT ] ],
    ], context => ({ '@context': context, ...statementOf() }));

    for (const [ property, name, what ] of [ [ 'roamingNetworkId', 'network', 'The roaming network of a key statement' ],
                                             [ 'roamingNetworkOperatorId', 'operator', 'The roaming network operator of a key statement' ] ]) {
        ways(name, what, [
            [ 'missing',     'missing',          undefined ],
            [ 'null',        'null',             null ],
            [ 'number',      'a number, signed so', 1 ],
            [ 'empty',       'an empty text',    '' ],
            [ 'white-space', 'a space, signed so', ' ' ],
        ], value => statementOf({ [property]: value }));
        refused(`${name}-number-signed-as-text`, `${what} the number 1, signed as the text "1".`, { ...statementOf({ [property]: '1' }), [property]: 1 });
    }

    ways('keys', 'The identity keys of a key statement', [
        [ 'missing', 'missing',                     undefined ],
        [ 'null',    'null',                        null ],
        [ 'object',  'one key without an array',    alpha.json ],
        [ 'empty',   'none in an array',            [] ],
    ], identityKeys => statementOf({ identityKeys }));

    /** The second signature, the one of Beta, changed. */
    const signatureOf = (change, statement = statementOf()) => ({ ...statement, signatures: [ statement.signatures[0], change(statement.signatures[1]) ] });

    const withBeta = (change) => ({ identityKeys: inOrder([ alpha.json, beta.json ]).map(key => key['@id'] === beta.id ? change(key) : key) });
    const ofBeta   = (change) => statementOf(withBeta(key => ({ ...key, ...change })));

    ways('key', 'An identity key of a key statement', [
        [ 'null',                 'null',                                                     () => null ],
        [ 'text',                 'given by its @id alone',                                   key => key['@id'] ],
        [ 'without-id',           'without its @id',                                          key => without(key, '@id') ],
        [ 'without-key',          'without its key',                                          key => without(key, 'key') ],
        [ 'id-of-another',        'under the @id of another key',                             key => ({ ...key, '@id': alpha2.id }) ],
        [ 'id-upper-case',        'under its @id in upper case',                              key => ({ ...key, '@id': key['@id'].toUpperCase() }) ],
        [ 'key-not-base64',       'its key with a space at the end of its Base64',            key => ({ ...key, key: `${key.key} ` }) ],
        [ 'context-of-another',   'of the JSON-LD context of a key statement',                key => ({ '@context': STATEMENT_CONTEXT, ...key }) ],
        [ 'holder-empty',         'of a holder of an empty name',                             key => ({ ...key, holder: '' }) ],
        [ 'holder-space',         'of a holder with a space at its end',                      key => ({ ...key, holder: 'Beta ' }) ],
        [ 'holder-null',          'of the holder null',                                       key => ({ ...key, holder: null }) ],
        [ 'not-after-date',       'valid until a date without a time',                        key => ({ ...key, notAfter: '2027-10-17' }) ],
        [ 'ends-before-it-begins', 'ending before it begins',                                 key => ({ ...key, notBefore: '2026-01-02T00:00:00.000Z', notAfter: '2026-01-01T00:00:00.000Z' }) ],
        [ 'usage-unknown',        'of a usage POI does not know',                             key => ({ ...key, usages: [ 'everything' ] }) ],
    ], change => statementOf(withBeta(change)));

    refused('key-twice',         'A key statement giving the identity key of Beta twice.',                                       statementOf({ identityKeys: inOrder([ alpha.json, beta.json, beta.json ]) }));
    refused('keys-out-of-order', 'The identity keys of a key statement not in the order of their @ids, signed so.',             statementOf({ identityKeys: inOrder([ alpha.json, beta.json ]).reverse() }));
    refused('keys-out-of-order-signed-in-order', 'The identity keys of a key statement not in the order of their @ids, what is signed naming them in their order: what is given is not what is signed.',
            { ...statementOf(), identityKeys: inOrder([ alpha.json, beta.json ]).reverse() });

    // What the statement or a key of it names besides is part of what is signed (8.6), whoever reads it.
    const coloured = (statement) => ({ ...statement, identityKeys: withBeta(key => ({ ...key, colour: 'blue' })).identityKeys });

    refused('property-unknown',            'A key statement naming a property POI does not know, signed with it.', statementOf({ colour: 'blue' }));
    refused('property-unknown-not-signed', 'A key statement naming a property POI does not know, signed without it: what is given is not what is signed.', { ...statementOf(), colour: 'blue' });
    refused('key-property-unknown-not-signed', 'An identity key of a key statement naming a property POI does not know, signed without it.', coloured(statementOf()));

    // What 8.6 did not say, decided on 2027-01-01: read as strictly as the content of a roaming network.
    refused('key-property-unknown',        'An identity key of a key statement naming a property POI does not know, signed with it.', ofBeta({ colour: 'blue' }));
    refused('key-of-usages',               'An identity key of a key statement naming what it signs, which a signing key alone does.', ofBeta({ usages: [ 'party' ] }), { deviates: 'key-statement-strict' });
    refused('signature-property-unknown',  'A signature of a key statement naming a property POI does not know, which no signature covers.', signatureOf(signature => ({ ...signature, colour: 'blue' })),
            { deviates: 'key-statement-strict' });
    refused('network-spaces',              'The roaming network of a key statement with a space at both ends, signed without them.', { ...statementOf(), roamingNetworkId: ' rn1 ' }, { deviates: 'key-statement-strict' });
    refused('operator-spaces',             'The roaming network operator of a key statement with a space at both ends, signed without them.', { ...statementOf(), roamingNetworkOperatorId: ' DE*RNO ' }, { deviates: 'key-statement-strict' });

    ways('quorum', 'The minConsensus of a key statement', [
        [ 'missing', 'missing',          undefined ],
        [ 'null',    'null',             null ],
        [ 'text',    'a text',           '2' ],
        [ 'zero',    'zero',             0 ],
        [ 'negative', 'negative',        -1 ],
        [ '256',     '256, one more than 255', 256 ],
        [ 'places',  'two with a decimal place, 2.0', { [RAW]: '2.0' } ],
        [ 'above-64-bits', 'beyond 64 bits',   { [RAW]: '18446744073709551618' }, { reason: by('Invalid key statement: ', 'A key statement requires its minConsensus, a whole number from 1 to 255!') } ],
        [ 'half',    'one and a half',   { [RAW]: '1.5' } ],
    ], minConsensus => statementOf({ minConsensus }));

    for (const [ property, name, what ] of [ [ 'signedAt', 'signed-at', 'The signedAt of a key statement' ], [ 'validUntil', 'valid-until', 'The validUntil of a key statement' ] ])
        ways(name, what, [
            [ 'missing',      'missing',                     undefined ],
            [ 'null',         'null',                        null ],
            [ 'number',       'a number',                    1792195200000 ],
            [ 'offset',       'with an offset',              property === 'signedAt' ? '2026-10-17T02:00:00.000+02:00' : '2027-10-17T02:00:00.000+02:00' ],
            [ 'seconds',      'without its milliseconds',    property === 'signedAt' ? '2026-10-17T00:00:00Z'          : '2027-10-17T00:00:00Z' ],
            [ 'no-such-day',  'on the 30th of February',     property === 'signedAt' ? '2026-02-30T00:00:00.000Z'      : '2027-02-30T00:00:00.000Z' ],
        ], value => statementOf({ [property]: value }));

    refused('ends-before-it-was-signed', 'A key statement valid until a millisecond before it was signed.', statementOf({ validUntil: '2026-10-16T23:59:59.999Z' }));
    taken  ('ends-when-it-was-signed',   'A key statement valid at the moment it was signed alone, checked then.', statementOf({ validUntil: SIGNED }), { at: SIGNED });
    taken  ('last-moment',               'A key statement checked at its validUntil.', statementOf({ validUntil: AT }));
    refused('after-its-end',             'A key statement checked a millisecond after its validUntil.', statementOf({ validUntil: '2026-10-20T23:59:59.999Z' }));
    taken  ('first-moment',              'A key statement checked at its signedAt.', statementOf({ signedAt: AT }));
    refused('before-it-was-signed',      'A key statement checked a millisecond before its signedAt.', statementOf({ signedAt: '2026-10-21T00:00:00.001Z' }));

    ways('signatures', 'The signatures of a key statement', [
        [ 'missing', 'missing',                          () => undefined ],
        [ 'null',    'null',                             () => null ],
        [ 'object',  'one of them without an array',     signatures => signatures[0] ],
        [ 'empty',   'none in an array',                 () => [] ],
    ], change => { const statement = statementOf(), signatures = change(statement.signatures); return signatures === undefined ? without(statement, 'signatures') : { ...statement, signatures }; });

    ways('signature', 'A signature of a key statement', [
        [ 'null',               'null',                           () => null ],
        [ 'text',               'given by its value alone',       signature => signature.value ],
        ...[ [ 'algorithm', 'algorithm' ], [ 'keyId', 'key-id' ], [ 'value', 'value' ] ].flatMap(([ property, name ]) => [
            [ `${name}-missing`, `without its ${property}`,       signature => without(signature, property) ],
            [ `${name}-null`,    `of the ${property} null`,       signature => ({ ...signature, [property]: null }) ],
            [ `${name}-empty`,   `of an empty ${property}`,       signature => ({ ...signature, [property]: '' }) ] ]),
    ], signatureOf);

    refused('signed-twice-by-one-key', 'A key statement carrying the signature of Beta twice.', (() => { const statement = statementOf(); return { ...statement, signatures: [ ...statement.signatures, statement.signatures[1] ] }; })());

    // What verifies none of them (8.6, section 3): each implementation words a signature that does not verify its own way.
    const INVALID = by(`${NONE}The signature is invalid!`, `${NONE}The signature is invalid!`);
    const UNKNOWN = by(`${NONE}Unknown or noncanonical signature algorithm`, `${NONE}Unknown or noncanonical signature algorithm`);
    const BASE64  = `${NONE}The signature value must be nonempty canonical standard Base64!`;

    refused('algorithm-unknown',    'A signature of a key statement in an algorithm POI does not know.',            statementOf({}, { signers: [ alpha, { ...beta, algorithm: 'Ed25519ph' } ] }), { reason: UNKNOWN });
    refused('algorithm-lower-case', 'A signature of a key statement in `ed25519`, which is no COSE name.',          statementOf({}, { signers: [ alpha, { ...beta, algorithm: 'ed25519' } ] }), { reason: UNKNOWN });
    refused('algorithm-white-space', 'A signature of a key statement in an algorithm named by a space.',           statementOf({}, { signers: [ alpha, { ...beta, algorithm: ' ' } ] }), { reason: by('A key statement requires an algorithm, a key identification and a value of every signature.', UNKNOWN[TYPESCRIPT]) });
    refused('signature-key-id-white-space',   'A signature of a key statement by a key named by a space, which counts for nothing at most.', signatureOf(signature => ({ ...signature, keyId: ' ' })),
            { reason: by('A key statement requires an algorithm, a key identification and a value of every signature.', `${NONE}The key statement is signed by trusted identity keys of 1 holder, not of 2!`) });
    refused('signature-key-id-upper-case',    'A signature of a key statement by the key of Beta, its @id in upper case, which is none of its keys.', signatureOf(signature => ({ ...signature, keyId: signature.keyId.toUpperCase() })));
    refused('value-without-padding', 'The value of a signature of a key statement without the padding of its Base64.', signatureOf(signature => ({ ...signature, value: signature.value.replace(/=+$/u, '') })), { reason: by(`${NONE}The input is not a valid Base-64 string`, BASE64) });
    refused('value-space',          'The value of a signature of a key statement with a space at the end of its Base64.', signatureOf(signature => ({ ...signature, value: `${signature.value} ` })), { reason: by(`${NONE}The value must contain nonempty canonical standard Base64.`, BASE64) });
    refused('value-short',          'The value of a signature of a key statement one byte short.',                 signatureOf(signature => ({ ...signature, value: Buffer.from(signature.value, 'base64').subarray(0, 63).toString('base64') })), { reason: by(`${NONE}The signature is invalid`, `${NONE}The signature is invalid`) });
    refused('value-of-another',     'The signature of Beta the one of Alpha.',                                     (() => { const statement = statementOf(); return signatureOf(signature => ({ ...signature, value: statement.signatures[0].value }), statement); })(), { reason: INVALID });

    const signedOtherwise = (context, fields = without(statementOf(), 'signatures')) => signatureOf(signature => ({ ...signature, value: signedBy(beta, context, fields).value }));

    refused('signed-with-another-context', 'Beta signed the key statement with the JSON-LD context of the version before.', signedOtherwise(CONTEXT + 'keyStatement/v2'), { reason: INVALID });
    refused('signed-for-another-quorum',   'Beta signed a key statement of a quorum of one, Alpha this one of two.', signedOtherwise(CONTEXT + 'keyStatement/v3', { ...without(statementOf(), 'signatures'), minConsensus: 1 }), { reason: INVALID });
    refused('signed-until-another-time',   'Beta signed the key statement for a day, Alpha this one for a year.', signedOtherwise(CONTEXT + 'keyStatement/v3', { ...without(statementOf(), 'signatures'), validUntil: '2026-10-18T00:00:00.000Z' }), { reason: INVALID });

    // The identity key of a signature, valid when the statement was signed (4.1, 8.6).
    refused('key-ended',      'The identity key of Beta ended a millisecond before the key statement was signed.',   ofBeta({ notAfter:  '2026-10-16T23:59:59.999Z' }));
    refused('key-begins',     'The identity key of Beta begins a millisecond after the key statement was signed.',   ofBeta({ notBefore: '2026-10-17T00:00:00.001Z' }));
    taken  ('key-ends-then',  'The identity key of Beta ends when the key statement was signed.',                    ofBeta({ notAfter:  SIGNED }));
    taken  ('key-begins-then', 'The identity key of Beta begins when the key statement was signed.',                 ofBeta({ notBefore: SIGNED }));

    // Who signed it, as the verifier knows them.
    refused('by-one-of-two',  'A key statement of a quorum of two signed by Alpha alone.',                            statementOf({}, { signers: [ alpha ] }));
    refused('quorum-above-its-holders', 'A key statement of two holders and a quorum of three, signed by both.',      statementOf({ minConsensus: 3 }));
    taken  ('key-with-context', 'An identity key of a key statement naming its own JSON-LD context, which is no part of what is signed.',
            { ...statementOf(), identityKeys: withBeta(key => ({ '@context': KEY_CONTEXT, ...key })).identityKeys });

    const unnamed = without(alpha.json, 'holder');

    taken  ('without-holders', 'A key statement of one identity key naming no holder, of a quorum of one, as one of an operator alone.',
            statementOf({ identityKeys: [ unnamed ], minConsensus: 1 }, { signers: [ alpha ] }), { trusted: [ [ alpha.id ] ] });
    refused('two-without-holders', 'Two identity keys naming no holder, which are of one then, trusted as of two.',
            statementOf({ identityKeys: inOrder([ unnamed, without(beta.json, 'holder') ]) }));


}


// ---- What the operator of a proof gives (trust-operator-*, trust-certificate-*)

/**
 * `vector` takes a station proof of trust.mjs, `proofOf(operator)` makes one of an operator, attested by both holders; `operator()` is the
 * operator of the control, `certificateOf(change, signed)` the certificate of the signing key of Beta, changed, and `attested(n)` the reason of too few holders.
 */
export function operatorRefusals({ vector, proofOf, operator, certificateOf, attested, alpha, beta, alpha2, another, basis }) {

    const refused = (name, description, changed, reason, { deviates } = {}) =>
        vector(name, 'refused', description, basis, { proof: proofOf(changed), ...(typeof reason === 'object' ? { reasons: reason } : { reason }), ...(deviates === undefined ? {} : deviation(deviates)) });

    const none = 'The proof gives no key statement of the roaming network operator!';

    refused('operator-missing',       'A proof of a roaming network without its operator.',                         undefined,                                     by(none, 'The proof gives no roaming network operator!'));
    refused('operator-null',          'A proof of a roaming network whose operator is null.',                       null,                                          by(none, 'The proof gives no roaming network operator!'));
    refused('statement-missing',      'The operator of the proof gives no key statement.',                          without(operator(), 'keyStatement'),           none);
    refused('statement-null',         'The operator of the proof gives null for its key statement.',                { ...operator(), keyStatement: null },         by(none, 'A key statement must be a JSON object!'));
    refused('statement-array',        'The operator of the proof gives its key statement in an array.',             { ...operator(), keyStatement: [ operator().keyStatement ] }, by(none, 'A key statement must be a JSON object!'));

    refused('statement-network',      'The key statement of the operator of the proof names another roaming network, signed so.',
            operator({ networkId: 'rn2' }), "The key statement is one of the roaming network 'rn2'!");

    // The identity keys of the operator as they are read (4.1): in the words of both, which a key statement does not tell.
    const withKeys = (change) => ({ ...operator(), identityKeys: change(operator().identityKeys) });
    const keys     = (name, how, change) => {
        const changed = withKeys(identityKeys => identityKeys.map(key => key['@id'] === beta.id ? change(key) : key));
        const reason  = found(() => changed.identityKeys.forEach(readKey));
        if (reason === undefined) fail(`trust-identity-key-${name}: the control takes it`);
        refused(`identity-key-${name}`, `An identity key of the operator of the proof ${how}, its key statement as it must be.`, changed, reason);
    };

    refused('identity-keys-null',     'The operator of the proof gives null for its identity keys.',                withKeys(() => null),                          'must be a JSON array!');
    refused('identity-keys-object',   'The operator of the proof gives an identity key without an array around it.', withKeys(identityKeys => identityKeys[0]),    'must be a JSON array!');

    keys('without-id',         'without its @id',                              key => without(key, '@id'));
    keys('without-key',        'without its key',                              key => without(key, 'key'));
    keys('id-number',          'whose @id is a number',                        key => ({ ...key, '@id': 1 }));
    keys('key-number',         'whose key is a number',                        key => ({ ...key, key: 1 }));
    keys('id-of-another',      'under the @id of another key',                 key => ({ ...key, '@id': alpha2.id }));
    keys('key-space',          'with a space at the end of its Base64',        key => ({ ...key, key: `${key.key} ` }));
    keys('context-of-another', 'of the JSON-LD context of a key statement',    key => ({ '@context': STATEMENT_CONTEXT, ...key }));
    keys('not-before-date',    'valid from a date without a time',             key => ({ ...key, notBefore: '2026-01-01' }));
    keys('not-after-offset',   'valid until a time with an offset',            key => ({ ...key, notAfter: '2027-10-17T02:00:00.000+02:00' }));
    keys('holder-number',      'of a holder given as a number',                key => ({ ...key, holder: 1 }));
    keys('holder-empty',       'of a holder of an empty name',                 key => ({ ...key, holder: '' }));
    keys('holder-space',       'of a holder with a space at its beginning',    key => ({ ...key, holder: ' Beta' }));
    keys('usages-empty',       'of no usage in an array',                      key => ({ ...key, usages: [] }));
    keys('usages-text',        'of a usage without an array around it',        key => ({ ...key, usages: 'party' }));
    keys('usages-number',      'of a number among its usages',                 key => ({ ...key, usages: [ 'party', 1 ] }));
    keys('usages-unknown',     'of a usage POI does not know',                 key => ({ ...key, usages: [ 'everything' ] }));
    keys('usages-twice',       'of a usage given twice',                       key => ({ ...key, usages: [ 'party', 'party' ] }));
    keys('usages-order',       'of usages out of their ordinal order',         key => ({ ...key, usages: [ 'tariffs', 'party' ] }));
    keys('ends-before-it-begins', 'ending a millisecond before it begins',     key => ({ ...key, notBefore: '2026-01-01T00:00:00.001Z', notAfter: '2026-01-01T00:00:00.000Z' }));

    refused('identity-key-twice',     'The operator of the proof gives the identity key of Beta twice.', withKeys(identityKeys => [ ...identityKeys, identityKeys.find(key => key['@id'] === beta.id) ]),
            'A key of the identity keys of the roaming network operator must not be given twice!');
    refused('identity-key-property-unknown', 'An identity key of the operator of the proof names a property POI does not know.', withKeys(identityKeys => identityKeys.map(key => key['@id'] === beta.id ? { ...key, colour: 'blue' } : key)),
            `The public key '${beta.id}' must not name the property 'colour'!`);

    // It names no signing keys of its own (4.1), whatever it gives: its certificates do. Decided for a proof on 2027-01-01, in the words both refuse a version with.
    const CERTIFIED   = 'The signing keys of a roaming network operator are those of its signingKeyCertificates!';
    const signingKeys = (name, how, given, deviates, reason = CERTIFIED) =>
        refused(`operator-signing-keys${name}`, `The operator of the proof names \`signingKeys\`: ${how}.`, { ...operator(), signingKeys: given }, reason, { deviates: `proof-operator-signing-keys-${deviates}` });
    const ofBetaItself = certificateOf().signingKey;

    signingKeys('',                  'the signing key of Beta, which is certified as well', [ ofBetaItself ], 'both');
    signingKeys('-empty',            'none in an array',                                    [],               'both');
    signingKeys('-null',             'null',                                                null,             'typescript', by('The signing key must be a JSON array!', CERTIFIED));
    signingKeys('-property-unknown', 'one naming a property POI does not know',             [ { ...ofBetaItself, colour: 'blue' } ], 'typescript', by('Invalid signing key', CERTIFIED));

    // The certificate of the signing key of Beta, as it is read and as it counts (8.6).
    const withCertificates = (change) => { const one = operator(); return { ...one, signingKeyCertificates: change(one.signingKeyCertificates) }; };
    const ofBeta           = (certificate) => withCertificates(([ first ]) => [ first, certificate ]);

    refused('certificates-missing',   'The operator of the proof gives no certificates of its signing keys.',        without(operator(), 'signingKeyCertificates'), attested(0));
    refused('certificates-null',      'The operator of the proof gives null for its certificates.',                  withCertificates(() => null),                   attested(0));
    refused('certificates-object',    'The operator of the proof gives a certificate without an array around it.',   withCertificates(([ first ]) => first),         attested(0));
    refused('certificate-null',       'The operator of the proof gives null among its certificates.',                ofBeta(null), by('A certificate of a signing key of the roaming network operator must be a JSON object!', 'A certificate of a signing key must be a JSON object!'));
    refused('certificate-text',       'The operator of the proof gives a text among its certificates.',              ofBeta('a certificate'), by('A certificate of a signing key of the roaming network operator must be a JSON object!', 'A certificate of a signing key must be a JSON object!'));

    /** A certificate that can not be read: the proof is refused for it, whoever else attested. */
    const unread = (name, how, certificate, more) => {
        const reason = found(() => readCertificate(certificate));
        if (reason === undefined) fail(`trust-certificate-${name}: the control takes it`);
        refused(`certificate-${name}`, `The certificate of the signing key of Beta ${how}.`, ofBeta(certificate), more?.reason ?? reason, more);
    };

    const control = certificateOf();

    unread('context-of-the-version-before', 'of the JSON-LD context of the version before', { '@context': CERTIFICATE_CONTEXT.replace('/v2', '/v1'), ...control });
    unread('context-null',         'of the JSON-LD context null',                certificateOf({ '@context': null }));
    unread('operator-missing',     'names no roaming network operator',          certificateOf({ roamingNetworkOperatorId: undefined }));
    unread('operator-null',        'names the roaming network operator null',    certificateOf({ roamingNetworkOperatorId: null }));
    unread('operator-empty',       'names a roaming network operator of an empty identification', certificateOf({ roamingNetworkOperatorId: '' }), { reason: by("Invalid 'roaming network operator identification'!", 'Valid attestations of trusted keys of 1 holder') });
    unread('signing-key-missing',  'certifies no signing key',                   certificateOf({ signingKey: undefined }));
    unread('signing-key-null',     'certifies null',                             certificateOf({ signingKey: null }));
    unread('signing-key-id',       'names the signing key by its @id alone',     certificateOf({ signingKey: control.signingKey['@id'] }));
    unread('signing-key-array',    'certifies the signing key in an array',      certificateOf({ signingKey: [ control.signingKey ] }));
    unread('signing-key-id-of-another', 'certifies the signing key under the @id of another key', certificateOf({ signingKey: { ...control.signingKey, '@id': alpha2.id } }));
    unread('signing-key-usage-unknown', 'certifies the signing key for a usage POI does not know', certificateOf({ signingKey: { ...control.signingKey, usages: [ 'everything' ] } }));
    unread('signed-at-missing',    'does not say when it was signed',            certificateOf({ signedAt: undefined }));
    unread('signed-at-null',       'was signed at null',                         certificateOf({ signedAt: null }));
    unread('signed-at-offset',     'was signed at a time with an offset',        certificateOf({ signedAt: '2026-10-17T02:00:00.000+02:00' }));
    unread('signed-at-seconds',    'was signed at a time without milliseconds',  certificateOf({ signedAt: '2026-10-17T00:00:00Z' }));
    for (const [ property, name ] of [ [ 'algorithm', 'algorithm' ], [ 'keyId', 'key-id' ], [ 'value', 'value' ] ]) {
        unread(`${name}-missing`,  `gives no ${property}`,                       without(control, property));
        unread(`${name}-empty`,    `gives an empty ${property}`,                 { ...control, [property]: '' });
        unread(`${name}-null`,     `gives null for its ${property}`,             { ...control, [property]: null });
    }
    unread('property-unknown',     'names a property POI does not know, signed with it', certificateOf({ colour: 'blue' }));
    unread('property-unknown-not-signed', 'names a property POI does not know, signed without it: what is given is not what is signed', { ...control, colour: 'blue' });

    // Read as strictly as a key statement, decided on 2027-01-01: the whole proof is refused, also where enough others attest.
    const STRICT = 'certificate-strict-typescript', COLOURED = { ...control.signingKey, colour: 'blue' };
    unread('signing-key-property-unknown', 'certifies a key naming a property POI does not know, signed with it', certificateOf({ signingKey: COLOURED }), { deviates: STRICT });
    unread('signing-key-property-unknown-not-signed', 'certifies a key naming a property POI does not know, signed without it', { ...control, signingKey: COLOURED },
           { reason: by('A signing key certificate requires the signingKey it certifies!', 'Valid attestations of trusted keys of 1 holder') });
    unread('operator-spaces',      'names the roaming network operator with a space at both ends, signed without them', { ...control, roamingNetworkOperatorId: ' DE*RNO ' }, { deviates: 'certificate-strict-both' });

    const besides = (certificate) => withCertificates(all => [ ...all, certificate ]), third = certificateOf({ signingKey: another.json });
    vector('certificate-besides', 'accepted', 'The operator of the proof gives a third certificate, of another signing key of Beta, which attested nothing: the control of the one below.', basis, { proof: proofOf(besides(third)) });
    refused('certificate-besides-signing-key-property-unknown', 'The third certificate certifies a key naming a property POI does not know, signed without it: the proof is refused for it, though Alpha and Beta attest it with the two others.',
            besides({ ...third, signingKey: { ...third.signingKey, colour: 'blue' } }), 'A signing key certificate requires the signingKey it certifies!', { deviates: STRICT });

    /** A certificate that is read but does not hold counts for nothing: Alpha alone attests. */
    const counted = (name, how, certificate, more) => {
        const reason = found(() => readCertificate(certificate));
        if (reason !== undefined) fail(`trust-certificate-${name}: the control refuses it as it is read: ${ofCS(reason)}`);
        refused(`certificate-${name}`, `The certificate of the signing key of Beta ${how}: it counts for nothing.`, ofBeta(certificate), attested(1), more);
    };

    counted('algorithm-unknown',     'is signed in an algorithm POI does not know', certificateOf({}, { ...beta, algorithm: 'Ed25519ph' }));
    counted('algorithm-of-another-key', 'is signed in ES256 as it says, with an Ed25519 key', certificateOf({}, { ...beta, algorithm: 'ES256' }));
    counted('value-space',           'gives its signature with a space at the end of its Base64', { ...control, value: `${control.value} ` });
    counted('value-of-another',      'gives the signature of the one of Alpha',     { ...control, value: operator().signingKeyCertificates[0].value });
    counted('signed-for-another-usage', 'certifies the usage `tariffs` besides, its signature the one without it', { ...control, signingKey: { ...control.signingKey, usages: [ 'party', 'tariffs' ] } });
    counted('by-a-key-not-given',    'is signed by an identity key neither the key statement nor the operator names', certificateOf({}, alpha2));

    // The identity key certifying it, valid when it did (4.1, 8.6).
    const endingAt = (notAfter, signedAt) => {
        const identity = { ...beta, json: { ...beta.json, notAfter } };
        return operator({ identity, certificate: certificateOf({ signedAt }) });
    };

    refused('certificate-by-a-key-ended', 'The identity key of Beta ended a millisecond before it certified the signing key of Beta, after it signed the key statement: the certificate counts for nothing.',
            endingAt('2026-10-17T11:59:59.999Z', '2026-10-17T12:00:00.000Z'), attested(1));
    vector('certificate-by-a-key-ending-then', 'accepted', 'The identity key of Beta ended when it certified the signing key of Beta: the certificate counts, also once that key ended.', basis,
           { proof: proofOf(endingAt('2026-10-17T12:00:00.000Z', '2026-10-17T12:00:00.000Z')) });

}
