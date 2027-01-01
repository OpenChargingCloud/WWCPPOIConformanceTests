/*
 * Copyright (c) 2014-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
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

// Session price evidence and session price agreements (SPECIFICATION.md 14.4 and 14.5): what evidence is refused for as it is
// read, and what each of its verdicts - signatures, agreement, applicability, publication - fails for. The documents
// (chargy/POIPrices/session-price-evidences.json) are session-with-price.chargy of POIPrices made again, one change each, signed
// with the public seeds of ChargyWebApp: 161 of the CPO, 42 and 44 of the roaming network operator, 151 of the witness; and 187
// to 189, further signing keys of the CPO. An agreement that does not hold is not refused but judged, so a vector names what the
// diagnostics of both say of it (`diagnosis`). What each evidence gives is calculated here a second time.

import { CONTEXT, CONTEXTS, CSHARP, SPEC, TYPESCRIPT, deviation, without } from '../lib/config.mjs';
import { coseKeyOf, ed25519, sha256, utf8, verifiesWith } from '../lib/crypto.mjs';
import { RAW, canonical, copyOf, hashOf, mth } from '../lib/encoding.mjs';
import { quoted } from '../lib/io.mjs';
import { checkpointAsSigned, checkpointIdOf, roleSignatureInput } from '../lib/poi.mjs';

const FILE              = 'POIPrices/session-price-evidences.json';
const BASE              = CONTEXT.replace('roamingNetwork/', '');
const EVIDENCE_CONTEXT  = `${BASE}sessionPriceEvidence/v1`;
const AGREEMENT_CONTEXT = `${BASE}sessionPriceAgreement/v1`;
const PROOF_CONTEXT     = `${CONTEXT}priceStatementProof/v1`;

const time     = (text) => Date.parse(text);
const later    = (text, ms) => new Date(time(text) + ms).toISOString();
const raw      = (text) => ({ [RAW]: text });
const changed  = (value, change) => { const copy = copyOf(value); return change(copy) ?? copy; };
const ed       = (byte) => ed25519(Buffer.alloc(32, byte).toString('hex'));
const by       = (csharp, typescript) => ({ [CSHARP]: csharp, [TYPESCRIPT]: typescript });
const csharp   = (reason) => typeof reason === 'string' ? reason : reason[CSHARP];
const digestOf = (statement) => sha256(utf8(canonical({ '@context': CONTEXTS.priceStatement, ...without(statement, 'value') })));
const leafOf   = (statement) => Buffer.from(digestOf(statement), 'hex');
const rootOf   = (statements) => mth(hashOf('sha256'), statements.map(leafOf)).toString('hex');

/** A key of the CPO of a seed. */
function cpoKey(byte, more = {}) {
    const key = ed(byte), cose = coseKeyOf(key.publicKey);
    return { sign: key.sign, json: { '@id': sha256(Buffer.from(cose, 'base64')), key: cose, usages: [ 'priceStatements' ], notBefore: '2026-01-01T00:00:00.000Z', notAfter: '2030-01-01T00:00:00.000Z', ...more } };
}

/** The further signing keys of the CPO its station proof gives: one that may not sign prices, one ending 30 s after the start, one beginning 1 ms after it. */
const furtherKeys = (start) => [ cpoKey(187, { usages: [ 'infrastructure' ] }), cpoKey(188, { notAfter: later(start, 30_000) }), cpoKey(189, { notBefore: later(start, 1) }) ];


// ---- The scenario: the evidence of a session, whose station proof gives the further keys, and what signs it again

function scenario(evidence, start) {

    const CPO                      = cpoKey(161);
    const [ usage, ending, begun ] = furtherKeys(start);
    const [ statement ]            = evidence.priceStatements;
    const agreement                = evidence.agreement;
    const operator                 = evidence.checkpoints[0].operator;
    const published                = evidence.checkpoints[0].checkpoint;

    const signed    = (content, key = CPO) => ({ ...content, value: key.sign(canonical(content)) });
    const agree     = (more = {}, key = CPO) => signed({ ...without(agreement, 'value'), keyId: key.json['@id'], ...more }, key);
    const price     = (more = {}, key = CPO) => signed({ ...without(statement, 'value'), keyId: key.json['@id'], ...more }, key);
    const agreeOn   = (one, more = {}) => agree({ priceStatementDigest: digestOf(one), ...more });
    if (canonical(agree()) !== canonical(agreement) || canonical(price()) !== canonical(statement))
        throw new Error('session-prices: the agreement and the price statement signed again are not those of the evidence');

    /** A checkpoint of the network naming the price statements given, signed by its operator and the witness. */
    const checkpoint = (sequence, statements, more = {}, seeds = [ 42, 44, 151 ]) => {
        const at    = more.createdAt ?? published.createdAt;
        const body  = { ...without(published, '@id', 'signatures', 'priceStatements'), sequence, revision: sequence,
                        ...(sequence === 0 ? {} : { commitId: sha256(utf8(`session-prices, commit ${sequence}`)), commits: { '@merkleRoot': sha256(utf8(`session-prices, commits up to ${sequence}`)), '@size': sequence + 1 } }),
                        ...(statements.length === 0 ? {} : { priceStatements: { '@merkleRoot': rootOf(statements), '@size': statements.length } }), ...more, createdAt: at };
        const named = { '@id': checkpointIdOf(body, 'sha256'), ...body };
        return { ...named, signatures: published.signatures.map((given, index) => {
            const signature = { ...without(given, 'value'), signedAt: at };
            return { ...signature, value: ed([ 42, 44, 151 ][index]).sign(roleSignatureInput(CONTEXTS.checkpointSignature, signature, 'checkpoint', checkpointAsSigned(named))) };
        }).filter((_, index) => seeds.includes([ 42, 44, 151 ][index])) };
    };
    if (canonical(checkpoint(0, [ statement ])) !== canonical(published))
        throw new Error('session-prices: the checkpoint signed again is not the one of the evidence');

    const entry     = (one) => ({ checkpoint: one, operator });
    /** The proof of one of the price statements of a checkpoint, of two at most. */
    const proof     = (one, statements, index = 0) => ({ '@context': PROOF_CONTEXT, checkpointId: one['@id'], priceStatement: statements[index], '@index': index, '@size': statements.length,
                                                         '@auditPath': statements.length === 1 ? [] : [ rootOf([ statements[1 - index] ]) ] });

    const bare      = without(evidence, 'priceStatementProofs', 'checkpoints');
    return { evidence, bare, statement, agreement, operator, published, start, usage, ending, begun, CPO, signed, agree, agreeOn, price, checkpoint, entry, proof };

}


// ---- The rows: what evidence is refused for as it is read (14.5)

const NAMES    = 'Session price evidence names its EVSEId, the proof of the priced station and the price statements!';
const ARRAYS   = 'The publication receipts and the witness recommendations must be JSON arrays!';
const ENTRY    = 'A checkpoint entry gives the checkpoint and the operator that signed it!';
const EVIDENCE = 'Unsupported session price evidence';

const parseRows = ({ evidence }) => [
    [ 'evidence-array',              'is an array of its one evidence',                              one => [ one ],                                            [ '' ],                      'Session price evidence must be a JSON object!' ],
    [ 'unknown-property',            'names a property price evidence does not have',                one => { one.note = 'x'; },                                [ '/note' ],                 "Session price evidence must not name the property 'note'!" ],
    [ 'without-context',             'has no @context',                                              one => without(one, '@context'),                           [ '/@context' ],             EVIDENCE ],
    [ 'other-context',               'has the @context of its agreement',                            one => { one['@context'] = AGREEMENT_CONTEXT; },           [ '/@context' ],             EVIDENCE ],
    [ 'without-evse-id',             'does not name its EVSE',                                       one => without(one, 'EVSEId'),                             [ '/EVSEId' ],               by(NAMES, "The property 'EVSEId' must be a text!") ],
    [ 'evse-id-number',              'names a number for its EVSE',                                  one => { one.EVSEId = 1; },                                [ '/EVSEId' ],               by(NAMES, "The property 'EVSEId' must be a text!") ],
    [ 'without-station-proof',       'has no proof of its charging station',                         one => without(one, 'chargingStationProof'),               [ '/chargingStationProof' ], by(NAMES, 'The priced station proof must be a JSON object!') ],
    [ 'station-proof-array',         'gives the proof of its charging station in an array',          one => { one.chargingStationProof = [ one.chargingStationProof ]; }, [ '/chargingStationProof' ], by(NAMES, 'The priced station proof must be a JSON object!') ],
    [ 'without-price-statements',    'has no price statements, not even an empty array',             one => without(one, 'priceStatements'),                    [ '/priceStatements' ],      by(NAMES, 'Price statements must be a JSON array!') ],
    [ 'price-statements-object',     'gives its one price statement without an array',               one => { [ one.priceStatements ] = one.priceStatements; }, [ '/priceStatements' ],      by(NAMES, 'Price statements must be a JSON array!') ],
    [ 'price-proofs-object',         'gives its one price inclusion proof without an array',         one => { [ one.priceStatementProofs ] = one.priceStatementProofs; }, [ '/priceStatementProofs' ], by('The price inclusion proofs must be a JSON array!', 'Price inclusion proofs must be a JSON array!') ],
    [ 'price-proofs-null',           'gives null for its price inclusion proofs',                    one => { one.priceStatementProofs = null; },               [ '/priceStatementProofs' ], by('The price inclusion proofs must be a JSON array!', 'Price inclusion proofs must be a JSON array!') ],
    [ 'receipts-object',             'gives an object for its publication receipts',                 one => { one.publicationReceipts = {}; },                  [ '/publicationReceipts' ],  by(ARRAYS, 'Publication receipts must be a JSON array!') ],
    [ 'receipts-null',               'gives null for its publication receipts',                      one => { one.publicationReceipts = null; },                [ '/publicationReceipts' ],  by(ARRAYS, 'Publication receipts must be a JSON array!') ],
    [ 'witness-candidates-text',     'gives a text for its witness candidates',                      one => { one.witnessCandidates = 'WITNESS-1'; },           [ '/witnessCandidates' ],    by(ARRAYS, 'Untrusted witness recommendations must be a JSON array!') ],
    [ '33-witness-candidates',       'gives 33 witness candidates, one more than it may',            one => { one.witnessCandidates = Array(33).fill({}); },    [ '/witnessCandidates' ],    'Too many publication receipts or recommendations' ],
    [ 'checkpoints-object',          'gives its one checkpoint without an array',                    one => { [ one.checkpoints ] = one.checkpoints; },         [ '/checkpoints' ],          'Price checkpoints must be a JSON array!' ],
    [ 'checkpoints-null',            'gives null for its checkpoints',                               one => { one.checkpoints = null; },                        [ '/checkpoints' ],          'Price checkpoints must be a JSON array!' ],
    [ 'checkpoint-entry-text',       'gives the identification of its checkpoint alone',             one => { one.checkpoints[0] = one.checkpoints[0].checkpoint['@id']; }, [ '/checkpoints/0' ], by('A checkpoint entry must be a JSON object!', 'A price checkpoint entry must be a JSON object!') ],
    [ 'checkpoint-entry-unknown-property', 'names a property beside a checkpoint and its operator',  one => { one.checkpoints[0].note = 'x'; },                 [ '/checkpoints/0/note' ],   "checkpoint entry must not name the property 'note'!" ],
    [ 'checkpoint-entry-without-checkpoint', 'gives an operator without its checkpoint',             one => { one.checkpoints[0] = without(one.checkpoints[0], 'checkpoint'); }, [ '/checkpoints/0/checkpoint' ], by(ENTRY, 'A price checkpoint must be a JSON object!') ],
    [ 'checkpoint-entry-without-operator',   'gives a checkpoint without its operator',              one => { one.checkpoints[0] = without(one.checkpoints[0], 'operator'); },   [ '/checkpoints/0/operator' ],   by(ENTRY, 'The checkpoint authority must be a JSON object!') ],
].map(([ id, what, change, path, reason ]) => ({ id, what, evidence: changed(evidence, change), path, reason }));


// ---- The rows: what the verdicts of evidence fail for, or hold in spite of

const SIGNATURES   = 'invalid missing invalid missing', AGREEMENT = 'valid invalid invalid missing', UNSELECTED = 'valid invalid missing missing', NONE = 'valid missing missing missing';
const BOUND        = 'valid valid bound missing',       UNSUPPORTED = 'valid valid unsupported missing', PUBLISHED = 'valid valid bound valid', UNPUBLISHED = 'valid valid bound invalid';
const NO_STATEMENT = 'A price statement is invalid';
const REVOKED      = 'Future/revoked CPO price signature';
const ROLE         = 'Unsupported price assignment context/role', DIGEST = 'Invalid price assignment digest', FOREIGN = 'Foreign price assignment authority';
const KEY          = 'Unauthorized/expired price assignment key', SESSION = 'Price assignment does not match this original session';
const NOT_ACTIVE   = 'No selected tariff/price is active at charging start', PROFILE = 'unknown price profile or conditional elements are not established by this profile';
const TEXTS        = [ 'roamingNetworkId', 'EVSEId', 'meterSerialNumber', 'chargingMode', 'chargingTariffId', 'priceBinding', 'pricingProfile', 'signer', 'algorithm', 'keyId', 'value' ];
const noText       = (name) => by(`A session price assignment names its '${name}' as a text!`, `The property '${name}' must be a text!`);

function verdictRows(parts, evaluatedAt) {

    const { evidence, bare, statement, agreement, published, start, usage, ending, begun, CPO, signed, agree, agreeOn, price, checkpoint, entry, proof } = parts;
    const rows     = [];
    const row      = (id, what, given, verdict, reason, more = {}) => rows.push({ id, what, evidence: given, verdict, reason, ...more });
    const of       = (statements, given) => ({ ...without(bare, 'agreement'), priceStatements: statements, ...(given === undefined ? {} : { agreement: given }) });

    // The price statements: one that does not hold spoils all of them.
    const statements = (id, what, list, reason) => row(`statement-${id}`, `The price of a session, ${what}`, of(list, agreement), SIGNATURES, reason);
    const unsigned   = (one) => `The price statement of the ${one.entityType} '${one.entityId}' is not signed by its operator 'DE*POI'!`;
    const foreign    = price({ entityId: 'DE*OTH*E1*1', signer: 'DE*OTH' }), entity = price({ entityId: 'DE*OTH*E1*1' }), signer = price({ signer: 'DE*OTH' }), network = price({ roamingNetworkId: 'CHARGY-OTHER' });
    statements('text',           'the digest of its price statement given behind it',             [ statement, digestOf(statement) ], by(NO_STATEMENT, 'A price statement must be a JSON object!'));
    statements('unknown-property', 'its price statement naming a property price statements do not have', [ price({ note: 'x' }) ],    by(NO_STATEMENT, "Unknown property 'note' of a price statement!"));
    statements('other-network',  'its price statement signed for another roaming network',        [ network ], by(unsigned(network), "The price statement is one of the roaming network 'CHARGY-OTHER', not of 'CHARGY-POI-DEMO'!"));
    statements('other-signer',   'its price statement naming another operator as its signer',     [ signer ],  by(NO_STATEMENT, "A price statement of the EVSE 'DE*POI*E1*1' is signed by its operator 'DE*POI'!"));
    statements('other-operator', 'its price statement one of another operator, of an EVSE of it',  [ foreign ], unsigned(foreign));
    statements('other-entity',   'its price statement of an EVSE of another operator than its signer', [ entity ], by(NO_STATEMENT, "A price statement of the EVSE 'DE*OTH*E1*1' is signed by its operator 'DE*OTH'!"));
    statements('unknown-key',    'its price statement signed with a key the station proof does not give', [ price({}, cpoKey(190)) ], by(`The key '${cpoKey(190).json['@id']}' of the price statement is no signing key`, `The key '${cpoKey(190).json['@id']}' is no signing key of the charging station operator 'DE*POI'!`));
    statements('key-not-yet-valid', 'its price statement signed with a key not valid yet when it signed', [ price({}, begun) ], by(`The signing key '${begun.json['@id']}' of the charging station operator 'DE*POI' is not valid at ${statement.signedAt}, when the price statement was signed!`,
                                                                                                                                    `The signing key '${begun.json['@id']}' of the charging station operator 'DE*POI' was not valid when the price statement was signed!`));
    statements('one-of-two',     'a price statement of the charging pool beside its own, of a signature that does not verify', [ statement, { ...price({ entityType: 'ChargingPool', entityId: 'DE*POI*P1' }), value: statement.value } ], 'The signature of the price statement is invalid');
    statements('in-the-future',  'its price statement signed 1 ms after the time of the verification', [ price({ signedAt: later(evaluatedAt, 1), validFrom: later(evaluatedAt, 1), validUntil: later(evaluatedAt, 60_000) }) ], REVOKED);

    statements('negative-price', 'its price statement of -0.05 for energy', [ price({ priceStatus: { prices: [ { chargingTariffId: 'DE*POI*T1', elements: [ { priceComponents: [ { type: 'ENERGY', price: raw('-0.05'), stepSize: 1 } ] } ] } ] } }) ], by(NO_STATEMENT, 'The price of an ENERGY price component must not be negative!'));

    // Whether it applied when charging started.
    const window = (more) => price(more);
    const atStart = window({ validUntil: start }), fromStart = window({ validFrom: start }), future = window({ validFrom: later(start, 1) });
    row('valid-until-the-start',  'The price of a session, its price statement valid until the moment charging started', of([ atStart ], agreeOn(atStart)),     BOUND, undefined, { selected: atStart });
    row('valid-from-the-start',   'The price of a session, its price statement valid from the moment charging started',  of([ fromStart ], agreeOn(fromStart)), BOUND, undefined, { selected: fromStart });
    row('valid-after-the-start',  'The price of a session, its price statement valid from 1 ms after charging started',  of([ future ], agreeOn(future)),       UNSELECTED, NOT_ACTIVE);
    row('no-price-without-agreement', 'The price of a session without an agreement, its price statement valid from 1 ms after charging started', of([ future ]), NONE, NOT_ACTIVE);

    // The agreement, as it is read.
    const agreed = (id, what, given, reason, more = {}) => row(`agreement-${id}`, `The price of a session whose agreement ${what}`, { ...bare, agreement: given }, AGREEMENT, reason, more);
    const content = (change) => signed(changed(without(agreement, 'value'), change));
    agreed('text',             'is its signature alone',                       agreement.value,                                      'A session price assignment must be a JSON object!');
    agreed('null',             'is null',                                      null,                                                 'A session price assignment must be a JSON object!');
    agreed('unknown-property', 'names a property agreements do not have',      agree({ note: 'x' }),                                 "A session price assignment must not name the property 'note'!");
    agreed('without-context',  'has no @context',                              content(one => without(one, '@context')),             ROLE);
    agreed('other-context',    'has the @context of price evidence',           agree({ '@context': EVIDENCE_CONTEXT }),              ROLE);
    agreed('without-role',     'names no role',                                content(one => without(one, 'role')),                 ROLE);
    agreed('other-role',       'is signed in the role of the roaming network operator', agree({ role: 'roamingNetworkOperator' }), ROLE);
    for (const name of TEXTS)
        agreed(`without-${name.toLowerCase()}`, `does not name its ${name}`,   name === 'value' ? without(agreement, 'value') : content(one => without(one, name)), noText(name));
    agreed('meterserialnumber-number', 'names a number for its meterSerialNumber', agree({ meterSerialNumber: 1 }),              noText('meterSerialNumber'));
    agreed('chargingtariffid-null',    'names null for its chargingTariffId',      agree({ chargingTariffId: null }),            noText('chargingTariffId'));
    for (const [ name, what ] of [ [ 'startDocumentSHA256', 'the digest of its start document' ], [ 'priceStatementDigest', 'the digest of its price statement' ] ]) {
        const id = name.toLowerCase();
        agreed(`without-${id}`,    `does not name ${what}`,                    content(one => without(one, name)),                   by(DIGEST, `The property '${name}' must be a text!`));
        agreed(`${id}-array`,      `gives ${what} in an array`,                agree({ [name]: [ agreement[name] ] }),               by(DIGEST, `The property '${name}' must be a text!`));
        agreed(`${id}-uppercase`,  `gives ${what} in uppercase`,               agree({ [name]: agreement[name].toUpperCase() }),     DIGEST);
        agreed(`${id}-62-digits`,  `gives ${what} of 62 digits`,               agree({ [name]: agreement[name].slice(2) }),          DIGEST);
        agreed(`${id}-line-feed`,  `gives ${what} with a line feed at its end`, agree({ [name]: `${agreement[name]}\n` }),           DIGEST);
    }
    for (const name of [ 'chargingStarted', 'signedAt' ]) {
        const noTime = `The '${name}' must be an ISO 8601 timestamp!`, id = name.toLowerCase(), text = agreement[name];
        const written = (value) => by(noTime, `The timestamp '${name}' must be written as yyyy-MM-ddTHH:mm:ss.fffZ, not '${value}'!`);
        for (const [ which, what, value, reason, name_ ] of [
            [ 'without-ms',  'without milliseconds',              text.replace('.000Z', 'Z'),   written(text.replace('.000Z', 'Z')) ],
            [ 'with-offset', 'with an offset for its Z',          text.replace('Z', '+00:00'),  written(text.replace('Z', '+00:00')) ],
            [ 'of-no-day',   'of 30 February',                    '2026-02-30T10:00:00.000Z',   by(noTime, `The timestamp '${name}' '2026-02-30T10:00:00.000Z' is no point in time!`)            ],
            [ 'number',      'as a number of milliseconds',       time(text),                   by(noTime, `The property '${name}' must be a text!`)                                             ] ])
            agreed(`${id}-${which}`, `writes its ${name} ${what}`, agree({ [name]: value }), reason, { name: name_ });
        agreed(`without-${id}`, `has no ${name}`, content(one => without(one, name)), by(noTime, `The property '${name}' must be a text!`));
    }

    // The agreement, against the station and the session.
    agreed('other-network',        'is of another roaming network',                                        agree({ roamingNetworkId: 'CHARGY-OTHER' }),                 FOREIGN);
    agreed('other-signer',         'is signed in the name of another operator',                            agree({ signer: 'DE*OTH' }),                                 FOREIGN);
    agreed('unknown-key',          'is signed with a key the station proof does not give',                 agree({}, cpoKey(190)),                                      KEY);
    agreed('key-of-another-usage', 'is signed with a key of its operator that may sign infrastructure only', agree({}, usage),                                          KEY);
    agreed('key-ended',            'is signed with a key that had ended 30 s before',                      agree({}, ending),                                           KEY);
    agreed('key-after-start',      'is signed with a key valid when it signed, but not yet when charging started', agree({}, begun),                                    KEY);
    row('agreement-key-ending', 'The price of a session whose agreement is signed with a key valid from the start of charging to 1 ms after it signed', { ...bare, agreement: agree({ signedAt: later(start, 29_999) }, ending) }, BOUND, undefined, { selected: statement });
    agreed('algorithm-unknown',    'names an algorithm nobody knows',                                      agree({ algorithm: 'Ed25519ph' }),                           by('Unknown or noncanonical signature algorithm of the price assignment!', "'Ed25519ph'"));
    agreed('algorithm-lowercase',  'names its algorithm in lowercase',                                     agree({ algorithm: 'ed25519' }),                             by('Unknown or noncanonical signature algorithm of the price assignment!', "'ed25519'"));
    agreed('algorithm-of-another-key', 'names ES256, its key being one of Ed25519',                        agree({ algorithm: 'ES256' }),                               by('The signature of the price assignment is invalid', 'ES256'));
    agreed('value-empty',          'has an empty text for its signature',                                  { ...agreement, value: '' },                                 by('The signature of the price assignment must be nonempty canonical Base64!', 'signature'));
    agreed('value-no-base64',      'has a signature in Base64url',                                         { ...agreement, value: agreement.value.replaceAll('+', '-').replaceAll('/', '_') }, by('The signature of the price assignment is invalid', 'Base64'));
    agreed('value-with-space',     'has a signature with a space at its end, which many a Base64 decoder passes over', { ...agreement, value: `${agreement.value} ` },   by('The signature of the price assignment must be nonempty canonical Base64!', 'Base64'));
    agreed('value-tampered',       'has the signature of another agreement',                               { ...agreement, value: agree({ signedAt: later(start, 61_000) }).value }, by('The signature of the price assignment is invalid', 'signature'));
    agreed('other-evse',           'is of another EVSE',                                                   agree({ EVSEId: 'DE*POI*E1*2' }),                            SESSION);
    agreed('other-start',          'is of a session started 1 ms later',                                   agree({ chargingStarted: later(start, 1) }),                 SESSION);
    agreed('in-the-future',        'is signed 1 ms after the time of the verification',                    agree({ signedAt: later(evaluatedAt, 1) }),                  SESSION);
    row('agreement-at-the-verification', 'The price of a session whose agreement is signed at the time of the verification', { ...bare, agreement: agree({ signedAt: evaluatedAt }) }, BOUND, undefined, { selected: statement });

    // Keys compromised: at what is signed since then alone.
    const revoked = (id, what, invalidFrom, verdict, reason, keyId = CPO.json['@id']) =>
        row(`key-${id}`, `The price of a session, the key of its operator ${what}`, bare, verdict, reason, { policy: { revocations: [ { keyId, invalidFrom } ] }, ...(verdict === BOUND ? { selected: statement } : {}) });
    revoked('compromised-at-the-statement',    'compromised since the moment its price statement was signed',      statement.signedAt,             SIGNATURES, REVOKED);
    revoked('compromised-after-the-statement', 'compromised since 1 ms after its price statement was signed, before its agreement was', later(statement.signedAt, 1), AGREEMENT, SESSION);
    revoked('compromised-at-the-agreement',    'compromised since the moment its agreement was signed',            agreement.signedAt,             AGREEMENT,  SESSION);
    revoked('compromised-after-the-agreement', 'compromised since 1 ms after its agreement was signed',            later(agreement.signedAt, 1),   BOUND);
    revoked('of-another-usage-compromised',    'that signed neither compromised since its beginning',              usage.json.notBefore,           BOUND, undefined, usage.json['@id']);

    // Which price it selects.
    const pool = price({ entityType: 'ChargingPool', entityId: 'DE*POI*P1' });
    row('agreement-other-statement', 'The price of a session whose agreement names the digest of a price statement not given', { ...bare, agreement: agree({ priceStatementDigest: digestOf(pool) }) }, UNSELECTED, NOT_ACTIVE);
    row('agreement-other-tariff',    'The price of a session whose agreement names a charging tariff its price statement does not', { ...bare, agreement: agree({ chargingTariffId: 'DE*POI*T2' }) }, UNSELECTED, NOT_ACTIVE);
    row('agreement-selects-the-evse', 'The price of a session with price statements of its EVSE and its charging pool, its agreement naming the one of the EVSE', of([ statement, pool ], agreement),     BOUND, undefined, { selected: statement });
    row('agreement-selects-the-pool', 'The price of a session with price statements of its EVSE and its charging pool, its agreement naming the one of the pool', of([ statement, pool ], agreeOn(pool)), BOUND, undefined, { selected: pool });

    // The profile of gross rates (14.4).
    const component = (type, value, stepSize) => ({ type, price: raw(value), ...(stepSize === undefined ? {} : { stepSize }) });
    const rates     = (id, what, elements, verdict, energyPerKWh = null) => {
        const one = price({ priceStatus: { prices: [ { chargingTariffId: 'DE*POI*T1', elements } ] } });
        row(`rates-${id}`, `The price of a session, its price ${what}`, of([ one ], agreeOn(one)), verdict, verdict === UNSUPPORTED ? PROFILE : undefined, { selected: one, energyPerKWh });
    };
    const ENERGY = component('ENERGY', '0.35', 1);
    rates('time-besides',      'of energy and of time',                                        [ { priceComponents: [ ENERGY, component('TIME', '6.00', 60) ] } ],                       BOUND, '0.35');
    rates('time-alone',        'of time alone',                                                [ { priceComponents: [ component('TIME', '6.00', 60) ] } ],                               BOUND);
    rates('flat-alone',        'a flat fee alone',                                             [ { priceComponents: [ component('FLAT', '5.00') ] } ],                                   BOUND);
    rates('free',              'of 0.00 for energy',                                           [ { priceComponents: [ component('ENERGY', '0.00', 1) ] } ],                              BOUND, '0.00');
    rates('whole',             'of 1 for energy, written without decimal places',              [ { priceComponents: [ component('ENERGY', '1', 1) ] } ],                                 BOUND, '1');
    rates('28-places',         'of 0.35 for energy, written with 28 decimal places',           [ { priceComponents: [ component('ENERGY', '0.3500000000000000000000000000', 1) ] } ],    BOUND, '0.3500000000000000000000000000');
    rates('restrictions-empty', 'of energy, its restrictions given and empty',                 [ { priceComponents: [ ENERGY ], restrictions: {} } ],                                    BOUND, '0.35');
    rates('step-size-2-53-1',  'of energy in steps of 2^53 - 1 Wh, the highest whole number every JSON reader holds', [ { priceComponents: [ component('ENERGY', '0.35', raw('9007199254740991')) ] } ], BOUND, '0.35');
    rates('step-size-2-53',    'of energy in steps of 2^53 Wh, one more than the highest whole number every JSON reader holds', [ { priceComponents: [ component('ENERGY', '0.35', raw('9007199254740992')) ] } ], UNSUPPORTED);
    rates('time-step-size-2-53', 'of time in steps of 2^53 s', [ { priceComponents: [ component('TIME', '6.00', raw('9007199254740992')) ] } ], UNSUPPORTED);
    rates('step-size-1-0',     'of energy in steps of 1.0 Wh, a number with decimal places',   [ { priceComponents: [ component('ENERGY', '0.35', raw('1.0')) ] } ],                     UNSUPPORTED);
    rates('two-elements',      'of energy in one element and of time in another',              [ { priceComponents: [ ENERGY ] }, { priceComponents: [ component('TIME', '6.00', 60) ] } ], UNSUPPORTED);
    rates('parking-time',      'of energy and of the time parked, which the profile does not know', [ { priceComponents: [ ENERGY, component('PARKING_TIME', '6.00', 60) ] } ],           UNSUPPORTED);
    rates('energy-twice',      'of energy twice in one element',                               [ { priceComponents: [ ENERGY, component('ENERGY', '0.45', 1) ] } ],                      UNSUPPORTED);
    rates('vat',               'of energy with a rate of value added tax',                     [ { priceComponents: [ { ...ENERGY, vat: raw('19.0') } ] } ],                             UNSUPPORTED);

    // The publication: price inclusion proofs and the checkpoints they lead to.
    const publishedAs = (id, what, proofs, checkpoints, verdict, reason, { statements: list = [ statement ], agreement: given = agreement, selected = statement, name } = {}) =>
        row(`publication-${id}`, `The price of a session, ${what}`,
            { ...of(list, given), ...(proofs === undefined ? {} : { priceStatementProofs: proofs }), ...(checkpoints === undefined ? {} : { checkpoints: checkpoints.map(entry) }) }, verdict, reason, { selected, energyPerKWh: '0.35', name });
    const ofOne = proof(published, [ statement ]);
    publishedAs('without-checkpoints',    'its proof given without a checkpoint',                         [ ofOne ], undefined, UNPUBLISHED, 'Missing price checkpoint');
    publishedAs('without-proofs',         'a checkpoint given without a proof',                           undefined, [ published ], BOUND);
    publishedAs('checkpoint-twice',       'its checkpoint and its proof given twice',                     [ ofOne, ofOne ], [ published, published ], PUBLISHED);
    publishedAs('proof-text',             'the identification of a checkpoint given behind its proof',    [ ofOne, published['@id'] ], [ published ], UNPUBLISHED, 'must be a JSON object!');
    publishedAs('proof-of-another-checkpoint', 'its proof naming another checkpoint than the one given',  [ { ...ofOne, checkpointId: 'ff'.repeat(32) } ], [ published ], UNPUBLISHED, 'Missing price checkpoint');
    publishedAs('proof-of-another-size',  'its proof of a tree of two price statements, its checkpoint naming one', [ { ...ofOne, '@size': 2, '@auditPath': [ rootOf([ pool ]) ] } ], [ published ], UNPUBLISHED, by('The checkpoint names 1 price statements, not 2!', 'The proof is for a tree of 2 price statements, the checkpoint names 1!'));
    const ofPool = checkpoint(0, [ pool ]);
    publishedAs('proof-of-an-unsupplied-statement', 'a proof of a price statement of its charging pool, which is not given', [ proof(ofPool, [ pool ]) ], [ ofPool ], UNPUBLISHED, 'Price proof belongs to an unsupplied statement');
    publishedAs('checkpoint-of-another-statement', 'its proof naming a checkpoint of another price statement', [ { ...ofOne, checkpointId: ofPool['@id'] } ], [ ofPool ], UNPUBLISHED, 'The proof does not lead to the price statements of the checkpoint!');
    const without_ = checkpoint(0, []);
    publishedAs('checkpoint-of-no-statement', 'its proof naming a checkpoint of no price statements',     [ { ...ofOne, checkpointId: without_['@id'] } ], [ without_ ], UNPUBLISHED, by('The checkpoint names 0 price statements, not 1!', `The checkpoint '${without_['@id']}' names no price statements!`));
    const alone = checkpoint(0, [ statement ], {}, [ 42 ]);
    publishedAs('checkpoint-without-quorum', 'its checkpoint signed by one of the two holders of the roaming network operator', [ proof(alone, [ statement ]) ], [ alone ], UNPUBLISHED, 'Historical checkpoint lacks the locally required RNO/witness quorum');
    const early = checkpoint(0, [ statement ], { createdAt: later(statement.signedAt, -1) });
    publishedAs('checkpoint-before-the-statement', 'its checkpoint created 1 ms before its price statement was signed', [ proof(early, [ statement ]) ], [ early ], UNPUBLISHED, 'The price statement was signed after the checkpoint naming it!');
    const fork = checkpoint(0, [ statement ], { createdAt: later(published.createdAt, 1000) });
    publishedAs('checkpoints-in-conflict', 'two checkpoints of one sequence given',                       [ ofOne ], [ published, fork ], UNPUBLISHED, 'Conflicting station/price checkpoint heads');

    const both = [ pool, statement ], ofBoth = checkpoint(0, both), two = { statements: [ statement, pool ] };
    publishedAs('of-two-statements',      'its checkpoint naming the price statement of its charging pool as well, its proof the one of the second leaf', [ proof(ofBoth, both, 1) ], [ ofBoth ], PUBLISHED, undefined, two);
    publishedAs('of-the-other-statement', 'its proof one of the price statement of its charging pool, not of the one agreed', [ proof(ofBoth, both, 0) ], [ ofBoth ], BOUND, undefined, two);
    publishedAs('other-proof-invalid',    'a proof of the price statement of its charging pool behind its own, which leads nowhere', [ proof(ofBoth, both, 1), { ...proof(ofBoth, both, 0), '@auditPath': [ 'ff'.repeat(32) ] } ], [ ofBoth ], UNPUBLISHED, 'The proof does not lead to the price statements of the checkpoint!', two);

    // A price statement made after a checkpoint: the line of checkpoints from it to the one naming the statement.
    const first   = checkpoint(0, [], { createdAt: later(start, -600_000) });
    const since   = price({ after: first['@id'] });
    const second  = checkpoint(1, [ since ], { previousId: first['@id'], createdAt: later(start, 60_000) });
    const third   = checkpoint(2, [ since ], { previousId: second['@id'] });
    const of_     = { statements: [ since ], agreement: agreeOn(since), selected: since };
    const line    = (id, what, proofs, checkpoints, verdict, reason, more = of_) => publishedAs(`after-${id}`, `its price statement made after a checkpoint, ${what}`, proofs, checkpoints, verdict, reason, more);
    line('the-one-before',      'the one before the checkpoint naming it',                                   [ proof(second, [ since ]) ], [ first, second ],        PUBLISHED);
    line('two-before',          'two before the checkpoint naming it, given out of order',                   [ proof(third, [ since ]) ],  [ third, first, second ], PUBLISHED);
    line('a-missing-one',       'which is not given',                                                        [ proof(second, [ since ]) ], [ second ],               'valid valid bound incomplete', 'Missing checkpoint named by after-link');
    line('with-a-gap',          'two before the checkpoint naming it, the one between them not given',       [ proof(third, [ since ]) ],  [ first, third ],         UNPUBLISHED, `The checkpoint '${third['@id']}' does not follow the checkpoint '${first['@id']}'!`);
    const other   = checkpoint(1, [ since ], { previousId: 'ff'.repeat(32), createdAt: later(start, 60_000) });
    line('another-previous',    'the checkpoint naming it following another one',                            [ proof(other, [ since ]) ],  [ first, other ],         UNPUBLISHED, `The checkpoint '${other['@id']}' does not follow the checkpoint '${first['@id']}'!`);
    const standing = checkpoint(1, [ since ], { previousId: first['@id'], revision: 0, createdAt: later(start, 60_000) });
    line('the-same-revision',   'the checkpoint naming it of the same revision',                             [ proof(standing, [ since ]) ], [ first, standing ],    UNPUBLISHED, `The checkpoint '${standing['@id']}' is of an earlier revision than the one before!`);
    const next    = checkpoint(1, [], { previousId: 'ee'.repeat(32) });
    const ahead   = price({ after: next['@id'] });
    const before  = checkpoint(0, [ ahead ]);
    line('a-later-one',         'one after the checkpoint naming it',                                        [ proof(before, [ ahead ]) ], [ before, next ],         UNPUBLISHED, 'Invalid checkpoint temporal order', { statements: [ ahead ], agreement: agreeOn(ahead), selected: ahead });

    return rows;

}


// ---- The control: evidence read and judged by the rules of 14.4 and 14.5, in the words of WWCP_POI3

const refuse   = (message) => { throw new Error(message); };
const isObject = (value) => value !== null && typeof value === 'object' && !Array.isArray(value) && !(RAW in value);
const isText   = (value) => typeof value === 'string';
const only     = (json, what, names) => { for (const name of Object.keys(json)) if (!names.includes(name)) refuse(`${what} must not name the property '${name}'!`); };
const isTime   = (value) => isText(value) && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/u.test(value) && !Number.isNaN(time(value)) && new Date(time(value)).toISOString() === value;

/** Price evidence read (14.5). */
function parseControl(json) {
    if (!isObject(json))
        refuse('Session price evidence must be a JSON object!');
    only(json, 'Session price evidence', [ '@context', 'EVSEId', 'chargingStationProof', 'priceStatements', 'agreement', 'priceStatementProofs', 'checkpoints', 'publicationReceipts', 'witnessCandidates', 'consentReceipt' ]);
    if (json['@context'] !== EVIDENCE_CONTEXT)
        refuse(EVIDENCE);
    if (!isText(json.EVSEId) || !isObject(json.chargingStationProof) || !Array.isArray(json.priceStatements))
        refuse(NAMES);
    if (json.priceStatementProofs !== undefined && !Array.isArray(json.priceStatementProofs))
        refuse('The price inclusion proofs must be a JSON array!');
    if ([ json.publicationReceipts, json.witnessCandidates ].some(list => list !== undefined && !Array.isArray(list)))
        refuse(ARRAYS);
    if ((json.publicationReceipts ?? []).length > 64 || (json.witnessCandidates ?? []).length > 32)
        refuse('Too many publication receipts or recommendations');
    if (json.checkpoints !== undefined && !Array.isArray(json.checkpoints))
        refuse('Price checkpoints must be a JSON array!');
    for (const entry of json.checkpoints ?? []) {
        if (!isObject(entry))
            refuse('A checkpoint entry must be a JSON object!');
        only(entry, 'A checkpoint entry', [ 'checkpoint', 'operator' ]);
        if (!isObject(entry.checkpoint) || !isObject(entry.operator))
            refuse(ENTRY);
    }
}

/** An agreement (14.4) read, and verified against the operator of the station and the session. */
function agreementControl(json, { network, cpo, revoked, request, at }) {
    const WHAT = 'A session price assignment';
    if (!isObject(json))
        refuse(`${WHAT} must be a JSON object!`);
    only(json, WHAT, [ ...TEXTS, '@context', 'chargingStarted', 'startDocumentSHA256', 'priceStatementDigest', 'role', 'signedAt' ]);
    if (json['@context'] !== AGREEMENT_CONTEXT || json.role !== 'chargingStationOperator')
        refuse(ROLE);
    for (const name of TEXTS)
        if (!isText(json[name]))
            refuse(noText(name)[CSHARP]);
    if (![ json.startDocumentSHA256, json.priceStatementDigest ].every(digest => isText(digest) && digest.length === 64 && /^[0-9a-f]+$/u.test(digest)))
        refuse(DIGEST);
    for (const name of [ 'chargingStarted', 'signedAt' ])
        if (!isTime(json[name]))
            refuse(`The '${name}' must be an ISO 8601 timestamp!`);
    if (json.roamingNetworkId !== network || json.signer !== cpo['@id'])
        refuse(FOREIGN);
    const key     = cpo.signingKeys.find(item => item['@id'] === json.keyId);
    const validAt = (moment) => time(key.notBefore) <= time(moment) && time(moment) <= time(key.notAfter);
    if (key === undefined || !validAt(json.signedAt) || !validAt(json.chargingStarted) || !key.usages.includes('priceStatements'))
        refuse(KEY);
    if (![ 'Ed25519', 'ES256' ].includes(json.algorithm))
        refuse('Unknown or noncanonical signature algorithm of the price assignment!');
    if (/^[A-Za-z0-9+/= ]*$/u.test(json.value) && (json.value === '' || Buffer.from(json.value, 'base64').toString('base64') !== json.value))
        refuse('The signature of the price assignment must be nonempty canonical Base64!');
    if (json.algorithm !== 'Ed25519' || !/^[A-Za-z0-9+/=]+$/u.test(json.value) || verifiesWith('Ed25519', key.key, canonical(without(json, 'value')), json.value) !== true)
        refuse('The signature of the price assignment is invalid');
    if (json.EVSEId !== request.evseId || json.meterSerialNumber !== request.meterSerialNumber || time(json.chargingStarted) !== time(request.chargingStarted) ||
        json.startDocumentSHA256 !== request.startDocumentSHA256 || time(json.signedAt) > at || revoked(json))
        refuse(SESSION);
}

/** The gross rates of the profiles (14.4), as written, or none. */
function ratesControl(elements) {
    const [ element ] = elements, found = {};
    if (elements.length !== 1 || Object.keys(element).some(name => name !== 'priceComponents' && name !== 'restrictions') || Object.keys(element.restrictions ?? {}).length > 0 || element.priceComponents.length === 0)
        return undefined;
    for (const component of element.priceComponents) {
        const written = canonical(component.price);
        if (Object.keys(component).some(name => ![ 'type', 'price', 'stepSize' ].includes(name)) || ![ 'ENERGY', 'TIME', 'FLAT' ].includes(component.type) || component.type in found || written.startsWith('-') ||
            (component.type === 'FLAT') !== (component.stepSize === undefined) || (component.type !== 'FLAT' && (!/^[1-9][0-9]*$/u.test(canonical(component.stepSize)) || BigInt(canonical(component.stepSize)) > 9007199254740991n)))
            return undefined;
        found[component.type] = written;
    }
    return found;
}

/** The publication of the price statement selected (14.5): its verdict, or an Error. */
function publicationControl(evidence, selected, { network, cpo }) {

    const checkpoints = evidence.checkpoints ?? [], proofs = evidence.priceStatementProofs ?? [];
    for (const { checkpoint, operator } of checkpoints) {
        const signing = operator.signingKeyCertificates.map(certificate => ({ holder: certificate.signingKey.holder ?? certificate.signingKey['@id'], ...certificate.signingKey }));
        const signers = new Set(checkpoint.signatures.filter(signature => signature.role === 'roamingNetworkOperator').filter(signature => {
            const key = signing.find(item => item['@id'] === signature.keyId);
            return key !== undefined && verifiesWith('Ed25519', key.key, roleSignatureInput(CONTEXTS.checkpointSignature, without(signature, 'value'), 'checkpoint', checkpointAsSigned(checkpoint)), signature.value) === true;
        }).map(signature => signing.find(item => item['@id'] === signature.keyId).holder));
        if (checkpointIdOf(checkpoint, 'sha256') !== checkpoint['@id'] || checkpoint.roamingNetworkId !== network)
            refuse('checkpoint');
        if (signers.size < 2)
            refuse('Historical checkpoint lacks the locally required RNO/witness quorum!');
    }
    const heads = new Map();
    for (const { checkpoint } of checkpoints) {
        if ((heads.get(checkpoint.sequence) ?? checkpoint['@id']) !== checkpoint['@id'])
            refuse('Conflicting station/price checkpoint heads');
        heads.set(checkpoint.sequence, checkpoint['@id']);
    }

    const byId = new Map(checkpoints.map(({ checkpoint }) => [ checkpoint['@id'], checkpoint ]));
    let   verdict = 'missing', diagnosis;
    for (const proof of proofs) {
        if (!isObject(proof))
            refuse('A price inclusion proof must be a JSON object!');
        const checkpoint = byId.get(proof.checkpointId) ?? refuse('Missing price checkpoint');
        const statement  = proof.priceStatement, digest = digestOf(statement);
        if (statement.signer !== cpo['@id'] || !cpo.signingKeys.some(key => key['@id'] === statement.keyId && verifiesWith('Ed25519', key.key, canonical(without(statement, 'value')), statement.value) === true))
            refuse('signature');
        if (!evidence.priceStatements.some(one => digestOf(one) === digest))
            refuse('Price proof belongs to an unsupplied statement');
        if (checkpoint.priceStatements === undefined)
            refuse(`The checkpoint names 0 price statements, not ${proof['@size']}!`);
        if (checkpoint.priceStatements['@size'] !== proof['@size'])
            refuse(`The checkpoint names ${checkpoint.priceStatements['@size']} price statements, not ${proof['@size']}!`);
        // A tree of one or two leaves (RFC 9162): the leaf, or the node of it and its sibling.
        const node = (left, right) => hashOf('sha256')(Buffer.concat([ Buffer.from([ 1 ]), left, right ]));
        const leaf = Buffer.from(rootOf([ statement ]), 'hex'), sibling = Buffer.from(proof['@auditPath'][0] ?? '', 'hex');
        const root = proof['@size'] === 1 ? leaf : proof['@index'] === 0 ? node(leaf, sibling) : node(sibling, leaf);
        if (Buffer.from(root).toString('hex') !== checkpoint.priceStatements['@merkleRoot'])
            refuse('The proof does not lead to the price statements of the checkpoint!');
        if (time(statement.signedAt) > time(checkpoint.createdAt))
            refuse('The price statement was signed after the checkpoint naming it!');
        if (digest !== selected)
            continue;
        if (statement.after !== undefined) {
            const after = byId.get(statement.after);
            if (after === undefined) {
                [ verdict, diagnosis ] = [ 'incomplete', 'Missing checkpoint named by after-link' ];
                continue;
            }
            if (after.sequence >= checkpoint.sequence)
                refuse('Invalid checkpoint temporal order');
            const line = [ ...byId.values() ].filter(one => one.sequence >= after.sequence && one.sequence <= checkpoint.sequence).sort((left, right) => left.sequence - right.sequence);
            for (const [ index, one ] of line.entries()) {
                if (index > 0 && (one.sequence !== line[index - 1].sequence + 1 || one.previousId !== line[index - 1]['@id']))
                    refuse(`The checkpoint '${one['@id']}' does not follow the checkpoint '${line[index - 1]['@id']}'!`);
                if (index > 0 && one.revision <= line[index - 1].revision)
                    refuse(`The checkpoint '${one['@id']}' is of an earlier revision than the one before!`);
            }
        }
        if (verdict !== 'incomplete')
            verdict = 'valid';
    }
    return [ verdict, diagnosis ];

}

/** The verdicts of evidence (14.5): as a text, the digest of the price statement selected, its rate of energy, and what the first failure is. */
function verdictControl(evidence, request, policy, at) {

    parseControl(evidence);
    const network = evidence.chargingStationProof.roamingNetwork, [ cpo ] = network.chargingStationOperators;
    const revoked = (one) => (policy?.revocations ?? []).some(item => item.keyId === one.keyId && time(one.signedAt) >= time(item.invalidFrom));
    const context = { network: network['@id'], cpo, revoked, request, at };
    const failed  = (verdicts, diagnosis) => ({ verdicts, diagnosis });

    for (const one of evidence.priceStatements) {
        if (!isObject(one) || Object.keys(one).some(name => ![ '@context', 'roamingNetworkId', 'entityType', 'entityId', 'priceStatus', 'signedAt', 'validFrom', 'validUntil', 'sequence', 'previous', 'after', 'role', 'signer', 'algorithm', 'keyId', 'value' ].includes(name)))
            return failed(SIGNATURES, NO_STATEMENT);
        // As it is read: signed by the operator of its entity, its prices not negative (12.1).
        if (!one.entityId.startsWith(`${one.signer}*`) || one.priceStatus.prices.some(item => item.elements.some(element => element.priceComponents.some(component => canonical(component.price).startsWith('-')))))
            return failed(SIGNATURES, NO_STATEMENT);
        const key = cpo.signingKeys.find(item => item['@id'] === one.keyId);
        if (one.roamingNetworkId !== network['@id'] || one.signer !== cpo['@id'] || !one.entityId.startsWith(`${cpo['@id']}*`))
            return failed(SIGNATURES, `The price statement of the ${one.entityType} '${one.entityId}' is not signed by its operator '${cpo['@id']}'!`);
        if (key === undefined)
            return failed(SIGNATURES, `The key '${one.keyId}' of the price statement is no signing key of the charging station operator '${cpo['@id']}'!`);
        if (time(one.signedAt) < time(key.notBefore) || time(one.signedAt) > time(key.notAfter))
            return failed(SIGNATURES, `The signing key '${one.keyId}' of the charging station operator '${cpo['@id']}' is not valid at ${one.signedAt}, when the price statement was signed!`);
        if (!key.usages.includes('priceStatements') || verifiesWith(one.algorithm, key.key, canonical(without(one, 'value')), one.value) !== true)
            return failed(SIGNATURES, 'The signature of the price statement is invalid');
        if (time(one.signedAt) > at || revoked(one))
            return failed(SIGNATURES, REVOKED);
    }

    if (evidence.agreement !== undefined)
        try { agreementControl(evidence.agreement, context); } catch (error) { return failed(AGREEMENT, error.message); }

    const start    = time(request.chargingStarted), agreement = evidence.agreement;
    const eligible = evidence.priceStatements.filter(one => time(one.validFrom) <= start && start <= time(one.validUntil)).
                              flatMap(one => one.priceStatus.prices.filter(price => price.chargingTariffId === 'DE*POI*T1').map(price => ({ one, price, digest: digestOf(one) }))).
                              filter(({ price, digest }) => agreement === undefined || (digest === agreement.priceStatementDigest && price.chargingTariffId === agreement.chargingTariffId));
    if (eligible.length !== 1)
        return failed(`valid ${agreement === undefined ? 'missing' : 'invalid'} ${eligible.length === 0 ? 'missing' : 'ambiguous'} missing`, eligible.length === 0 ? NOT_ACTIVE : 'ambiguous');

    const [ { price, digest } ] = eligible, rates = ratesControl(price.elements);
    const supported = rates !== undefined && agreement?.priceBinding === 'fixed-at-start' && agreement?.pricingProfile === 'chargy-gross-rates/v1' && agreement?.chargingMode === 'adhoc';
    let   publication, diagnosis = supported ? undefined : PROFILE;
    try {
        const [ verdict, why ] = publicationControl(evidence, digest, context);
        publication = verdict;
        diagnosis ??= why;
    }
    catch (error) { [ publication, diagnosis ] = [ 'invalid', error.message ]; }
    return { verdicts: `valid valid ${supported ? 'bound' : 'unsupported'} ${publication}`, diagnosis, digest, energyPerKWh: rates?.ENERGY ?? null };

}


/** The document: evidences by their names. */
function sessionPriceDocument({ evidence, start, evaluatedAt }) {
    const parts     = scenario(evidence, start);
    const evidences = { valid: evidence, bare: parts.bare, '32-witness-candidates': { ...evidence, witnessCandidates: Array(32).fill('anything') } };
    for (const { id, evidence: one } of [ ...parseRows(parts).map(row => ({ ...row, id: `refused-${row.id}` })), ...verdictRows(parts, evaluatedAt) ])
        if (one !== parts.bare)
            evidences[id] = one;
    return { evidences };
}

/** The vectors of the document. */
function sessionPriceVectors({ accept, refuse: refused, ref, at, basis, sessionCase, result, evidence, start, evaluatedAt }) {

    quoted(SPEC, '- A reader MUST refuse unknown properties, another `@context`, more than `64` `publicationReceipts` or more', 'what price evidence is refused for, 14.5');
    quoted(SPEC, '- A reader MUST refuse any other property, another `@context`, a `role` other than', 'what an agreement is refused for, 14.4');
    quoted(SPEC, '`"chargingStationOperator"`, non-string fields, timestamps not written as in 5.4, or a', 'how an agreement writes its times, 14.4');
    quoted(SPEC, 'network and operator, `keyId` MUST name a signing key of that operator in the station proof valid at both', 'the key of an agreement, 14.4');
    quoted(SPEC, 'verification, has `signedAt > current.evaluatedAt`, uses a key compromised at `signedAt`, or fails', 'what price statements fail for, 14.5');
    quoted(SPEC, 'verify (14.4), match `(evseId, meterSerialNumber, chargingStarted, startDocumentSHA256)`, have', 'what an agreement matches, 14.5');
    quoted(SPEC, 'MUST leave **1** candidate (`0` → `"missing"`, more than `1` → `"ambiguous"`). Without `agreement`,', 'how many prices are left, 14.5');
    quoted(SPEC, 'signed before it (`signedAt` not after `createdAt`), in the ordinal order of their entity types and', 'which price statements a checkpoint names, 12.3');
    quoted(SPEC, 'to `checkpoint` (each `sequence` + 1, `previousId` naming the one before, `revision` strictly increasing).', 'the line of checkpoints of an after-link, 14.5');
    quoted(SPEC, '`2^53 − 1`, the highest integer every JSON reader holds exactly, `FLAT` (`flatFee`) without `stepSize` (as a', 'the gross-rate profiles, 14.4');

    const B     = basis('Session-bound prices', 'SessionPriceEvidence.cs');
    const parts = scenario(evidence, start);
    const doc   = (name) => at(FILE, `/evidences/${name}`);
    const of    = (name) => sessionCase(ref(FILE, `/evidences/${name}`));
    const { request } = of('valid');
    const names = (field, reason) => reason === undefined ? {} : typeof reason === 'string' ? { [field]: reason } : { [field === 'reason' ? 'reasons' : 'diagnoses']: reason };

    for (const { id, what, path, reason } of parseRows(parts)) {
        let error;
        try { parseControl(doc(`refused-${id}`)); } catch (thrown) { error = thrown.message; }
        if (!error?.includes(csharp(reason)))
            throw new Error(`session-prices: ${id} is refused with "${csharp(reason)}", the generator ${error === undefined ? 'takes it' : `refuses it with "${error}"`}`);
        refused({ id: `sessionPrice-refused-${id}`, kind: 'sessionPrice', basis: B, description: `Refuses price evidence that ${what}.`, ...of(`refused-${id}`), control: of('valid'), ...names('reason', reason),
                  changes: [ '/evidence/pointer' ], documentChanges: path });
    }
    for (const [ id, what, value ] of [ [ 'start-document-uppercase', 'in uppercase', request.startDocumentSHA256.toUpperCase() ], [ 'start-document-62-digits', 'of 62 digits', request.startDocumentSHA256.slice(2) ] ])
        refused({ id: `sessionPrice-refused-${id}`, kind: 'sessionPrice', basis: B, description: `Refuses to verify price evidence for the SHA-256 of a start document ${what}.`, ...of('valid'),
                  request: { ...request, startDocumentSHA256: value }, control: of('valid'), reason: 'Invalid original price context', changes: [ '/request/startDocumentSHA256' ] });

    const judged = ({ id, what, verdict, reason, selected, energyPerKWh = '0.35', policy, name }, evidenceName) => {
        const found = verdictControl(doc(evidenceName), request, policy, time(evaluatedAt));
        if (found.verdicts !== verdict || found.digest !== (selected === undefined ? undefined : digestOf(selected)) || (selected !== undefined && found.energyPerKWh !== energyPerKWh) ||
            (reason === undefined ? found.diagnosis !== undefined : !found.diagnosis?.includes(csharp(reason))))
            throw new Error(`session-prices: ${id} gives ${verdict}${reason === undefined ? '' : `, "${csharp(reason)}"`}, the generator ${JSON.stringify(found)}`);
        accept({ id: `sessionPrice-${id}`, kind: 'sessionPrice', basis: B, description: `${what}${what.endsWith('.') ? '' : '.'}`, ...of(evidenceName), ...(policy === undefined ? {} : { policy }), ...names('diagnosis', reason),
                 result: result(verdict, selected === undefined ? null : { digest: digestOf(selected), algorithm: 'Ed25519', energyPerKWh }), ...(name === undefined ? {} : deviation(name)) });
    };
    for (const row of verdictRows(parts, evaluatedAt))
        judged(row, row.evidence === parts.bare || canonical(row.evidence) === canonical(parts.bare) ? 'bare' : row.id);
    judged({ id: '32-witness-candidates', what: 'The price of a session whose evidence gives 32 witness candidates, the most there may be: whatever they are, they are nobody the verifier trusts', verdict: PUBLISHED, selected: parts.statement }, '32-witness-candidates');

}

export { FILE as SESSION_PRICE_FILE, furtherKeys, sessionPriceDocument, sessionPriceVectors };
