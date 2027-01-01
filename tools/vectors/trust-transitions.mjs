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

// Compact trust transitions (SPECIFICATION.md 13.3): what one is refused for as it is read and as it is verified, and what is
// taken beside it. The documents (chargy/POIPrices/trust-transitions.json) are the transitions of POITrustTransitions of
// ChargyWebApp changed and signed again with its public seeds - 41 and 43 the identity keys of the operator, 42 and 44 its
// signing keys, 51 to 54 those it delegates to - and with seeds of this module, 191 to 196: so nothing but the change is wrong
// of one. What every vector gives is calculated here first (transitionControl), of the documents themselves.

import { CONTEXTS, CSHARP, SPEC, TYPESCRIPT, fail, without } from '../lib/config.mjs';
import { coseKeyOf, decodeCbor, ed25519, ed25519Verify, fromBase45, sha256, utf8 } from '../lib/crypto.mjs';
import { canonical, copyOf, hashOf, mth, parseRaw } from '../lib/encoding.mjs';
import { quoted } from '../lib/io.mjs';
import { certificateSignatureInput, checkpointAsSigned, checkpointIdOf, commitIdOf, commitLeafOf, keyStatementSignatureInput, roleSignatureInput } from '../lib/poi.mjs';
import { anchorQRCodeOf } from './trust-anchors.mjs';

const FILE     = 'POIPrices/trust-transitions.json', SHARED = 'POIPrices/trust-transition-shared.json';
const OPERATOR_CS = 'libs/WWCP_POI/WWCP_POI3/RoamingNetwork/RoamingNetworkOperator/RoamingNetworkOperator.cs';
const NETWORK  = 'CHARGY-POI-DEMO', OPERATOR = 'CHARGY-DEMO-RNO';
const FROM     = '2026-01-01T00:00:00.000Z', UNTIL = '2030-01-01T00:00:00.000Z';
const A        = 'Demo holder A', B = 'Demo holder B', C = 'Demo holder C';

const by       = (csharp, typescript) => ({ [CSHARP]: csharp, [TYPESCRIPT]: typescript });
const raw      = (text) => parseRaw(text);
const later    = (time, ms) => new Date(Date.parse(time) + ms).toISOString();
const changed  = (value, change) => { const copy = copyOf(value); return change(copy) ?? copy; };
const ed       = (seed) => ed25519(Buffer.alloc(32, seed).toString('hex'));
const ordinal  = (left, right) => left < right ? -1 : left > right ? 1 : 0;
const digestOf = (statement) => sha256(utf8(canonical({ '@context': CONTEXTS.keyStatement, ...without(statement, 'signatures') })));

/** The key of a seed, as an operator gives it. */
const keyOf    = (seed, holder, { notBefore = FROM, notAfter = UNTIL } = {}) => {
    const key  = coseKeyOf(ed(seed).publicKey);
    return { '@id': sha256(Buffer.from(key, 'base64')), key, holder, notBefore, notAfter };
};
const idOf     = (seed) => keyOf(seed, A)['@id'];

/** What a trust anchor says: its network, its URLs, the keys of each holder and how many holders must sign. */
const anchorAt = (qrCode) => {
    const map  = decodeCbor(fromBase45(qrCode.slice('WWCP/TA-2:'.length)));
    const hex  = (key) => Buffer.from(key).toString('hex');
    return { network: map['@id'], holders: map.keys.map(key => Array.isArray(key) ? key.map(hex) : [ hex(key) ]), minConsensus: map.minConsensus ?? 1, urls: map.urls };
};
const policyOf = (qrCode) => { const anchor = anchorAt(qrCode); return sha256(utf8(canonical({ ...anchor, urls: anchor.urls.map(url => new URL(url).href.replace(/\/+$/u, '')).sort(ordinal) }))); };

/** A trust anchor as its QR code: holders by their seeds. */
const anchorOf = (url, holders, minConsensus = 2, more = {}) =>
    anchorQRCodeOf({ '@id': NETWORK, '@context': 'https://open.charging.cloud/contexts/wwcp/roamingNetwork/trustAnchor/v2', urls: [ url ],
                     keys: holders.map(seeds => seeds.map(idOf).sort(ordinal)).sort((left, right) => ordinal(left[0], right[0])).map(ids => ids.length === 1 ? ids[0] : ids), ...(minConsensus === 1 ? {} : { minConsensus }), ...more });

/** An operator, its certificates in the order the content of a roaming network holds them in: of the @ids of the keys they certify (section 2). */
const inOrder    = (operator) => ({ ...operator, signingKeyCertificates: [ ...operator.signingKeyCertificates ].sort((left, right) => ordinal(left.signingKey['@id'], right.signingKey['@id'])) });

/** An operator: its identity keys [ seed, holder ], its signing keys [ seed, holder, seed of the identity key certifying it ]. */
const operatorOf = (identities, signing, { minConsensus = 2, statement = {}, signedBy = identities.map(([ seed ]) => seed), further = [], more = {} } = {}) => {
    const keys    = identities.map(([ seed, holder, valid ]) => keyOf(seed, holder, valid)).sort((left, right) => ordinal(left['@id'], right['@id']));
    const content = { roamingNetworkId: NETWORK, roamingNetworkOperatorId: OPERATOR, minConsensus, identityKeys: keys, signedAt: FROM, validUntil: UNTIL, ...statement };
    return inOrder({
        '@id': OPERATOR, name: { en: 'Chargy demo roaming operator' }, ...(minConsensus === 1 ? {} : { minConsensus }),
        identityKeys:           [ ...keys, ...further ].sort((left, right) => ordinal(left['@id'], right['@id'])),
        keyStatement:           { ...content, signatures: signedBy.map(seed => { const signature = { algorithm: 'Ed25519', keyId: idOf(seed) };
                                                                                return { ...signature, value: ed(seed).sign(keyStatementSignatureInput(content, signature)) }; }) },
        signingKeyCertificates: signing.map(([ seed, holder, identity ]) => { const certificate = { roamingNetworkOperatorId: OPERATOR, signingKey: keyOf(seed, holder), signedAt: FROM, algorithm: 'Ed25519', keyId: idOf(identity) };
                                                                             return { ...certificate, value: ed(identity).sign(certificateSignatureInput(certificate)) }; }),
        created: FROM, lastChange: FROM, ...more,
    });
};

/** A transition of the given content, signed by [ side, seed ] each. */
const SIGNERS  = [ [ 'old', 41 ], [ 'old', 43 ], [ 'new', 51 ], [ 'new', 53 ] ];
const inputOf  = (content, { side, algorithm, keyId }) => canonical({ ...without(content, 'signatures'), side, algorithm, keyId });
const signedBy = (content, signers) => ({ ...without(content, 'signatures'), signatures: signers.map(([ side, seed ]) => {
    const signature = { side, algorithm: 'Ed25519', keyId: idOf(seed) };
    return { ...signature, value: ed(seed).sign(inputOf(content, signature)) };
}) });

/**
 * POITrustTransitions/vectors.json, the next operator of its policy transitions giving its certificates in their order,
 * signed again by both quorums: as the run gives them, a transition is refused (decided on 2027-01-01, D112). What
 * WWCP_POI.TS and WWCP_POI3 share, byte for byte; the proof of the next version, which neither reads, stays as the run
 * has it, its operator out of order as well.
 */
function sharedTransitions(vectors) {
    const again = (transition) => {
        if (canonical(signedBy(transition, SIGNERS)) !== canonical(transition))
            fail('trust-transitions: a policy transition of POITrustTransitions/vectors.json signed here is not the one of the run');
        if (canonical(inOrder(transition.toOperator)) === canonical(transition.toOperator))
            fail('trust-transitions: POITrustTransitions/vectors.json gives the certificates of the next operator in their order');
        return signedBy({ ...transition, toOperator: inOrder(transition.toOperator) }, SIGNERS);
    };
    return { ...vectors, targetOperator: inOrder(vectors.targetOperator), policy: again(vectors.policy), invalidCertificate: again(vectors.invalidCertificate) };
}

/** A checkpoint of the given content, signed by the signing keys of the given seeds when it was made. */
const checkpointOf = (content, seeds = [ 42, 44 ]) => {
    const identified = { '@id': checkpointIdOf(content, 'sha256'), ...without(content, '@id', 'signatures') };
    return { ...identified, signatures: seeds.map(seed => {
        const signature = { role: 'roamingNetworkOperator', signer: OPERATOR, signedAt: content.createdAt, algorithm: 'Ed25519', keyId: idOf(seed) };
        return { ...signature, value: ed(seed).sign(roleSignatureInput(CONTEXTS.checkpointSignature, signature, 'checkpoint', checkpointAsSigned(identified))) };
    }) };
};

/** The genesis commit of the epoch a final checkpoint names (11.3). */
const genesisOf = (final, next = final.next) => {
    const content = { '@context': CONTEXTS.commit, roamingNetworkId: NETWORK, revision: 0, eTags: final.eTags, epoch: next.epoch, profiles: next.profiles };
    return { '@id': commitIdOf(content, next.profiles.identificationHash), ...content };
};

/** The first checkpoint of an epoch, of its genesis, naming the final checkpoint before (11.3). */
const firstOf  = (final, genesis, createdAt, seeds, more = {}) =>
    checkpointOf({ '@context': CONTEXTS.checkpoint, roamingNetworkId: NETWORK, epoch: genesis.epoch, sequence: 0, commitId: genesis['@id'], revision: 0, eTags: genesis.eTags,
                   commits: { '@merkleRoot': mth(hashOf('sha256'), [ commitLeafOf(genesis) ]).toString('hex'), '@size': 1 }, createdAt,
                   previous: { epoch: final.epoch, checkpointId: final['@id'], eTags: final.eTags }, ...more }, seeds);


// ---- The rows: a transition each, what it is refused for, and what of its control it changes

function scenario(vectors) {

    const rows      = [], operators = {}, anchors = {};
    const POLICY    = vectors.policy, EPOCH = vectors.epoch;
    const old       = vectors.operator, next = vectors.targetOperator;
    const at        = POLICY.signedAt;

    // What the run holds, made here again: the operators, their trust anchors, a transition of each kind and its checkpoints.
    const same      = (what, made, held) => { if (canonical(made) !== canonical(held)) fail(`trust-transitions: ${what} made here is not the one of ${SHARED}`); };
    const HERE      = 'https://poi.example/RNs/CHARGY-POI-DEMO', THERE = 'https://next.poi.example/RNs/CHARGY-POI-DEMO';
    const [ head, final ] = EPOCH.checkpoints;
    same('the operator',            operatorOf([ [ 41, A ], [ 43, B ] ], [ [ 42, A, 41 ], [ 44, B, 43 ] ]), old);
    same('the next operator',       operatorOf([ [ 51, A ], [ 53, B ] ], [ [ 52, A, 51 ], [ 54, B, 53 ] ]), next);
    same('the trust anchor',        anchorOf(HERE, [ [ 41 ], [ 43 ] ], 2, { name: decodeCbor(fromBase45(vectors.anchor.slice('WWCP/TA-2:'.length))).name }), vectors.anchor);
    same('the next trust anchor',   anchorOf(THERE, [ [ 51 ], [ 53 ] ]), vectors.targetAnchor);
    same('the policy transition',   signedBy(POLICY, SIGNERS), POLICY);
    same('the epoch transition',    signedBy(EPOCH, [ [ 'old', 41 ], [ 'old', 43 ], [ 'new', 41 ], [ 'new', 43 ] ]), EPOCH);
    same('the final checkpoint',    checkpointOf(without(final, '@id', 'signatures')), final);
    same('the genesis of epoch 2',  genesisOf(final), EPOCH.epochChange.genesis);
    same('its first checkpoint',    firstOf(final, genesisOf(final), EPOCH.epochChange.firstCheckpoint.createdAt, [ 42, 44 ]), EPOCH.epochChange.firstCheckpoint);
    same('the policy identity',     policyOf(vectors.anchor), POLICY.fromPolicyId);
    same('the key statement',       digestOf(old.keyStatement), POLICY.fromStatementDigest);

    operators.old = old;
    anchors.old   = vectors.anchor;

    /** A transition refused, and what of the control it changes: paths of the transition, `use` of the case. */
    const row       = (id, what, transition, paths, reason, more = {}) => rows.push({ id, what, transition, paths, reason, ...more });
    /** The policy transition, its content changed and signed again. */
    const policy    = (id, what, change, paths, reason, more = {}) => row(id, what, signedBy(changed(POLICY, change), more.signers ?? SIGNERS), [ ...paths, '/signatures' ], reason, more);
    /** The policy transition, its signatures changed alone. */
    const signature = (id, what, change, paths, reason, more = {}) => row(`signature-${id}`, what, changed(POLICY, one => { one.signatures = changed(one.signatures, change); }), paths.map(path => `/signatures${path}`), reason, more);
    const taken     = (id, what, transition, result = {}, more = {}) => rows.push({ id, what, transition, result, ...more });


    // ---- As it is read

    const EXCESSIVE = 'Unsupported or excessive trust transition', PREDECESSOR = 'Invalid predecessor of a trust transition';
    const NAMES     = 'A trust transition names the policy and statement it continues, and the anchor and operator it delegates to!';
    const SEQUENCE  = by('The sequence of a trust transition is an integer from 0 to 31!', "The property 'sequence' must be a whole number from 0 to 31!");
    const DIGEST    = '1f'.repeat(32), HUGE = raw('100000000000000000000');
    const without_  = (name) => (one) => without(one, name);

    row('array',                       'given in an array',                                         [ POLICY ],                                [ '' ],                'A trust transition must be a JSON object');
    policy('unknown-property',         'naming a property transitions do not have',                 one => { one.note = 'x'; },                [ '/note' ],           "A trust transition must not name the property 'note'!");
    policy('without-context',          'without its @context',                                      without_('@context'),                      [ '/@context' ],       EXCESSIVE);
    policy('another-context',          'of another version',                                        one => { one['@context'] = one['@context'].replace('/v1', '/v2'); }, [ '/@context' ], EXCESSIVE);

    for (const [ id, what, value, previous ] of [
             [ 'negative',       'of the sequence -1',                                                 -1 ],
             [ '32',             'of the sequence 32, the 33rd of a chain of 32 at most',              32, DIGEST ],
             [ 'text',           'whose sequence is the text "0"',                                     '0' ],
             [ 'decimal',        'whose sequence is 0.5',                                              raw('0.5') ],
             [ 'beyond-64-bit',  'whose sequence is 10^20, more than 64 bits hold',                    HUGE, DIGEST ],
             [ 'null',           'whose sequence is null',                                             null ] ])
        policy(`sequence-${id}`, what, one => { one.sequence = value; if (previous !== undefined) one.previous = previous; }, [ '/sequence', ...(previous === undefined ? [] : [ '/previous' ]) ], SEQUENCE);
    policy('without-sequence',         'without a sequence',                                        without_('sequence'),                      [ '/sequence' ],       SEQUENCE);
    policy('first-with-previous',      'the first of a chain, naming one before it',                one => { one.previous = DIGEST; },         [ '/previous' ],       PREDECESSOR);
    policy('first-with-previous-null', 'the first of a chain, giving null for the one before it',   one => { one.previous = null; },           [ '/previous' ],       PREDECESSOR);
    policy('second-without-previous',  'the second of a chain, not naming the first',               one => { one.sequence = 1; },              [ '/sequence' ],       PREDECESSOR);
    for (const [ id, what, value ] of [
             [ 'uppercase',      'naming the first in uppercase digits',                               'AB'.repeat(32) ],
             [ '62-digits',      'naming the first with 62 digits',                                    'ab'.repeat(31) ],
             [ 'line-feed',      'naming the first with a line feed behind its digits',                'ab'.repeat(32) + '\n' ],
             [ 'number',         'naming the first with a number',                                     1 ] ])
        policy(`previous-${id}`, `the second of a chain, ${what}`, one => { one.sequence = 1; one.previous = value; }, [ '/sequence', '/previous' ], PREDECESSOR);

    for (const name of [ 'signedAt', 'validUntil' ]) {
        const id = name.toLowerCase(), noTime = (typescript) => by(`The '${name}' must be an ISO 8601 timestamp!`, `The ${typescript}`);
        for (const [ form, what, text ] of [ [ 'without-ms', 'without milliseconds', POLICY[name].replace('.000Z', 'Z') ], [ 'with-offset', 'with an offset for its Z', POLICY[name].replace('Z', '+00:00') ] ])
            policy(`${id}-${form}`,    `whose ${name} is written ${what}`,                          one => { one[name] = text; },              [ `/${name}` ],        noTime(`timestamp '${name}' must be written as yyyy-MM-ddTHH:mm:ss.fffZ, not '${text}'!`));
        policy(`${id}-no-date`,        `whose ${name} is written of the 30th of February`,          one => { one[name] = '2027-02-30T00:00:00.000Z'; }, [ `/${name}` ], noTime(`timestamp '${name}' '2027-02-30T00:00:00.000Z' is no point in time!`));
        policy(`${id}-number`,         `whose ${name} is a number`,                                 one => { one[name] = 1; },                 [ `/${name}` ],        noTime(`property '${name}' must be a text!`));
        policy(`without-${id}`,        `without its ${name}`,                                       without_(name),                            [ `/${name}` ],        noTime(`property '${name}' must be a text!`));
    }
    policy('valid-until-before-signed', 'valid until 1 ms before it was signed',                    one => { one.validUntil = later(one.signedAt, -1); }, [ '/validUntil' ], 'Invalid transition validity');

    for (const name of [ 'fromPolicyId', 'fromStatementDigest', 'toAnchor' ]) {
        policy(`without-${name.toLowerCase()}`, `without its ${name}`,                              without_(name),                            [ `/${name}` ],        by(NAMES, `The property '${name}' must be a text!`));
        policy(`${name.toLowerCase()}-number`,  `whose ${name} is a number`,                        one => { one[name] = 1; },                 [ `/${name}` ],        by(NAMES, `The property '${name}' must be a text!`));
    }
    policy('toanchor-object',          'whose toAnchor is a trust anchor as JSON, not as the text of its QR code', one => { one.toAnchor = { '@id': NETWORK, urls: [ THERE ], keys: [ idOf(51), idOf(53) ], minConsensus: 2 }; }, [ '/toAnchor' ], by(NAMES, "The property 'toAnchor' must be a text!"));
    policy('toanchor-no-anchor',       'whose toAnchor is the URL of the network without keys',     one => { one.toAnchor = THERE; },          [ '/toAnchor' ],       'A trust anchor names the identity keys once: ?keys=…!', { read: true });
    policy('toanchor-cut-off',         'whose toAnchor lacks its last three characters',            one => { one.toAnchor = one.toAnchor.slice(0, -3); }, [ '/toAnchor' ], 'The QR code of a trust anchor is not Base45', { read: true });
    policy('without-tooperator',       'without its toOperator',                                    without_('toOperator'),                    [ '/toOperator' ],     by(NAMES, 'The target operator must be a JSON object!'));
    policy('tooperator-text',          'whose toOperator is the identification of the operator alone', one => { one.toOperator = OPERATOR; },  [ '/toOperator' ],     by(NAMES, 'The target operator must be a JSON object!'));
    row('without-signatures',          'without its signatures',                                    without(POLICY, 'signatures'),             [ '/signatures' ],     by('The signatures of a trust transition must be a JSON array!', 'Transition signatures must be a JSON array!'));
    row('signatures-object',           'giving one signature without an array',                     { ...POLICY, signatures: POLICY.signatures[0] }, [ '/signatures' ], by('The signatures of a trust transition must be a JSON array!', 'Transition signatures must be a JSON array!'));


    // ---- When it is accepted, and what it continues

    const INTERVAL  = 'Transition is expired, out of order or not accepted within its signed interval';
    const CONTINUES = 'Transition does not continue the exact authorized policy/network/operator';
    const second    = signedBy({ ...without(POLICY, 'signatures'), sequence: 1, previous: DIGEST }, SIGNERS);
    const once      = signedBy({ ...without(POLICY, 'signatures'), validUntil: at }, SIGNERS);
    const RESULT    = { };
    rows.push({ id: 'accepted-after-valid-until', what: 'accepted 1 ms after it is valid', transition: POLICY, paths: null, use: { acceptedAt: later(POLICY.validUntil, 1) }, reason: INTERVAL });
    taken('accepted-when-signed',      'accepted at the moment it was signed',                      POLICY, RESULT, { use: { acceptedAt: at } });
    taken('accepted-at-valid-until',   'accepted at the last moment it is valid',                   POLICY, RESULT, { use: { acceptedAt: POLICY.validUntil } });
    taken('valid-for-a-moment',        'valid until the moment it was signed, and accepted then',   once,   RESULT, { use: { acceptedAt: at } });
    taken('second',                    'the second of a chain, naming the digest of the first, as the verifier expects it', second, RESULT, { use: { sequence: 1, previous: DIGEST } });
    rows.push({ id: 'previous-of-another', what: 'the second of a chain, whose first is another one than it names', transition: second, paths: null, use: { sequence: 1, previous: '2e'.repeat(32) }, controlUse: { sequence: 1, previous: DIGEST }, reason: INTERVAL });

    policy('another-policy',           'continuing the policy it delegates to',                     one => { one.fromPolicyId = policyOf(one.toAnchor); },           [ '/fromPolicyId' ],        CONTINUES);
    policy('policy-uppercase',         'naming the policy it continues in uppercase digits',        one => { one.fromPolicyId = one.fromPolicyId.toUpperCase(); },   [ '/fromPolicyId' ],        CONTINUES);
    policy('another-statement',        'continuing the key statement it delegates to',              one => { one.fromStatementDigest = digestOf(next.keyStatement); }, [ '/fromStatementDigest' ], CONTINUES);
    policy('another-network',          'delegating to a trust anchor of another roaming network',   one => { one.toAnchor = anchorOf('https://next.poi.example/RNs/CHARGY-OTHER', [ [ 51 ], [ 53 ] ], 2, { '@id': 'CHARGY-OTHER' }); }, [ '/toAnchor' ], CONTINUES);
    policy('another-operator',         'delegating to an operator of another identification',       one => { one.toOperator['@id'] = 'CHARGY-OTHER-RNO'; },          [ '/toOperator/@id' ],      CONTINUES);

    // The operator it continues, which the verifier holds.
    const from      = (id, what, operator, reason, more = {}) => { operators[id] = operator; rows.push({ id: `from-${id}`, what: `whose operator before ${what}`, transition: POLICY, paths: null, use: { operator: id }, reason, ...more }); };
    from('without-key-statement',      'states no keys',                                            without(old, 'keyStatement'),              by('The previous operator states no keys!', 'A key statement must be a JSON object!'));
    from('of-another-statement',       'states other keys than the verifier trusts',                next,                                      by('The roaming network operator or its key statement differs from the one of the trust context!', 'The operator or key statement differs from the authorized trust context'), { read: true });
    from('certificate-broken',         'certifies its first signing key with a signature that does not verify', changed(old, one => { one.signingKeyCertificates[0].value = one.signingKeyCertificates[1].value; }), 'signature is invalid', { read: true });

    // The operator it delegates to.
    const to        = (id, what, operator, paths, reason, more = {}) => policy(`to-${id}`, `whose next operator ${what}`, one => { one.toOperator = operator; }, paths.map(path => `/toOperator${path}`), reason, { read: true, ...more });
    const NEXT      = [ [ 51, A ], [ 53, B ] ], NEXT_SIGNING = [ [ 52, A, 51 ], [ 54, B, 53 ] ];
    to('without-key-statement',        'states no keys',                                            without(next, 'keyStatement'),             [ '/keyStatement' ],   by('The target operator states no keys!', 'A key statement must be a JSON object!'), { read: false });
    to('statement-broken',             'gives a key statement of a signature that does not verify', changed(next, one => { one.keyStatement.signatures[0].value = one.keyStatement.signatures[1].value; }), [ '/keyStatement/signatures/0/value' ], 'signature is invalid');
    to('statement-of-one-holder',      'gives a key statement one of its two holders signed',       operatorOf(NEXT, NEXT_SIGNING, { signedBy: [ 51 ] }), [ '/keyStatement/signatures/1' ], 'The key statement is signed by trusted identity keys of 1 holder, not of 2!');
    to('statement-of-another-network', 'gives a key statement of another roaming network',          operatorOf(NEXT, NEXT_SIGNING, { statement: { roamingNetworkId: 'CHARGY-OTHER' } }), [ '/keyStatement/roamingNetworkId', '/keyStatement/signatures' ], by("The key statement is one of the roaming network 'CHARGY-OTHER', the trust anchor of 'CHARGY-POI-DEMO'!", 'The key statement belongs to another roaming network'));
    to('statement-signed-later',       'gives a key statement signed 1 ms after the transition',    operatorOf(NEXT, NEXT_SIGNING, { statement: { signedAt: later(at, 1) } }), [ '/keyStatement/signedAt', '/keyStatement/signatures' ], 'The key statement is not valid at');
    to('statement-ended',              'gives a key statement valid until 1 ms before the transition was signed', operatorOf(NEXT, NEXT_SIGNING, { statement: { validUntil: later(at, -1) } }), [ '/keyStatement/validUntil', '/keyStatement/signatures' ], 'The key statement is not valid at');
    to('of-other-keys',                'states none of the keys the trust anchor names',            old,                                       [ '/identityKeys', '/keyStatement', '/signingKeyCertificates' ], 'The key statement is signed by trusted identity keys of 0 holders, not of 2!');
    policy('anchor-of-other-keys',     'whose trust anchor names none of the keys of its next operator', one => { one.toAnchor = anchorOf(THERE, [ [ 41 ], [ 43 ] ]); }, [ '/toAnchor' ], 'The key statement is signed by trusted identity keys of 0 holders, not of 2!', { read: true });


    // The keys of either operator, read as those of one in the content of a roaming network (4.1, 8.6), and its certificates as strictly (decided on 2027-01-01).
    const GIVEN = "The given JSON representation of a roaming network operator is invalid: ", UNREAD = 'A signing key certificate requires the signingKey it certifies!';
    const OPERATOR_CONTEXT = quoted(OPERATOR_CS, 'https://open.charging.cloud/contexts/wwcp/roamingNetwork/operator/v1', 'the JSON-LD context of a roaming network operator');
    for (const [ id, what, change, path, reason, name ] of [
        [ 'signing-keys',               'names `signingKeys`, one its certificates certify as well',        one => { one.signingKeys = [ one.signingKeyCertificates[0].signingKey ]; }, '/signingKeys', () => 'The signing keys of a roaming network operator are those of its signingKeyCertificates!' ],
        [ 'identity-key-twice',         'gives its first identity key twice',                               one => { one.identityKeys.push(one.identityKeys[0]); },             '/identityKeys/2',                         (_one, side) =>
            side === 'from' ? `${GIVEN}An identity key of the roaming network operator '${OPERATOR}' must not be given twice!` : by(`${GIVEN}An identity key of the roaming network operator '${OPERATOR}' must not be given twice!`, 'A key of the Target identity keys must not be given twice!') ],
        [ 'identity-key-property-unknown', 'gives an identity key naming a property POI does not know',     one => { one.identityKeys[0].colour = 'blue'; },                    '/identityKeys/0/colour',                  one => `The public key '${one.identityKeys[0]['@id']}' must not name the property 'colour'!` ],
        [ 'identity-key-of-usages',     'gives an identity key naming what it signs, which a signing key alone does', one => { one.identityKeys[0].usages = [ 'party' ]; },     '/identityKeys/0/usages',                  one => `${GIVEN}The identity key '${one.identityKeys[0]['@id']}' of the roaming network operator '${OPERATOR}' names no usages: they are of signing keys!` ],
        [ 'certificate-signing-key-property-unknown', 'certifies a signing key naming a property POI does not know, signed without it', one => { one.signingKeyCertificates[0].signingKey.colour = 'blue'; }, '/signingKeyCertificates/0/signingKey/colour', () => UNREAD ],
        [ 'certificate-operator-spaces', 'is named with a space at both ends by its first certificate, signed without them', one => { one.signingKeyCertificates[0].roamingNetworkOperatorId = ` ${OPERATOR} `; }, '/signingKeyCertificates/0/roamingNetworkOperatorId', () => "Invalid 'roaming network operator identification'!" ],
        // Written otherwise than the content of a roaming network holds it (section 2), decided on 2027-01-01: in the words both refuse a version with, whatever path they name it by.
        [ 'identity-keys-out-of-order', 'gives its identity keys not in the order of their @ids',           one => { one.identityKeys.reverse(); },                             '/identityKeys',                           () => "identityKeys' is not written as the content holds it: its elements are in the order the content holds them in!", 'transition-operator-as-held' ],
        [ 'property-unknown',           'names a property POI does not know',                               one => { one.colour = 'blue'; },                                    '/colour',                                 () => "colour' is not written as the content holds it: the content leaves it out!", 'transition-operator-as-held' ],
        [ 'certificates-out-of-order',  'gives its certificates not in the order of the @ids of the keys they certify', one => { one.signingKeyCertificates.reverse(); },         '/signingKeyCertificates',                 () => "signingKeyCertificates' is not written as the content holds it: its elements are in the order the content holds them in!", 'transition-operator-as-held' ],
        [ 'context',                    'names its JSON-LD context, which an embedded object does not',     one => { one['@context'] = OPERATOR_CONTEXT; },                     '/@context',                               () => "is not written as the content holds it: embedded, an object names no JSON-LD context!", 'transition-operator-as-held' ],
    ]) {
        const more = name === undefined ? {} : { name };
        OPERATOR_CHANGES[id] = [ path ];
        from(id, what, changed(old, change), reason(old, 'from'), { read: true, ...more });
        to(id, what, changed(next, change), [ path ], reason(next, 'to'), more);
    }


    // ---- Its holders: no lower quorum, none split

    const REDUCES   = 'A trust transition must not silently reduce the required holder quorum', SPLITS = 'A transition splits a previously known holder';
    const QUORUMS   = 'Both old and new holder quorums must sign the trust transition';
    // A verifier that asks for three holders, whose next anchor and key statement ask for as many as given.
    const OF_THREE  = [ [ 41, A ], [ 43, B ], [ 191, C ] ], SIGNING_THREE = [ [ 42, A, 41 ], [ 44, B, 43 ], [ 192, C, 191 ] ];
    operators.three = operatorOf(OF_THREE, SIGNING_THREE, { minConsensus: 3 });
    anchors.three   = anchorOf(HERE, [ [ 41 ], [ 43 ], [ 191 ] ], 3);
    const asking    = (anchor, statement) => signedBy({ ...POLICY, fromPolicyId: policyOf(anchors.three), fromStatementDigest: digestOf(operators.three.keyStatement), toAnchor: anchorOf(THERE, [ [ 41 ], [ 43 ], [ 191 ] ], anchor),
                                                        toOperator: operatorOf(OF_THREE, SIGNING_THREE, { minConsensus: statement }) }, [ 41, 43, 191 ].flatMap(seed => [ [ 'old', seed ], [ 'new', seed ] ]));
    const ALL       = { requiredConsensus: 3, signedByOld: 3, signedByNext: 3 }, OF = { operator: 'three', anchor: 'three' };
    taken('three-holders',             'of three holders asking for all three, as before',          asking(3, 3), ALL, { use: OF });
    taken('anchor-of-two',             'of three holders, its next trust anchor asking for two of them, its key statement for three still', asking(2, 3), ALL, { use: OF });
    taken('statement-of-two',          'of three holders, its next key statement asking for two of them, its trust anchor for three still', asking(3, 2), ALL, { use: OF });
    row('quorum-of-two',               'of three holders, its next trust anchor and key statement asking for two of them instead of three', asking(2, 2), [ '/toAnchor', '/toOperator/minConsensus', '/toOperator/keyStatement', '/signatures' ], REDUCES, { control: 'three-holders', use: OF });
    const alone     = operatorOf([ [ 51, A ] ], [ [ 52, A, 51 ] ], { minConsensus: 1 });
    policy('quorum-of-one',            'its next policy one of a single holder instead of two',     one => { one.toAnchor = anchorOf(THERE, [ [ 51 ] ], 1); one.toOperator = alone; }, [ '/toAnchor', '/toOperator' ], REDUCES, { signers: SIGNERS.slice(0, 3) });
    const THREE     = [ ...NEXT, [ 193, C ] ];
    const toThree   = { ...POLICY, toAnchor: anchorOf(THERE, [ [ 51 ], [ 53 ], [ 193 ] ], 3), toOperator: operatorOf(THREE, [ ...NEXT_SIGNING, [ 194, C, 193 ] ], { minConsensus: 3 }) };
    const three     = signedBy(toThree, [ ...SIGNERS, [ 'new', 193 ] ]);
    taken('quorum-of-three',           'its next policy asking for three holders, all of whom signed', three, { requiredConsensus: 3, signedByNext: 3 });
    row('two-of-three',                'its next policy asking for three holders, two of whom signed', signedBy(toThree, SIGNERS), [ '/signatures/4' ], QUORUMS, { control: 'quorum-of-three' });

    // A verifier that knows a holder A of two keys.
    const TWO_KEYS  = [ [ 41, A ], [ 191, A ], [ 43, B ] ], OLD_SIGNING = [ [ 42, A, 41 ], [ 44, B, 43 ] ];
    operators.twoKeys = operatorOf(TWO_KEYS, OLD_SIGNING);
    anchors.twoKeys   = anchorOf(HERE, [ [ 41, 191 ], [ 43 ] ]);
    const ofTwoKeys = { ...POLICY, fromPolicyId: policyOf(anchors.twoKeys), fromStatementDigest: digestOf(operators.twoKeys.keyStatement), toAnchor: anchorOf(THERE, [ [ 41, 191 ], [ 43 ] ]), toOperator: operators.twoKeys };
    const OLD_AGAIN = [ [ 'old', 41 ], [ 'old', 43 ], [ 'new', 41 ], [ 'new', 43 ] ];
    const TWO       = { operator: 'twoKeys', anchor: 'twoKeys' };
    taken('holder-of-two-keys',        'its next trust anchor naming both keys of a holder as those of one holder still', signedBy(ofTwoKeys, OLD_AGAIN), RESULT, { use: TWO });
    row('holder-split',                'its next trust anchor and key statement naming the two keys of a holder as those of two holders', signedBy({ ...ofTwoKeys, toAnchor: anchorOf(THERE, [ [ 41 ], [ 191 ], [ 43 ] ]), toOperator: operatorOf([ [ 41, A ], [ 191, C ], [ 43, B ] ], OLD_SIGNING) }, OLD_AGAIN),
        [ '/toAnchor', '/toOperator/identityKeys', '/toOperator/keyStatement', '/signatures' ], SPLITS, { control: 'holder-of-two-keys', use: TWO });
    taken('holder-loses-a-key',        'its next trust anchor and key statement naming one of the two keys of a holder alone', signedBy({ ...ofTwoKeys, toAnchor: anchorOf(THERE, [ [ 191 ], [ 43 ] ]), toOperator: operatorOf([ [ 191, A ], [ 43, B ] ], [ [ 42, A, 191 ], [ 44, B, 43 ] ]) },
        [ [ 'old', 41 ], [ 'old', 43 ], [ 'new', 191 ], [ 'new', 43 ] ]), RESULT, { use: TWO });
    row('one-holder-with-two-keys',    'signed for the policy before with the two keys of one holder', signedBy(ofTwoKeys, [ [ 'old', 41 ], [ 'old', 191 ], [ 'new', 41 ], [ 'new', 43 ] ]), [ '/signatures/1' ], QUORUMS, { control: 'holder-of-two-keys', use: TWO });


    // ---- Its signatures

    const SIGNER    = 'Transition signer is not an authorized valid identity key', TEXTS = 'A transition signature names its side, algorithm, key and value as texts!';
    signature('text',                  'giving the value of its last signature alone',              list => { list[3] = list[3].value; },      [ '/3' ],              'A transition signature must be a JSON object');
    signature('unknown-property',      'its last signature naming its time',                        list => { list[3].signedAt = at; },        [ '/3/signedAt' ],     "A transition signature must not name the property 'signedAt'!");
    for (const name of [ 'side', 'algorithm', 'keyId', 'value' ])
        signature(`without-${name.toLowerCase()}`, `its last signature without its ${name}`,        list => { delete list[3][name]; },         [ `/3/${name}` ],      by(TEXTS, `The property '${name}' must be a text!`));
    signature('value-number',          'the value of its last signature a number',                  list => { list[3].value = 1; },            [ '/3/value' ],        by(TEXTS, "The property 'value' must be a text!"));
    row('signature-another-side',      'its last signature given for both sides',                   changed(POLICY, one => { const signature = { ...without(one.signatures[3], 'value'), side: 'both' }; one.signatures[3] = { ...signature, value: ed(53).sign(inputOf(one, signature)) }; }),
        [ '/signatures/3/side', '/signatures/3/value' ], 'Invalid transition signature side');
    signature('side-uppercase',        'the side of its last signature written NEW',                list => { list[3].side = 'NEW'; },         [ '/3/side' ],         'Invalid transition signature side');
    signature('of-the-other-side',     'its last signature one of the holder for the side before',  list => { list[3] = signedBy(POLICY, [ [ 'old', 53 ] ]).signatures[0]; list[3].side = 'new'; }, [ '/3/value' ], 'signature is invalid');
    signature('of-another-content',    'its last signature one of another transition',              list => { list[3].value = second.signatures[3].value; }, [ '/3/value' ], 'signature is invalid');
    row('signed-by-the-new-alone',     'signed by the holders of the next policy alone',            signedBy(POLICY, SIGNERS.slice(2)),        [ '/signatures' ],     QUORUMS);
    row('signed-by-the-old-alone',     'signed by the holders of the policy before alone',          signedBy(POLICY, SIGNERS.slice(0, 2)),     [ '/signatures' ],     QUORUMS);
    row('toanchor-changed-once-signed', 'the URL of the trust anchor it delegates to changed after both quorums signed', { ...POLICY, toAnchor: anchorOf('https://other.poi.example/RNs/CHARGY-POI-DEMO', [ [ 51 ], [ 53 ] ]) }, [ '/toAnchor' ], 'signature is invalid');
    signature('none',                  'signed by nobody',                                          () => [],                                  [ '' ],                QUORUMS);
    const extra     = (id, what, signers, paths, reason, more) => row(`signature-${id}`, what, signedBy(POLICY, signers), paths, reason, more);
    extra('unknown-key',               'signed a fifth time with a key neither operator gives',     [ ...SIGNERS, [ 'new', 196 ] ],            [ '/signatures/4' ],   SIGNER);
    extra('old-key-as-new',            'signed a fifth time by a holder of the policy before, for the next one', [ ...SIGNERS, [ 'new', 41 ] ], [ '/signatures/4' ],   SIGNER);
    extra('new-key-as-old',            'signed a fifth time by a holder of the next policy, for the one before', [ ...SIGNERS, [ 'old', 51 ] ], [ '/signatures/4' ],   SIGNER);
    extra('signing-key',               'signed a fifth time with the signing key of a holder, which is no identity key', [ ...SIGNERS, [ 'new', 52 ] ], [ '/signatures/4' ], SIGNER);
    extra('one-holder-twice',          'signed for the next policy twice by one holder',            [ ...SIGNERS.slice(0, 3), [ 'new', 51 ] ], [ '/signatures/3' ],   QUORUMS);
    taken('signature-repeated',        'its first signature given twice',                           signedBy(POLICY, [ ...SIGNERS, [ 'old', 41 ] ]));
    // A further identity key of the next operator, which its trust anchor does not name.
    const withKey   = (valid) => ({ ...POLICY, toOperator: operatorOf(NEXT, NEXT_SIGNING, { further: [ keyOf(195, A, valid) ] }) });
    taken('signature-of-an-untrusted-key', 'signed a fifth time with an identity key of the next operator its trust anchor does not name: counted for nothing', signedBy(withKey(), [ ...SIGNERS, [ 'new', 195 ] ]));
    row('signature-untrusted-key-alone', 'signed for the next policy by one holder and with a key its trust anchor does not name', signedBy(withKey(), [ ...SIGNERS.slice(0, 3), [ 'new', 195 ] ]), [ '/signatures/3', '/signatures/4' ], QUORUMS, { control: 'signature-of-an-untrusted-key' });
    row('signature-key-not-yet-valid', 'signed a fifth time with a key valid from 1 ms after the transition was signed', signedBy(withKey({ notBefore: later(at, 1) }), [ ...SIGNERS, [ 'new', 195 ] ]), [ '/toOperator/identityKeys', '/signatures' ], SIGNER, { control: 'signature-of-an-untrusted-key' });
    row('signature-key-ended',         'signed a fifth time with a key valid until 1 ms before the transition was signed', signedBy(withKey({ notAfter: later(at, -1) }), [ ...SIGNERS, [ 'new', 195 ] ]), [ '/toOperator/identityKeys', '/signatures' ], SIGNER, { control: 'signature-of-an-untrusted-key' });

    const algorithm = (id, what, name, reason) => row(`signature-algorithm-${id}`, `its last signature ${what}`, changed(POLICY, one => { const signature = { ...without(one.signatures[3], 'value'), algorithm: name }; one.signatures[3] = { ...signature, value: ed(53).sign(inputOf(one, signature)) }; }),
                                                      [ '/signatures/3/algorithm', '/signatures/3/value' ], reason);
    algorithm('unknown',               'naming the algorithm Ed25518',                              'Ed25518', "Unknown or noncanonical signature algorithm 'Ed25518'!");
    algorithm('lowercase',             'naming its algorithm in lowercase',                         'ed25519', "Unknown or noncanonical signature algorithm 'ed25519'!");
    algorithm('of-another-key',        'naming ES256 for an Ed25519 key',                           'ES256',   by('Invalid signature', "The algorithm 'ES256' needs an elliptic curve key with x and y!"));
    const STANDARD  = 'The signature value must be nonempty canonical standard Base64!', BASE64 = by('A signature must be nonempty canonical Base64!', STANDARD);
    signature('value-empty',           'the value of its last signature empty',                     list => { list[3].value = ''; },           [ '/3/value' ],        BASE64);
    signature('value-unpadded',        'the value of its last signature without its padding',       list => { list[3].value = list[3].value.replace(/=+$/u, ''); }, [ '/3/value' ], by('Invalid signature', STANDARD));
    signature('value-with-a-space',    'the value of its last signature with a space at its end',   list => { list[3].value += ' '; },         [ '/3/value' ],        BASE64);
    signature('value-url-alphabet',    'the value of its first signature in the alphabet of URLs',  list => { const index = list.findIndex(item => /[+/]/u.test(item.value)); list[index].value = list[index].value.replaceAll('+', '-').replaceAll('/', '_'); }, [ `/${POLICY.signatures.findIndex(item => /[+/]/u.test(item.value))}/value` ], by('Invalid signature', STANDARD));


    // ---- The checkpoints it carries

    const checkpoints = (id, what, list, paths, reason, more = {}) => policy(`checkpoints-${id}`, what, one => { one.checkpoints = list; }, paths.map(path => `/checkpoints${path}`), reason, { control: 'with-a-checkpoint', ...more });
    taken('without-checkpoints',       'without checkpoints',                                       signedBy(without(POLICY, 'checkpoints'), SIGNERS));
    taken('no-checkpoint',             'its array of checkpoints empty',                            signedBy({ ...POLICY, checkpoints: [] }, SIGNERS));
    taken('with-a-checkpoint',         'carrying a checkpoint of epoch 1',                          signedBy({ ...POLICY, checkpoints: [ head ] }, SIGNERS));
    checkpoints('object',              'giving its one checkpoint without an array',                head,                                      [ '' ],                'Transition checkpoints must be a JSON array');
    checkpoints('null',                'giving null for its checkpoints',                           null,                                      [ '' ],                'Transition checkpoints must be a JSON array');
    checkpoints('text',                'giving the identification of its checkpoint alone',         [ head['@id'] ],                           [ '/0' ],              by('A transition checkpoint must be a JSON object!', 'A checkpoint must be a JSON object!'));
    checkpoints('changed',             'its checkpoint naming another revision than it is identified by', [ { ...head, revision: 1 } ],        [ '/0/revision' ],     'is not the one of its content', { read: true });
    const headOf    = (more, seeds) => checkpointOf({ ...without(head, '@id', 'signatures'), ...more }, seeds);
    const LACKS     = 'Historical checkpoint lacks the locally required RNO/witness quorum';
    checkpoints('of-one-holder',       'its checkpoint signed by one of the two holders',           [ headOf({}, [ 42 ]) ],                    [ '/0/signatures/1' ], LACKS);
    checkpoints('of-the-next-operator', 'its checkpoint signed by the operator it delegates to',    [ headOf({}, [ 52, 54 ]) ],                [ '/0/signatures' ],   LACKS);
    checkpoints('of-another-network',  'its checkpoint one of another roaming network',             [ headOf({ roamingNetworkId: 'CHARGY-OTHER' }) ], [ '/0' ],       'Foreign or future checkpoint');
    checkpoints('before-the-statement', 'its checkpoint created 1 ms before the key statement was signed', [ headOf({ createdAt: later(FROM, -1) }) ], [ '/0' ],        'The key statement is not valid at');
    checkpoints('of-epoch-2',          'its checkpoint the first one of epoch 2',                   [ EPOCH.epochChange.firstCheckpoint ],     [ '/0' ],              'The checkpoint epoch has no verified transition from the local policy');
    checkpoints('one-of-two-broken',   'carrying a second checkpoint, signed by one of the two holders', [ head, changed(final, one => { one.signatures.pop(); }) ], [ '/1' ], LACKS);


    // ---- The next epoch it opens

    const otherTags = final.eTags.map(([ format, hash, encoding ]) => [ format, hash, encoding, sha256(utf8(`trust-transitions, another version, ${format}`)) ]);
    const EPOCH_SIGNERS = OLD_AGAIN, first = EPOCH.epochChange.firstCheckpoint, genesis = EPOCH.epochChange.genesis, firstAt = first.createdAt;
    const epoch     = (id, what, change, paths, reason, more = {}) => row(`epoch-${id}`, `opening epoch 2, ${what}`, signedBy(changed(EPOCH, change), EPOCH_SIGNERS), [ ...paths, '/signatures' ], reason, { control: 'epoch', ...more });
    const begins    = (id, what, more, seeds, reason, options = {}) => epoch(`first-${id}`, `its first checkpoint ${what}`, one => { one.epochChange.firstCheckpoint = firstOf(final, genesis, more.createdAt ?? firstAt, seeds, more); },
                                                                              options.within ?? [ '/epochChange/firstCheckpoint' ], reason, options);
    const EXACT     = 'The next epoch must start from the exact deterministic genesis and final checkpoint', FINAL = 'An epoch transition needs the signed final checkpoint';
    const GIVES     = 'An epoch change gives the genesis commit and the first checkpoint of the next epoch!';
    const BOTH      = [ 42, 44 ];
    taken('epoch',                     'opening epoch 2: the final checkpoint of epoch 1, the genesis commit of epoch 2 and its first checkpoint', EPOCH, { epoch: 2, signedByNext: 2 });
    epoch('null',                      'giving null for its epochChange',                           one => { one.epochChange = null; },        [ '/epochChange' ],    'An epoch change must be a JSON object');
    epoch('text',                      'giving the genesis commit by its identification alone',     one => { one.epochChange = genesis['@id']; }, [ '/epochChange' ], 'An epoch change must be a JSON object');
    epoch('unknown-property',          'its epochChange naming the final checkpoint as well',       one => { one.epochChange.final = final['@id']; }, [ '/epochChange/final' ], "An epoch change must not name the property 'final'!");
    epoch('without-genesis',           'without its genesis commit',                                one => { delete one.epochChange.genesis; }, [ '/epochChange/genesis' ], by(GIVES, 'A commit must be a JSON object!'));
    epoch('without-first-checkpoint',  'without its first checkpoint',                              one => { delete one.epochChange.firstCheckpoint; }, [ '/epochChange/firstCheckpoint' ], by(GIVES, 'A checkpoint must be a JSON object!'));
    epoch('without-checkpoints',       'without the final checkpoint of epoch 1',                   one => { one.checkpoints = []; },          [ '/checkpoints' ],    FINAL);
    epoch('without-final',             'with a checkpoint of epoch 1 which is not the final one',   one => { one.checkpoints = [ head ]; },    [ '/checkpoints/1' ],  FINAL);
    epoch('final-not-last',            'the final checkpoint of epoch 1 not the last one it gives', one => { one.checkpoints.reverse(); },     [ '/checkpoints' ],    FINAL);
    epoch('genesis-of-epoch-1',        'its genesis commit the one of no epoch',                    one => { one.epochChange.genesis = (({ '@id': _, ...content }) => ({ '@id': commitIdOf(content, 'sha256'), ...content }))(without(genesis, 'epoch', 'profiles')); }, [ '/epochChange/genesis' ], EXACT);
    epoch('genesis-of-other-etags',    'its genesis commit of another version than the final checkpoint', one => { one.epochChange.genesis = genesisOf({ ...final, eTags: otherTags }); }, [ '/epochChange/genesis' ], EXACT);
    epoch('genesis-changed',           'its genesis commit naming another revision than it is identified by', one => { one.epochChange.genesis.revision = 1; }, [ '/epochChange/genesis/revision' ], 'is not the one of its content', { read: true });

    const link      = { epoch: 1, checkpointId: final['@id'], eTags: final.eTags };
    begins('of-another-network',       'one of another roaming network',                            { roamingNetworkId: 'CHARGY-OTHER' },      BOTH,                  EXACT);
    begins('of-another-commit',        'one of another commit',                                     { commitId: sha256(utf8('trust-transitions, another commit')) }, BOTH, EXACT);
    begins('of-revision-1',            'of the revision 1',                                         { revision: 1 },                           BOTH,                  EXACT);
    begins('of-other-etags',           'of the ETags of another version',                           { eTags: otherTags },                      BOTH,                  EXACT);
    begins('of-epoch-3',               'one of epoch 3',                                            { epoch: 3, previous: { ...link, epoch: 2 } },                              BOTH,                  EXACT);
    begins('after-another-checkpoint', 'naming another final checkpoint',                           { previous: { ...link, checkpointId: head['@id'] } }, BOTH,       EXACT);
    begins('after-other-etags',        'naming other ETags of the final checkpoint',                { previous: { ...link, eTags: otherTags } }, BOTH,                EXACT);
    epoch('first-of-sequence-1',       'its first checkpoint the second one of epoch 2',            one => { one.epochChange.firstCheckpoint = checkpointOf({ ...without(first, '@id', 'signatures', 'previous'), sequence: 1, previousId: first['@id'] }); }, [ '/epochChange/firstCheckpoint' ], EXACT);

    const TIMES     = 'Invalid epoch-transition checkpoint times';
    begins('before-the-final',         'created 1 ms before the final one of epoch 1',              { createdAt: later(final.createdAt, -1) }, BOTH,                  TIMES);
    begins('after-the-transition',     'created 1 ms after the transition was signed',              { createdAt: later(EPOCH.signedAt, 1) },   BOTH,                  TIMES);
    taken('epoch-first-with-the-final', 'opening epoch 2, its first checkpoint created with the final one of epoch 1', signedBy(changed(EPOCH, one => { one.epochChange.firstCheckpoint = firstOf(final, genesis, final.createdAt, BOTH); }), EPOCH_SIGNERS), { epoch: 2 });
    taken('epoch-first-with-the-transition', 'opening epoch 2, its first checkpoint created when the transition was signed', signedBy(changed(EPOCH, one => { one.epochChange.firstCheckpoint = firstOf(final, genesis, EPOCH.signedAt, BOTH); }), EPOCH_SIGNERS), { epoch: 2 });

    const finally_  = (more) => checkpointOf({ ...without(final, '@id', 'signatures'), ...more });
    const opens     = (given, { createdAt = firstAt, seeds = BOTH } = {}) => (one) => { const start = genesisOf(given); one.checkpoints = [ head, given ]; one.epochChange = { genesis: start, firstCheckpoint: firstOf(given, start, createdAt, seeds) }; };
    epoch('final-after-the-transition', 'the final checkpoint of epoch 1 created 1 ms after the transition was signed', opens(finally_({ createdAt: later(EPOCH.signedAt, 1) }), { createdAt: later(EPOCH.signedAt, 1) }), [ '/checkpoints/1', '/epochChange/firstCheckpoint' ], 'The final checkpoint postdates the transition');
    epoch('of-number-3',               'its final checkpoint naming epoch 3 as the next one',       opens(finally_({ next: { ...final.next, epoch: 3 } })), [ '/checkpoints/1', '/epochChange' ], 'of the epoch 1 names the epoch 3, not the next one!', { read: true });

    const ONLY      = (count) => by(`The epoch-transition checkpoint is signed by ${count} holder(s) of the roaming network operator only!`, `epoch-transition checkpoint is signed by ${count} holder(s) of the roaming network operator only`);
    const NO_KEY    = (seed) => `The key '${idOf(seed)}' is no signing key a trusted identity key of its holder certifies!`;
    begins('of-one-holder',            'signed by one of the two holders',                          {}, [ 42 ],                                                       ONLY(1), { within: [ '/epochChange/firstCheckpoint/signatures/1' ] });
    begins('unsigned',                 'signed by nobody',                                          {}, [],                                                           ONLY(0), { within: [ '/epochChange/firstCheckpoint/signatures' ] });
    begins('of-unknown-keys',          'signed by the operator of another policy as well',          {}, [ 42, 44, 52 ],                                               by(NO_KEY(52), NO_KEY(52).replace('The', 'the').slice(0, -1)), { within: [ '/epochChange/firstCheckpoint/signatures/2' ] });
    epoch('first-broken',              'its first checkpoint of a signature that does not verify',  one => { one.epochChange.firstCheckpoint.signatures[1].value = one.epochChange.firstCheckpoint.signatures[0].value; }, [ '/epochChange/firstCheckpoint/signatures/1/value' ], 'signature is invalid');
    epoch('first-of-no-algorithm',     'its first checkpoint signed in Ed25519 alone, where the next epoch accepts ES256 alone', opens(finally_({ next: { ...final.next, profiles: { ...final.next.profiles, signatureAlgorithms: [ 'ES256' ] } } })), [ '/checkpoints/1', '/epochChange' ], ONLY(0));

    // Policy and epoch at once: the next operator signs the first checkpoint, made when the transition was signed.
    const together  = (createdAt, seeds) => signedBy({ ...EPOCH, toAnchor: vectors.targetAnchor, toOperator: next, epochChange: { genesis, firstCheckpoint: firstOf(final, genesis, createdAt, seeds) } }, SIGNERS);
    taken('policy-and-epoch',          'opening epoch 2 and delegating to another policy, the next operator signing the first checkpoint, made when the transition was signed', together(EPOCH.signedAt, [ 52, 54 ]), { epoch: 2 });
    row('policy-and-epoch-apart',      'opening epoch 2 and delegating to another policy, the first checkpoint made 1 ms before the transition was signed', together(later(EPOCH.signedAt, -1), [ 52, 54 ]), [ '/epochChange/firstCheckpoint', '/signatures' ], 'A combined policy/epoch handoff must activate at its first checkpoint time', { control: 'policy-and-epoch' });
    row('policy-and-epoch-old-keys',   'opening epoch 2 and delegating to another policy, the operator before signing the first checkpoint', together(EPOCH.signedAt, BOTH), [ '/epochChange/firstCheckpoint/signatures', '/signatures' ], by(NO_KEY(42), NO_KEY(42).replace('The', 'the').slice(0, -1)), { control: 'policy-and-epoch' });

    return { rows, operators, anchors, policy: POLICY };

}


// ---- What a transition gives, calculated of the documents (13.3), in the words of WWCP_POI3

const TIMESTAMP  = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/u, HEX64 = /^[0-9a-f]{64}$/u;
const isObject   = (value) => value !== null && typeof value === 'object' && !Array.isArray(value);
const plain      = (value) => JSON.parse(canonical(value));
const PROPERTIES = [ '@context', 'sequence', 'previous', 'fromPolicyId', 'fromStatementDigest', 'toAnchor', 'toOperator', 'signedAt', 'validUntil', 'checkpoints', 'epochChange', 'signatures' ];
const validAt    = (key, time) => (key.notBefore === undefined || key.notBefore <= time) && (key.notAfter === undefined || time <= key.notAfter);
const rawKeyOf   = (key) => Buffer.from(key.key, 'base64').subarray(8).toString('base64');
const consensusOf = (anchor, operator) => Math.max(anchor.minConsensus, operator.keyStatement.minConsensus);

function transitionControl(transition, { anchor: qrCode, operator, acceptedAt, sequence, previous }) {

    const refuse = (reason) => { throw new RangeError(reason); };
    const only   = (value, names, what) => { for (const name of Object.keys(value)) if (!names.includes(name)) refuse(`${what} must not name the property '${name}'!`); };

    if (!isObject(transition))                                           refuse('A trust transition must be a JSON object!');
    only(transition, PROPERTIES, 'A trust transition');
    if (transition['@context'] !== 'https://open.charging.cloud/contexts/wwcp/trustTransition/v1' || Buffer.byteLength(JSON.stringify(transition, null, 2), 'utf8') > 2_097_152)
        refuse('Unsupported or excessive trust transition!');
    const number = transition.sequence;
    if (!Number.isInteger(number) || number < 0 || number > 31)                                  refuse('The sequence of a trust transition is an integer from 0 to 31!');
    if ((transition.previous !== undefined) !== (number > 0) || (transition.previous !== undefined && !(typeof transition.previous === 'string' && transition.previous.length === 64 && HEX64.test(transition.previous))))
        refuse('Invalid predecessor of a trust transition!');
    for (const name of [ 'signedAt', 'validUntil' ])
        if (typeof transition[name] !== 'string' || !TIMESTAMP.test(transition[name]) || new Date(Date.parse(transition[name])).toISOString() !== transition[name])
            refuse(`The '${name}' must be an ISO 8601 timestamp!`);
    if (transition.validUntil < transition.signedAt)                     refuse('Invalid transition validity!');
    if ([ 'fromPolicyId', 'fromStatementDigest', 'toAnchor' ].some(name => typeof transition[name] !== 'string') || !isObject(transition.toOperator))
        refuse('A trust transition names the policy and statement it continues, and the anchor and operator it delegates to!');
    if (!Array.isArray(transition.signatures))                           refuse('The signatures of a trust transition must be a JSON array!');

    const from = anchorAt(qrCode), to = anchorAt(transition.toAnchor), signedAt = transition.signedAt;
    if (acceptedAt < signedAt || acceptedAt > transition.validUntil || number !== sequence || transition.previous !== previous)
        refuse('Transition is expired, out of order or not accepted within its signed interval!');
    if (operator.keyStatement === undefined && transition.fromPolicyId === policyOf(qrCode))
        refuse('The previous operator states no keys!');
    if (transition.fromPolicyId !== policyOf(qrCode) || transition.fromStatementDigest !== digestOf(operator.keyStatement) || to.network !== from.network || transition.toOperator['@id'] !== operator['@id'])
        refuse('Transition does not continue the exact authorized policy/network/operator!');
    if (transition.toOperator.keyStatement === undefined)                refuse('The target operator states no keys!');

    const required = consensusOf(from, operator), nextRequired = consensusOf(to, transition.toOperator);
    if (nextRequired < required)                                         refuse('A trust transition must not silently reduce the required holder quorum!');
    if (from.holders.some(holder => to.holders.filter(group => group.some(id => holder.includes(id))).length > 1))
        refuse('A transition splits a previously known holder!');

    const signedFor = { old: new Set(), new: new Set() };
    for (const signature of transition.signatures) {
        if (!isObject(signature))                                        refuse('A transition signature must be a JSON object!');
        only(signature, [ 'side', 'algorithm', 'keyId', 'value' ], 'A transition signature');
        if ([ 'side', 'algorithm', 'keyId', 'value' ].some(name => typeof signature[name] !== 'string'))
            refuse('A transition signature names its side, algorithm, key and value as texts!');
        if (signedFor[signature.side] === undefined)                     refuse('Invalid transition signature side!');
        const [ of, holders ] = signature.side === 'old' ? [ operator, from.holders ] : [ transition.toOperator, to.holders ];
        const key = [ ...of.keyStatement.identityKeys, ...of.identityKeys ].find(item => item['@id'] === signature.keyId);
        if (key === undefined || !validAt(key, signedAt))                refuse('Transition signer is not an authorized valid identity key!');
        if (signature.algorithm.toLowerCase() !== 'ed25519' && signature.algorithm !== 'ES256' || signature.algorithm === 'ed25519')
            refuse(`Unknown or noncanonical signature algorithm '${signature.algorithm}'!`);
        if (!/^[A-Za-z0-9+/ ]*=*\s*$/u.test(signature.value) || signature.value.replaceAll(' ', '').length % 4 !== 0)
            refuse('Invalid signature: no Base64');
        if (signature.value === '' || Buffer.from(signature.value, 'base64').toString('base64') !== signature.value)
            refuse('A signature must be nonempty canonical Base64!');
        if (signature.algorithm !== 'Ed25519' || !ed25519Verify(rawKeyOf(key), inputOf(transition, signature), signature.value))
            refuse('Invalid signature: The signature is invalid!');
        const holder = holders.findIndex(group => group.includes(signature.keyId));
        if (holder >= 0)
            signedFor[signature.side].add(holder);
    }
    if (signedFor.old.size < required || signedFor.new.size < nextRequired)
        refuse('Both old and new holder quorums must sign the trust transition!');

    /** The holders whose certified signing keys signed a checkpoint, of the given algorithms; `strict` refuses any other signature. */
    const holdersOf = (checkpoint, of, holders, algorithms, strict) => {
        const found = new Set();
        for (const signature of checkpoint.signatures.filter(item => algorithms.length === 0 || algorithms.includes(item.algorithm))) {
            const certificate = of.signingKeyCertificates.find(item => item.signingKey['@id'] === signature.keyId && validAt(item.signingKey, signature.signedAt));
            const holder      = certificate === undefined ? -1 : holders.findIndex(group => group.includes(certificate.keyId));
            const verifies    = holder >= 0 && ed25519Verify(rawKeyOf(certificate.signingKey), roleSignatureInput(CONTEXTS.checkpointSignature, signature, 'checkpoint', checkpointAsSigned(checkpoint)), signature.value);
            if (strict && holder < 0)
                refuse(`The key '${signature.keyId}' is no signing key a trusted identity key of its holder certifies!`);
            if (strict && !verifies)
                refuse('The signature is invalid!');
            if (verifies)
                found.add(holder);
        }
        return found;
    };

    if (transition.checkpoints !== undefined && !Array.isArray(transition.checkpoints))
        refuse('Transition checkpoints must be a JSON array!');
    for (const checkpoint of transition.checkpoints ?? []) {
        if (!isObject(checkpoint))                                       refuse('A transition checkpoint must be a JSON object!');
        if (checkpoint.createdAt < operator.keyStatement.signedAt)       refuse(`The key statement is not valid at ${checkpoint.createdAt}!`);
        if (checkpoint.roamingNetworkId !== from.network)                refuse('Foreign or future checkpoint!');
        if (checkpoint.epoch !== 1)                                      refuse('The checkpoint epoch has no verified transition from the local policy!');
        if (holdersOf(checkpoint, operator, from.holders, [], false).size < required)
            refuse('Historical checkpoint lacks the locally required RNO/witness quorum!');
    }

    let epoch = 1;
    if (transition.epochChange !== undefined) {
        const change = transition.epochChange, final = transition.checkpoints?.at(-1);
        if (!isObject(change))                                           refuse('An epoch change must be a JSON object!');
        only(change, [ 'genesis', 'firstCheckpoint' ], 'An epoch change');
        if (final?.next === undefined)                                   refuse('An epoch transition needs the signed final checkpoint!');
        if (final.createdAt > signedAt)                                  refuse('The final checkpoint postdates the transition!');
        if (change.genesis === undefined || change.firstCheckpoint === undefined)
            refuse('An epoch change gives the genesis commit and the first checkpoint of the next epoch!');
        const genesis = genesisOf(final), first = change.firstCheckpoint;
        if (change.genesis['@id'] !== genesis['@id'] || first.roamingNetworkId !== from.network || first.commitId !== genesis['@id'] || first.revision !== 0 || first.sequence !== 0 || first.epoch !== genesis.epoch ||
            canonical(first.eTags) !== canonical(genesis.eTags) || canonical(first.previous ?? null) !== canonical({ epoch: final.epoch, checkpointId: final['@id'], eTags: final.eTags }))
            refuse('The next epoch must start from the exact deterministic genesis and final checkpoint!');
        if ((policyOf(transition.toAnchor) !== transition.fromPolicyId || digestOf(transition.toOperator.keyStatement) !== transition.fromStatementDigest) && first.createdAt !== signedAt)
            refuse('A combined policy/epoch handoff must activate at its first checkpoint time!');
        if (first.createdAt < final.createdAt || first.createdAt > signedAt)
            refuse('Invalid epoch-transition checkpoint times!');
        for (const algorithms of [ [], final.next.profiles.signatureAlgorithms ]) {
            const holders = holdersOf(first, transition.toOperator, to.holders, algorithms, true);
            if (holders.size < nextRequired)
                refuse(`The epoch-transition checkpoint is signed by ${holders.size} holder(s) of the roaming network operator only!`);
        }
        epoch = final.next.epoch;
    }

    return { requiredConsensus: nextRequired, signedByOld: signedFor.old.size, signedByNext: signedFor.new.size, policyId: policyOf(transition.toAnchor), epoch };

}


// ---- The document and its vectors

let made;

/** The document: the transitions by the ids of their rows, and the operators and trust anchors they continue. */
function trustTransitionDocument(vectors) {
    made = scenario(vectors);
    return { policy: made.policy, operators: made.operators, anchors: made.anchors, transitions: Object.fromEntries(made.rows.map(({ id, transition }) => [ id, transition ])) };
}

function trustTransitionVectors({ accept, refuse, ref, basis, deviation, acceptedAt }) {

    quoted(SPEC, '- `signedAt` ≤ `acceptedAt` ≤ `validUntil`, `transition.sequence == sequence`, `transition.previous == previous`;', 'when a transition is accepted, 13.3');
    quoted(SPEC, 'hexadecimal digits for `sequence` > `0`. `signedAt` and `validUntil` are written as in 5.4, anything else is', 'how the times of a transition are written, 13.3');
    quoted(SPEC, '`basis.requiredConsensus`, and keys belonging to one holder entry of `basis.authorizedAnchor.holders`', 'that no quorum is reduced and no holder split, 13.3');
    quoted(SPEC, '- **Checkpoints and epoch handoff:** `checkpoints` MAY be absent, anything else than an array, `null` included, MUST be', 'the checkpoints of a transition, 13.3');
    quoted(SPEC, '`firstCheckpoint` MUST have `roamingNetworkId == basis.roamingNetworkId`, `sequence` `0`,', 'the roaming network of the first checkpoint of an epoch, 13.3');
    quoted(SPEC, '`keyStatementDigest` changes between `basis` and `next`, `firstCheckpoint.createdAt` MUST equal', 'when a policy and an epoch change at once, 13.3');

    quoted(SPEC, 'both operators MUST be written as the content of a roaming network holds them, embedded (section 2, "Written forms"),', 'how the operators of a transition are written, 13.3');

    const { rows, operators, anchors, policy } = made;
    const useOf   = ({ use = {} }) => ({ operator: 'old', anchor: 'old', acceptedAt, sequence: 0, ...use });
    const caseOf  = (pointer, use) => ({ trust: { anchor: ref(FILE, `/anchors/${use.anchor}`), keyStatement: ref(FILE, `/operators/${use.anchor}/keyStatement`), at: acceptedAt, context: 'current' },
                                         operator: ref(FILE, `/operators/${use.operator}`), transition: ref(FILE, pointer), acceptedAt: use.acceptedAt, sequence: use.sequence, ...(use.previous === undefined ? {} : { previous: use.previous }) });
    const control = (transition, use) => { try { return transitionControl(plain(transition), { ...use, anchor: anchors[use.anchor], operator: plain(operators[use.operator]) }); } catch (error) { if (error instanceof RangeError) return error.message; throw error; } };

    for (const row of rows) {

        const id = `trustTransition-${row.result === undefined ? 'refused' : 'taken'}-${row.id}`, use = useOf(row), description = `A trust transition ${row.what}.`;

        if (row.result !== undefined) {
            const result = control(row.transition, use);
            if (typeof result === 'string')
                fail(`${id}: the control of the generator refuses it: ${result}`);
            const expected = { requiredConsensus: 2, signedByOld: 2, signedByNext: 2, epoch: 1, ...row.result };
            if (canonical(without(result, 'policyId')) !== canonical(expected))
                fail(`${id}: the control of the generator gives ${canonical(result)}, not ${canonical(expected)}`);
            accept({ id, kind: 'trustTransition', basis, description, ...caseOf(row.transition === policy ? '/policy' : `/transitions/${row.id}`, use), result });
            continue;
        }

        // What reads an operator, a trust anchor, a commit or a checkpoint is left to the vectors of those.
        const words  = typeof row.reason === 'string' ? row.reason : row.reason[CSHARP];
        const found  = row.read ? words : control(row.transition, use);
        if (typeof found !== 'string' || !found.toLowerCase().includes(words.toLowerCase().replace(/!$/u, '')))
            fail(`${id}: the control of the generator says ${JSON.stringify(found)}, not ${JSON.stringify(words)}`);

        const before     = row.control === undefined ? { transition: policy, pointer: '/policy' } : { ...rows.find(item => item.id === row.control && item.result !== undefined), pointer: `/transitions/${row.control}` };
        const controlUse = { ...useOf(row.control === undefined ? {} : before), ...(row.paths === null ? row.controlUse ?? {} : {}) };
        const own        = row.paths === null;
        const taken      = control(own ? row.transition : before.transition, controlUse);
        if (typeof taken === 'string')
            fail(`${id}: its control is refused: ${taken}`);
        const pointer    = own ? (row.transition === policy ? '/policy' : `/transitions/${row.id}`) : `/transitions/${row.id}`;
        const changes    = own ? Object.keys(row.use).filter(name => row.controlUse?.[name] !== row.use[name]).map(name => name === 'operator' ? '/operator/pointer' : `/${name}`) : [ '/transition/pointer' ];
        const operatorChanges = own && row.use.operator !== undefined ? { documentChanges: OPERATOR_CHANGES[row.use.operator] ?? fail(`${id}: what of the operator changes`) } : {};
        refuse({ id, kind: 'trustTransition', basis, description, ...caseOf(pointer, use), control: caseOf(own ? pointer : before.pointer, controlUse),
                 ...(typeof row.reason === 'string' ? { reason: row.reason } : { reasons: row.reason }), changes, ...(own ? operatorChanges : { documentChanges: row.paths }), ...(row.name === undefined ? {} : deviation(row.name)) });
    }

}

/** What the operators a verifier holds change of the one of the control. */
const OPERATOR_CHANGES = {
    'without-key-statement': [ '/keyStatement' ],
    'of-another-statement':  [ '/identityKeys', '/keyStatement', '/signingKeyCertificates' ],
    'certificate-broken':    [ '/signingKeyCertificates/0/value' ],
};

export { FILE as TRUST_TRANSITION_FILE, SHARED as SHARED_TRANSITION_FILE, sharedTransitions, trustTransitionDocument, trustTransitionVectors };
