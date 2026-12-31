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


import { CSHARP, SPEC, TYPESCRIPT, deviation, without } from '../lib/config.mjs';
import { canonical, copyOf, parseRaw } from '../lib/encoding.mjs';
import { quoted } from '../lib/io.mjs';

/**
 * What a checkpoint evidence record (14.13) is refused for, one change of it each, and what is taken at the edges. A changed
 * record gets its archiveTree and its signatures made anew: nothing else is wrong of it. They are signed in Ed25519 and
 * ES256, which the verifier of these cases accepts explicitly and the record names besides ML-DSA-65: small, and the same
 * at every run. `build` makes a record (`buildEvidenceRecord`), `base` is the case it is verified as, `parts` the keys and
 * checkpoints of the scenario.
 */
export function evidenceRefusals({ basis, base, build, parts }) {

    const { alphaSig, betaSig, alphaPq, wit1, wit2, wit3, cp0, cp1 } = parts;

    quoted(SPEC, '- `hashAlgorithm` MUST be `"sha384"` or `"sha512"` (never `"sha256"`, so every evidence record upgrades hash strength', 'the hash algorithms of an evidence record, 14.13');
    quoted(SPEC, 'to at least 384 bits). `signatureAlgorithms` (1 to 8 distinct canonical COSE algorithm names in ordinal order)', 'the signature algorithms of an evidence record, 14.13');
    quoted(SPEC, '- `checkpoints` holds 1 to 1,024 entries of `sourceEpoch` (`1 ≤ sourceEpoch ≤ targetEpoch ≤ 2^32 − 1`), strictly', 'the checkpoints and epochs of an evidence record, 14.13');
    quoted(SPEC, '`roamingNetworkId`, `epoch == sourceEpoch`, `@id == checkpointId`, `sequence`, `commitId`, `eTags`, and', 'what of a checkpoint its entry matches, 14.13');
    quoted(SPEC, '`{ "@merkleRoot": MTH_{hashAlgorithm}(leaves), "@size": checkpoints.length }`.', 'the archiveTree of an evidence record, 14.13');
    quoted(SPEC, '- `sequence` is `0` for an initial evidence record (`previousRecordDigest` MUST be absent) and `prev.sequence + 1`', 'the sequence of an evidence record, 14.13');
    quoted(SPEC, '`H_{hashAlgorithm}(canonicalJSON(without(previousRecord, "signatures")))`, `createdAt ≥ prev.createdAt`, and', 'what a renewal is bound to, 14.13');
    quoted(SPEC, 'using an algorithm listed in `signatureAlgorithms`, with `signedAt ≥ createdAt` (and `≤ evaluatedAt`).', 'when an evidence record is signed, 14.13');
    quoted(SPEC, 'valid at `sig.signedAt` (`≥ requiredWitnesses`, default `0`). Invalid or unrecognized extra signatures are passed', 'the witnesses of an evidence record, 14.13');

    const ALGORITHMS = [ 'ES256', 'Ed25519', 'ML-DSA-65' ];
    const rno        = (key, more = {})  => ({ role: 'roamingNetworkOperator', signer: 'DE*RNO', key, ...more });
    const wit        = (n, key, more = {}) => ({ role: 'witness', signer: `WITNESS-${n}`, key, ...more });
    const SIGNERS    = [ rno(alphaSig), rno(betaSig), wit(1, wit1) ];
    const CREATED    = '2026-10-20T12:12:00.000Z';
    const make       = (more = {}) => build({ signatureAlgorithms: ALGORITHMS, signers: SIGNERS, createdAt: CREATED, ...more });
    const changed    = (value, change) => { const copy = copyOf(value); return change(copy) ?? copy; };
    const someKeyId  = (index) => index.toString(16).padStart(64, '0');

    const vectors = [];

    const refused = (id, description, inputs, reason, { control = base, name } = {}) => vectors.push({
        id: `lifecycle-evidence-refused-${id}`, description, basis, expected: 'refused',
        ...(Array.isArray(reason) ? { reasons: { [CSHARP]: reason[0], [TYPESCRIPT]: reason[1] } } : { reason }),
        ...(name === undefined ? {} : deviation(name)), ...base, ...inputs, control });

    const taken = (id, description, inputs, record = make(), more = {}) => vectors.push({
        id: `lifecycle-evidence-${id}`, description, basis, expected: 'accepted', ...base, record: canonical(record.full), ...inputs,
        result: { recordDigest: record.digest, sequence: record.unsigned.sequence, signedByHoldersCount: 2, witnessedBy: [ 'WITNESS-1' ], verifiedCheckpointIds: [ cp0['@id'], cp1['@id'] ], ...more } });

    /** The record with its content changed and signed anew, refused. */
    const content = (id, description, change, reason, name) => refused(id, description, { record: canonical(make({ change: one => changed(one, change) }).full) }, reason, { name });
    /** The record with its entries changed, its archiveTree and its signatures made anew. */
    const entries = (id, description, change, reason, name) => refused(id, description, { record: canonical(make({ changeEntries: list => changed(list, change) }).full) }, reason, { name });
    /** The record with its signatures changed, which sign nothing of themselves. */
    const signed  = (id, description, change, reason, name) => refused(id, description, { record: canonical(changed(make().full, change)) }, reason, { name });

    const HUGE  = '100000000000000000000';


    // ---- What it is and names

    content('unknown-property',        'Refuses an evidence record naming a property it does not have.', one => { one.note = 'x'; }, "A checkpoint evidence record must not name the property 'note'!");
    const CONTEXT = "The JSON-LD context of a checkpoint evidence record must be 'https://open.charging.cloud/contexts/wwcp/roamingNetwork/checkpointEvidenceRecord/v1'!";
    content('without-context',         'Refuses an evidence record without its @context.', one => without(one, '@context'), CONTEXT);
    content('another-context',         'Refuses an evidence record of the @context of an epoch recovery.', one => { one['@context'] = one['@context'].replace('checkpointEvidenceRecord', 'epochRecovery'); }, CONTEXT);

    const NETWORK = 'Invalid roamingNetworkId in checkpoint evidence record!';
    content('without-network',         'Refuses an evidence record naming no roaming network.', one => without(one, 'roamingNetworkId'), NETWORK);
    content('empty-network',           'Refuses an evidence record naming its roaming network with an empty text.', one => { one.roamingNetworkId = ''; }, NETWORK);
    content('network-with-a-space',    'Refuses an evidence record naming its roaming network with a space at its end.', one => { one.roamingNetworkId = 'rn-life '; }, NETWORK);
    content('network-129-characters',  'Refuses an evidence record naming its roaming network with 129 characters, one more than the 128 there may be.', one => { one.roamingNetworkId = 'r'.repeat(129); }, NETWORK);
    content('network-object',          'Refuses an evidence record naming its roaming network with an object.', one => { one.roamingNetworkId = { '@id': 'rn-life' }; }, NETWORK);

    const EPOCHS = 'Invalid sourceEpoch / targetEpoch in checkpoint evidence record!';
    content('without-source-epoch',    'Refuses an evidence record naming no source epoch.', one => without(one, 'sourceEpoch'), EPOCHS);
    content('without-target-epoch',    'Refuses an evidence record naming no target epoch.', one => without(one, 'targetEpoch'), EPOCHS);
    content('source-epoch-0',          'Refuses an evidence record of the source epoch 0: epochs begin with 1.', one => { one.sourceEpoch = 0; }, EPOCHS);
    content('source-epoch-text',       'Refuses an evidence record whose source epoch is the text "1".', one => { one.sourceEpoch = '1'; }, EPOCHS);
    content('source-epoch-1.5',        'Refuses an evidence record whose source epoch is 1.5.', one => { one.sourceEpoch = parseRaw('1.5'); }, EPOCHS);
    content('target-epoch-before-source-epoch', 'Refuses an evidence record of the source epoch 2 targeting the epoch 1.', one => { one.sourceEpoch = 2; one.targetEpoch = 1; }, EPOCHS);
    content('source-epoch-2-32-plus-1', 'Refuses an evidence record of the source epoch 4294967297, which its last 32 bits make 1, the epoch of its checkpoints.', one => { one.sourceEpoch = 4294967297; one.targetEpoch = 4294967298; }, EPOCHS);
    content('target-epoch-2-32-plus-2', 'Refuses an evidence record targeting the epoch 4294967298, which its last 32 bits make 2.', one => { one.targetEpoch = 4294967298; }, EPOCHS);
    content('target-epoch-beyond-64-bit', 'Refuses an evidence record targeting the epoch 10^20, more than 64 bits hold.', one => { one.targetEpoch = parseRaw(HUGE); }, EPOCHS);
    const sameEpoch = make({ targetEpoch: 1 });
    taken('target-epoch-is-source-epoch', 'Verifies an evidence record targeting its source epoch.', {}, sameEpoch);

    const SEQUENCE = 'Invalid sequence in checkpoint evidence record!';
    content('without-sequence',        'Refuses an evidence record without its sequence.', one => without(one, 'sequence'), SEQUENCE);
    content('sequence-negative',       'Refuses an evidence record of the sequence -1.', one => { one.sequence = -1; }, SEQUENCE);
    content('sequence-text',           'Refuses an evidence record whose sequence is the text "0".', one => { one.sequence = '0'; }, SEQUENCE);
    content('sequence-beyond-64-bit',  'Refuses an evidence record of the sequence 10^20, more than 64 bits hold.', one => { one.sequence = parseRaw(HUGE); }, SEQUENCE);

    const HASH = 'Checkpoint evidence record hashAlgorithm must be sha384 or sha512!';
    content('without-hash-algorithm',  'Refuses an evidence record naming no hash algorithm.', one => without(one, 'hashAlgorithm'), HASH);
    content('hash-algorithm-uppercase', 'Refuses an evidence record whose hash algorithm is written SHA512.', one => { one.hashAlgorithm = 'SHA512'; }, HASH);
    content('hash-algorithm-object',   'Refuses an evidence record whose hash algorithm is an object.', one => { one.hashAlgorithm = { name: 'sha512' }; }, HASH);

    const PREVIOUS = 'Invalid previousRecordDigest in checkpoint evidence record!';
    const INITIAL  = 'Initial evidence record (sequence 0) omits previousRecordDigest; renewals (sequence >= 1) require it!';
    content('previous-digest-null',    'Refuses an evidence record whose previousRecordDigest is null, which is not left out.', one => { one.previousRecordDigest = null; }, PREVIOUS);
    content('previous-digest-initial', 'Refuses an evidence record of the sequence 0 naming the digest of a record before.', one => { one.previousRecordDigest = 'a'.repeat(128); }, INITIAL);


    // ---- A renewal and the record before

    const first    = make();
    const RENEWED  = '2026-10-20T12:14:00.000Z';
    const renewal  = (more = {}) => make({ targetEpoch: 3, sequence: 1, previousRecordDigest: first.digest, createdAt: RENEWED, ...more });
    const renewed  = { ...base, record: canonical(renewal().full), previousRecord: canonical(first.full) };
    const chained  = (id, description, record, previous = first, reason = 'Renewal evidence record does not validly chain from previous evidence record!') =>
        refused(`renewal-${id}`, description, { record: canonical(record.full), ...(previous === undefined ? {} : { previousRecord: canonical(previous.full) }) }, reason, { control: renewed });

    chained('digest-uppercase',        'Refuses a renewal whose previousRecordDigest is in uppercase.', renewal({ previousRecordDigest: first.digest.toUpperCase() }), first, PREVIOUS);
    chained('digest-of-sha384',        'Refuses a renewal of sha512 whose previousRecordDigest has the 96 digits of sha384.', renewal({ previousRecordDigest: first.digest.slice(0, 96) }), first, PREVIOUS);
    chained('without-digest',          'Refuses a renewal of the sequence 1 naming no digest of the record before.', renewal({ previousRecordDigest: undefined }), first, INITIAL);
    refused('renewal-without-previous', 'Refuses a renewal where the verifier is not given the record before.', { record: renewed.record }, 'Renewal evidence record (sequence >= 1) requires the previous evidence record!', { control: renewed });
    const ofAnother = make({ change: one => ({ ...one, roamingNetworkId: 'rn-other' }) });
    chained('of-another-network',      'Refuses a renewal of a record of another roaming network.', renewal({ previousRecordDigest: ofAnother.digest }), ofAnother);
    chained('sequence-skipped',        'Refuses a renewal of the sequence 2 of the record of the sequence 0.', renewal({ sequence: 2 }));
    const toEpoch4 = make({ targetEpoch: 4 });
    chained('of-an-earlier-target-epoch', 'Refuses a renewal targeting the epoch 3 of a record targeting the epoch 4.', renewal({ previousRecordDigest: toEpoch4.digest }), toEpoch4);
    chained('created-before',          'Refuses a renewal created a millisecond before the record before.', renewal({ createdAt: '2026-10-20T12:11:59.999Z' }));
    const malformed = make({ change: one => without(one, 'createdAt') });
    chained('of-a-malformed-record',   'Refuses a renewal of a record naming no createdAt.', renewal({ previousRecordDigest: malformed.digest }), malformed, 'Invalid createdAt timestamp in checkpoint evidence record!');
    const atOnce = renewal({ targetEpoch: 2, createdAt: CREATED });
    taken('renewal-at-once',           'Verifies a renewal created when the record before was and targeting its epoch.', { previousRecord: renewed.previousRecord }, atOnce);
    taken('initial-previous-given',    'Verifies an evidence record of the sequence 0 where the verifier is given another record as the one before: it names none.', { previousRecord: canonical(toEpoch4.full) });


    // ---- Its signature algorithms

    const COUNT   = 'Checkpoint evidence record signatureAlgorithms must hold 1 to 8 algorithms!';
    const ORDERED = 'Checkpoint evidence record signatureAlgorithms must be strictly ordered canonical COSE signing algorithms!';
    const names   = (id, description, list, reason = ORDERED) => content(`algorithms-${id}`, description, one => { one.signatureAlgorithms = list; }, reason);
    content('without-algorithms',      'Refuses an evidence record naming no signature algorithms.', one => without(one, 'signatureAlgorithms'), COUNT);
    names('empty',                     'Refuses an evidence record whose signature algorithms are empty.', [], COUNT);
    names('text',                      'Refuses an evidence record whose signature algorithms are a text.', 'ML-DSA-65', COUNT);
    const NINE = [ 'ES256', 'ES384', 'ES512', 'ESP256', 'Ed25519', 'Ed448', 'ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87' ];
    names('nine',                      'Refuses an evidence record naming nine signature algorithms, one more than the eight there may be.', NINE, COUNT);
    names('out-of-order',              'Refuses an evidence record whose signature algorithms are out of order: uppercase letters come first.', [ 'Ed25519', 'ES256', 'ML-DSA-65' ]);
    names('twice',                     'Refuses an evidence record naming a signature algorithm twice.', [ 'ES256', 'Ed25519', 'Ed25519', 'ML-DSA-65' ]);
    names('lowercase',                 'Refuses an evidence record naming a signature algorithm in lowercase.', [ 'ES256', 'Ed25519', 'ML-DSA-65', 'es384' ]);
    names('unknown',                   'Refuses an evidence record naming a signature algorithm nobody knows.', [ 'ES256', 'Ed25519', 'ML-DSA-65', 'X-1' ]);
    names('not-for-signing',           'Refuses an evidence record naming A128GCM, a COSE algorithm which does not sign.', [ 'A128GCM', 'ES256', 'Ed25519', 'ML-DSA-65' ]);
    names('number',                    'Refuses an evidence record naming a signature algorithm by its COSE number.', [ -49, 'ES256', 'Ed25519', 'ML-DSA-65' ]);
    taken('algorithms-eight',          'Verifies an evidence record naming eight signature algorithms, the most there may be.', {}, make({ signatureAlgorithms: NINE.slice(0, 8) }));
    for (const [ id, list ] of [ [ 'algorithms-ecdsa', [ 'ES256', 'ES256K', 'ESB256', 'ESB320', 'ESB384', 'ESB512', 'Ed25519', 'ML-DSA-65' ] ],
                                 [ 'algorithms-rsa',   [ 'ES256', 'Ed25519', 'ML-DSA-65', 'PS256', 'PS384', 'PS512', 'RS256', 'RS384' ] ],
                                 [ 'algorithms-other', [ 'ES256', 'ESP384', 'ESP512', 'Ed25519', 'EdDSA', 'ML-DSA-44-Ed25519', 'RS512' ] ] ])
        taken(id, `Verifies an evidence record naming ${list.join(', ')}: each signs, and is named as COSE does.`, {}, make({ signatureAlgorithms: list }));


    // ---- Its checkpoints

    const ENTRIES = 'Checkpoint evidence record checkpoints must hold 1 to 1024 entries!';
    content('without-checkpoints',     'Refuses an evidence record without its checkpoints.', one => without(one, 'checkpoints'), ENTRIES);
    entries('checkpoints-empty',       'Refuses an evidence record whose checkpoints are empty, its archiveTree the one of no leaf.', list => { list.length = 0; }, ENTRIES);
    entries('entry-text',              'Refuses an evidence record whose second entry is the identification of the checkpoint alone.', list => { list[1] = list[1].checkpointId; }, 'Checkpoint evidence entry 1 must be a JSON object!');
    const second = (id, description, change, reason = 'Invalid fields on checkpoint evidence entry 1!', name = undefined) => entries(`entry-${id}`, description, list => { list[1] = changed(list[1], change); }, reason, name);
    second('unknown-property',         'Refuses an entry naming the epoch of its checkpoint, which it does not.', one => { one.epoch = 1; }, "A checkpoint evidence entry must not name the property 'epoch'!");
    second('without-checkpoint-id',    'Refuses an entry without its checkpointId.', one => without(one, 'checkpointId'));
    second('checkpoint-id-uppercase',  'Refuses an entry whose checkpointId is in uppercase.', one => { one.checkpointId = one.checkpointId.toUpperCase(); });
    second('checkpoint-id-62-digits',  'Refuses an entry whose checkpointId has 62 digits.', one => { one.checkpointId = one.checkpointId.slice(2); });
    second('checkpoint-id-object',     'Refuses an entry whose checkpointId is an object.', one => { one.checkpointId = { '@id': one.checkpointId }; });
    second('without-commit-id',        'Refuses an entry without its commitId.', one => without(one, 'commitId'));
    second('commit-id-uppercase',      'Refuses an entry whose commitId is in uppercase.', one => { one.commitId = one.commitId.toUpperCase(); });
    second('without-digest',           'Refuses an entry without its fullCheckpointDigest.', one => without(one, 'fullCheckpointDigest'));
    second('digest-of-sha384',         'Refuses an entry of a record of sha512 whose fullCheckpointDigest has the 96 digits of sha384.', one => { one.fullCheckpointDigest = one.fullCheckpointDigest.slice(0, 96); });
    second('without-sequence',         'Refuses an entry without its sequence.', one => without(one, 'sequence'));
    second('sequence-text',            'Refuses an entry whose sequence is the text "1".', one => { one.sequence = '1'; });
    entries('entry-sequence-negative', 'Refuses an entry of the sequence -1, the first of the record.', list => { list[0].sequence = -1; }, 'Invalid fields on checkpoint evidence entry 0!');
    second('sequence-beyond-64-bit',   'Refuses an entry of the sequence 10^20, more than 64 bits hold.', one => { one.sequence = parseRaw(HUGE); });
    second('without-etags',            'Refuses an entry without its eTags.', one => without(one, 'eTags'));
    second('empty-etags',              'Refuses an entry whose eTags are empty.', one => { one.eTags = []; });
    second('etag-no-etag',             'Refuses an entry whose first ETag is a text.', one => { one.eTags[0] = 'x'; },
           [ 'A JSON ETag must be [format, algorithm, encoding, encodedDigest].', 'An ETag is written as [ format, hash algorithm, encoding, digest ]!' ]);
    second('etag-in-base64',           'Refuses an entry whose first ETag is written in base64.', one => { const [ format, algorithm, , digest ] = one.eTags[0]; one.eTags[0] = [ format, algorithm, 'base64', Buffer.from(digest, 'hex').toString('base64') ]; },
           [ "An ETag of a change set or a commit must be written in hex, not in 'base64': they are signed as they are written.", "An ETag of a change set, commit or checkpoint must be written in hex, not in 'base64'!" ]);
    const ORDER = 'Checkpoint evidence entries must be strictly ordered by checkpoint sequence!';
    entries('entries-out-of-order',    'Refuses an evidence record whose entries are out of order.', list => { list.reverse(); }, ORDER);
    entries('entry-twice',             'Refuses an evidence record giving an entry twice.', list => { list.push(copyOf(list[1])); }, ORDER);

    // A checkpoint is named once, whatever sequences its entries give it: its @id is the one of a content, so that one of them is
    // wrong (O18, decided by Achim, 2026-12-31). The verifier is given the second checkpoint alone, of which the last entry is right.
    quoted(SPEC, 'ordered by checkpoint `sequence` without duplicates. For each actual `Checkpoint` verified against the record, its', 'that an evidence record names no checkpoint twice, 14.13');
    const alone = { checkpoints: [ canonical(cp1) ] };
    const twice = (id, description, change) => refused(id, description, { ...alone, record: canonical(make({ changeEntries: list => changed(list, change) }).full) },
                                                       'Checkpoint evidence entries must name every checkpoint once!', { control: { ...base, ...alone }, name: 'evidence-record-checkpoint-twice' });
    twice('checkpoint-twice',          'Refuses an evidence record naming its second checkpoint twice, first with the sequence 0, which is not its own.', list => { list[0] = { ...copyOf(list[1]), sequence: 0 }; });
    twice('checkpoint-twice-apart',    'Refuses an evidence record naming its first checkpoint once more behind the second one, with the sequence 2, though the verifier does not ask for it.', list => { list.push({ ...copyOf(list[0]), sequence: 2 }); });


    // ---- Its archive tree and when it was created

    const TREE = 'Invalid archiveTree in checkpoint evidence record!';
    const tree = (id, description, change, reason = TREE, name = undefined) => content(`archive-tree-${id}`, description, one => { one.archiveTree = changed(one.archiveTree, change); }, reason, name);
    content('without-archive-tree',    'Refuses an evidence record without its archiveTree.', one => without(one, 'archiveTree'), TREE);
    tree('unknown-property',           'Refuses an archiveTree naming its hash algorithm, which it does not.', one => { one.hashAlgorithm = 'sha512'; }, "An archiveTree must not name the property 'hashAlgorithm'!");
    tree('without-root',               'Refuses an archiveTree without its @merkleRoot.', one => without(one, '@merkleRoot'));
    tree('root-uppercase',             'Refuses an archiveTree whose @merkleRoot is in uppercase.', one => { one['@merkleRoot'] = one['@merkleRoot'].toUpperCase(); });
    tree('without-size',               'Refuses an archiveTree without its @size.', one => without(one, '@size'));
    tree('size-text',                  'Refuses an archiveTree whose @size is the text "2".', one => { one['@size'] = '2'; });
    tree('another-size',               'Refuses an archiveTree whose @size is 3, of two checkpoints.', one => { one['@size'] = 3; });
    tree('size-beyond-64-bit',         'Refuses an archiveTree whose @size is 10^20, more than 64 bits hold.', one => { one['@size'] = parseRaw(HUGE); }, TREE);

    const TIMES = [ [ 'without-ms',      'without milliseconds',            '2026-10-20T12:12:00Z'          ],
                    [ 'with-offset',     'with an offset instead of Z',     '2026-10-20T12:12:00.000+00:00' ],
                    [ 'of-no-day',       'of 30 February',                  '2026-02-30T12:12:00.000Z'      ],
                    [ 'number',          'as a number of milliseconds',     1792498320000                   ] ];
    const CREATED_AT = 'Invalid createdAt timestamp in checkpoint evidence record!';
    content('without-created-at',      'Refuses an evidence record without its createdAt.', one => without(one, 'createdAt'), CREATED_AT);
    for (const [ id, what, value ] of TIMES)
        content(`created-at-${id}`,    `Refuses an evidence record whose createdAt is written ${what}.`, one => { one.createdAt = value; }, CREATED_AT);


    // ---- Its signatures

    const SIGNATURES = 'Checkpoint evidence record signatures must hold 1 to 32 entries!';
    const FIELDS     = 'Invalid signature fields on checkpoint evidence record!';
    signed('without-signatures',       'Refuses an evidence record without its signatures.', one => without(one, 'signatures'), SIGNATURES);
    signed('signatures-empty',         'Refuses an evidence record whose signatures are empty.', one => { one.signatures = []; }, SIGNATURES);
    const others = (one, count) => Array.from({ length: count }, (_, index) => ({ ...one.signatures[2], keyId: someKeyId(index) }));
    signed('signatures-33',            'Refuses an evidence record of 33 signatures, one more than there may be.', one => { one.signatures.push(...others(one, 30)); }, SIGNATURES);
    taken('signatures-32',             'Verifies an evidence record of 32 signatures, the most there may be, 29 of them of keys the verifier does not know.', {},
          { ...make(), full: changed(make().full, one => { one.signatures.push(...others(one, 29)); }) });
    signed('signature-text',           'Refuses an evidence record of a signature that is a text.', one => { one.signatures.push('x'); }, 'Each signature must be a JSON object!');
    // A signature besides those that count, of a key nobody knows: it is read before it is passed over.
    const besides = (id, description, change, reason = FIELDS, name = undefined) => signed(`signature-${id}`, description, one => { one.signatures.push(changed({ ...one.signatures[2], keyId: someKeyId(0) }, change)); }, reason, name);
    besides('unknown-property',        'Refuses an evidence record of a signature naming a property signatures do not have.', one => { one.note = 'x'; }, "A checkpoint evidence record signature must not name the property 'note'!");
    besides('without-algorithm',       'Refuses an evidence record of a signature naming no algorithm.', one => without(one, 'algorithm'));
    besides('algorithm-number',        'Refuses an evidence record of a signature naming its algorithm by its COSE number.', one => { one.algorithm = -19; }, FIELDS);
    besides('without-key-id',          'Refuses an evidence record of a signature naming no key.', one => without(one, 'keyId'));
    besides('key-id-uppercase',        'Refuses an evidence record of a signature whose keyId is in uppercase.', one => { one.keyId = 'A'.repeat(64); });
    besides('key-id-96-digits',        'Refuses an evidence record of a signature whose keyId has 96 digits.', one => { one.keyId = 'a'.repeat(96); });
    besides('without-role',            'Refuses an evidence record of a signature naming no role.', one => without(one, 'role'));
    besides('role-of-spaces',          'Refuses an evidence record of a signature whose role is a space.', one => { one.role = ' '; });
    besides('role-boolean',            'Refuses an evidence record of a signature whose role is true.', one => { one.role = true; }, FIELDS);
    besides('without-value',           'Refuses an evidence record of a signature without its value.', one => without(one, 'value'));
    besides('value-number',            'Refuses an evidence record of a signature whose value is the number 5.', one => { one.value = 5; }, FIELDS);
    besides('value-object',            'Refuses an evidence record of a signature whose value is an object.', one => { one.value = { base64: one.value }; }, FIELDS);
    besides('signer-empty',            'Refuses an evidence record of a signature whose signer is an empty text.', one => { one.signer = ''; });
    besides('signer-with-a-space',     'Refuses an evidence record of a signature whose signer has a space at its end.', one => { one.signer = 'WITNESS-1 '; });
    besides('signer-number',           'Refuses an evidence record of a signature whose signer is the number 5.', one => { one.signer = 5; }, FIELDS);
    besides('without-signed-at',       'Refuses an evidence record of a signature without its signedAt.', one => without(one, 'signedAt'));
    for (const [ id, what, value ] of TIMES)
        besides(`signed-at-${id}`,     `Refuses an evidence record of a signature whose signedAt is written ${what}.`, one => { one.signedAt = value; });
    signed('signature-twice',          'Refuses an evidence record giving a signature of WITNESS-1 twice.', one => { one.signatures.push(copyOf(one.signatures[2])); }, 'Duplicate (keyId, role) signature on checkpoint evidence record!');


    // ---- What the verifier asks for

    content('of-another-network',      'Refuses an evidence record of another roaming network.', one => { one.roamingNetworkId = 'rn-other'; }, 'Checkpoint evidence record belongs to a different roaming network!');
    refused('created-after-evaluation', 'Refuses an evidence record verified a millisecond before it was created.', { at: '2026-10-20T12:11:59.999Z' }, 'Checkpoint evidence record createdAt is in the future!');
    taken('created-at-evaluation',     'Verifies an evidence record at the time it was created and signed.', { at: CREATED });
    refused('no-checkpoint-given',     'Refuses an evidence record where the verifier is given no checkpoint.', { checkpoints: [] }, 'At least one checkpoint must be supplied to verify against the evidence record!');
    refused('checkpoint-not-bound',    'Refuses an evidence record of the first checkpoint alone where the verifier is given the second one too.', { record: canonical(make({ checkpoints: [ cp0 ] }).full) }, `Checkpoint '${cp1['@id']}' is not bound in this checkpoint evidence record!`);
    taken('one-checkpoint-given',      'Verifies an evidence record of two checkpoints where the verifier is given the second one alone.', { checkpoints: [ canonical(cp1) ] }, make(), { verifiedCheckpointIds: [ cp1['@id'] ] });
    const mismatch = (checkpoint) => `Checkpoint '${checkpoint['@id']}' fullCheckpointDigest mismatch in checkpoint evidence record!`;
    content('checkpoints-of-another-epoch', 'Refuses an evidence record of the source epoch 2 whose checkpoints are of the epoch 1.', one => { one.sourceEpoch = 2; }, mismatch(cp0));
    second('another-sequence',         'Refuses an evidence record whose entry names another sequence than the checkpoint has.', one => { one.sequence = 2; }, mismatch(cp1));
    second('another-commit',           'Refuses an evidence record whose entry names another commit than the checkpoint does.', one => { one.commitId = cp0.commitId; }, mismatch(cp1));
    second('other-etags',              'Refuses an evidence record whose entry names the eTags of another checkpoint.', one => { one.eTags = copyOf(cp0.eTags); }, mismatch(cp1));
    second('etags-in-another-order',   'Refuses an evidence record whose entry names the eTags of the checkpoint in another order.', one => { one.eTags.reverse(); }, mismatch(cp1));
    second('another-digest',           'Refuses an evidence record whose entry names the digest of another checkpoint.', one => { one.fullCheckpointDigest = 'a'.repeat(128); }, mismatch(cp1));


    // ---- Which signatures count

    const holders  = (count) => `Checkpoint evidence record carries ${count} RNO holder signature(s), requiring 2!`;
    const witnesses = (count, required = 1) => `Checkpoint evidence record is witnessed by ${count} trusted witness(es), requiring ${required}!`;
    const by       = (...signers) => ({ record: canonical(make({ signers }).full) });
    const keyOfWitness = (n, key, more = {}) => ({ witness: `WITNESS-${n}`, key: canonical({ ...key.json, ...more }) });
    const TWO      = { witnesses: [ keyOfWitness(1, wit1), keyOfWitness(2, wit2) ], requiredWitnesses: 2 };
    const twoCase  = { ...base, ...TWO, ...by(...SIGNERS, wit(2, wit2)) };

    refused('holder-signs-twice',      'Refuses an evidence record signed by two signing keys of Alpha, of Ed25519 and ML-DSA-65: 1 of 2 holders.', { ...by(rno(alphaSig), rno(alphaPq), wit(1, wit1)), acceptedAlgorithms: [ 'ES256', 'Ed25519', 'ML-DSA-65' ] }, holders(1));
    refused('holder-key-not-certified', 'Refuses an evidence record signed for the operator by Alpha and by a key the operator does not certify: passed over.', by(rno(alphaSig), rno(wit3), wit(1, wit1)), holders(1));
    refused('holder-signed-after-evaluation', 'Refuses an evidence record Beta signed a millisecond after it is verified: passed over.', by(rno(alphaSig), rno(betaSig, { signedAt: '2026-10-20T12:20:00.001Z' }), wit(1, wit1)), holders(1));
    taken('holder-signed-at-evaluation', 'Verifies an evidence record Beta signed at the time it is verified.', {}, make({ signers: [ rno(alphaSig), rno(betaSig, { signedAt: '2026-10-20T12:20:00.000Z' }), wit(1, wit1) ] }));
    const early = make({ createdAt: '2026-10-20T11:59:59.999Z', signers: SIGNERS });
    refused('signed-before-key-statement', 'Refuses an evidence record signed a millisecond before the key statement of the operator: no signature of a holder counts.', { record: canonical(early.full) }, holders(0));
    refused('holder-role-of-a-witness', 'Refuses an evidence record Beta signed as a witness: neither a holder nor a witness the verifier trusts.', by(rno(alphaSig), { role: 'witness', signer: 'DE*RNO', key: betaSig }, wit(1, wit1)), holders(1));
    taken('unknown-role-passed-over',  'Verifies an evidence record signed besides by an auditor, a role nobody knows: passed over.', {}, make({ signers: [ ...SIGNERS, { role: 'auditor', signer: 'WITNESS-2', key: wit2 } ] }));
    taken('algorithm-not-named-passed-over', 'Verifies an evidence record signed besides by WITNESS-2 in Ed448, by its name, which the record does not list: passed over.', { witnesses: TWO.witnesses, acceptedAlgorithms: [ 'ES256', 'Ed25519', 'Ed448' ] },
          { ...make(), full: changed(make().full, one => { one.signatures.push({ ...one.signatures[2], signer: 'WITNESS-2', keyId: wit2.id, algorithm: 'Ed448' }); }) });
    taken('value-no-base64-passed-over', 'Verifies an evidence record with a signature of WITNESS-2 whose value is no Base64: passed over.', { witnesses: TWO.witnesses },
          { ...make(), full: changed(make().full, one => { one.signatures.push({ ...one.signatures[2], signer: 'WITNESS-2', keyId: wit2.id, value: '!!!' }); }) });

    refused('witness-of-another-name', 'Refuses an evidence record signed with the key of WITNESS-1 as WITNESS-2: passed over.', by(rno(alphaSig), rno(betaSig), wit(2, wit1)), witnesses(0));
    refused('witness-without-signer',  'Refuses an evidence record signed with the key of WITNESS-1 naming no signer: passed over.', by(rno(alphaSig), rno(betaSig), { role: 'witness', key: wit1 }), witnesses(0));
    refused('witness-of-another-key',  'Refuses an evidence record signed as WITNESS-1 with a key the verifier does not trust: passed over.', by(rno(alphaSig), rno(betaSig), wit(1, wit3)), witnesses(0));
    refused('witness-key-expired',     'Refuses an evidence record signed by WITNESS-1 a millisecond after the end of its key: passed over.', { witnesses: [ keyOfWitness(1, wit1, { notAfter: '2026-10-20T12:11:59.999Z' }) ] }, witnesses(0));
    refused('witness-key-not-yet-valid', 'Refuses an evidence record signed by WITNESS-1 a millisecond before its key is valid: passed over.', { witnesses: [ keyOfWitness(1, wit1, { notBefore: '2026-10-20T12:12:00.001Z' }) ] }, witnesses(0));
    refused('witness-key-of-another-usage', 'Refuses an evidence record signed by WITNESS-1 with a key for price statements alone: passed over.', { witnesses: [ keyOfWitness(1, wit1, { usages: [ 'priceStatements' ] }) ] }, witnesses(0));
    refused('witness-signs-twice',     'Refuses an evidence record signed by two keys of WITNESS-1: 1 of 2 witnesses.', { ...by(...SIGNERS, wit(1, wit2)), witnesses: [ keyOfWitness(1, wit1), keyOfWitness(1, wit2) ], requiredWitnesses: 2 }, witnesses(1, 2), { control: twoCase });
    refused('witness-key-revoked',     'Refuses an evidence record signed by WITNESS-1 with a key revoked from that time on.', { revocations: [ { keyId: wit1.id, invalidFrom: CREATED } ] }, witnesses(0));
    taken('witness-key-revoked-later', 'Verifies an evidence record signed by WITNESS-1 with a key revoked from a millisecond later on.', { revocations: [ { keyId: wit1.id, invalidFrom: '2026-10-20T12:12:00.001Z' } ] });
    taken('two-witnesses',             'Verifies an evidence record signed by two witnesses, as many as the verifier asks for.', TWO, make({ signers: [ ...SIGNERS, wit(2, wit2) ] }), { witnessedBy: [ 'WITNESS-1', 'WITNESS-2' ] });

    return vectors;

}
