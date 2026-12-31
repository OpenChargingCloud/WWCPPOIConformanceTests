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
 * What an emergency epoch recovery (14.14) is refused for, one change of it each, and what is taken at the edges. A changed
 * recovery is signed anew by its surviving holder, its witnesses and, where the genesis changes, the holders of newAnchor:
 * nothing else is wrong of it. `build` makes a recovery (`buildRecoveryDoc`), `base` is the case it is verified as, `parts`
 * the keys and documents of the scenario, `resultOf` what a recovery taken gives.
 *
 * Returns the vectors checked against the control of the generator, and `read`, those refused by what reads a trust anchor,
 * a commit, an operator, a key statement or an ETag, which the control leaves to them.
 */
export function recoveryRefusals({ basis, base, build, identified, newOperatorOf, resultOf, parts }) {

    const { alphaId, betaId, gammaId, alphaSig, gammaSig, wit1, wit2, wit3, alphaSig2, gammaValues, gammaLate, epsilonId, epsilonSig,
            network, networkBefore, operatorOfAnchor, checkpoint, otherCheckpoint, genesisBefore, profiles, signedAt, validUntil } = parts;

    quoted(SPEC, '1. `newEpoch.epoch` MUST equal `abandonedEpoch + 1` (`abandonedEpoch ≥ 1`), `validUntil > signedAt`, `signedAt` ≤', 'the epochs and the window of a recovery, 14.14');
    quoted(SPEC, '`policy.at` ≤ `validUntil` for the time `policy.at` a verifier MUST give, `newAnchor` MUST', 'that a recovery is verified within its window, both ends included, 14.14');
    quoted(SPEC, 'be a canonical embedded `TrustAnchor` without `@context` for `roamingNetworkId` with public `https://` URLs, and', 'what newAnchor is, 14.14');
    quoted(SPEC, '`newOperator` MUST carry a valid `keyStatement` signed by at least `newAnchor.minConsensus` holders of `newAnchor`.', 'the key statement of newOperator, 14.14');
    quoted(SPEC, '`epoch == abandonedEpoch`, `sequence`, `commitId`, `revision` and `eTags` MUST match `anchorCheckpoint`, AND it', 'that the checkpoint supplied is anchorCheckpoint, 14.14');
    quoted(SPEC, '`profiles == newEpoch.profiles`). The pre-loss `anchorVersion` (`RoamingNetwork` of `anchorCheckpoint`) and the', 'what recoveryGenesis is, 14.14');
    quoted(SPEC, '`TrustContext` (`oldIdentityKeys`), counting at most one vote per pre-loss holder (`signedBySurvivingHolders ≥', 'one vote per holder, 14.14');
    quoted(SPEC, '`signedAt`, requiring at least `policy.requiredRecoveryWitnesses` (default `2`) distinct witness organizations (or', 'distinct witness organizations, 14.14');

    const vectors = [], read = [];
    const changed = (value, change) => { const copy = copyOf(value); return change(copy) ?? copy; };

    const vectorOf = (id, description, inputs, reason, control, name) => ({
        id: `lifecycle-recovery-refused-${id}`, description, basis, expected: 'refused',
        ...(Array.isArray(reason) ? { reasons: { [CSHARP]: reason[0], [TYPESCRIPT]: reason[1] } } : { reason }),
        ...(name === undefined ? {} : deviation(name)), ...base, ...inputs, control });

    const refused = (id, description, inputs, reason, { control = base, name } = {}) => vectors.push(vectorOf(id, description, inputs, reason, control, name));
    const taken   = (id, description, inputs, recovery, more) =>
        vectors.push({ id: `lifecycle-recovery-${id}`, description, basis, expected: 'accepted', ...base, ...inputs, ...(recovery === undefined ? {} : { recovery: canonical(recovery.full) }), result: resultOf(recovery, more) });

    /** The recovery with its content changed and signed anew, refused. */
    const content = (id, description, change, reason, name) => refused(id, description, { recovery: canonical(build({ change: one => changed(one, change) }).full) }, reason, { name });
    /** The same, refused by what reads a part of it. */
    const part    = (id, description, change, reason, name) => read.push(vectorOf(id, description, { recovery: canonical(build({ change: one => changed(one, change) }).full) }, reason, base, name));
    /** The recovery with its signatures changed, which sign nothing of themselves. */
    const signatures = (id, description, change, reason, name) => refused(id, description, { recovery: canonical(changed(build({}).full, change)) }, reason, { name });


    // ---- What it is and names

    const TEXT = 'epoch-recovery-no-text';

    content('unknown-property',        'Refuses an epoch recovery naming a property it does not have.', one => { one.note = 'x'; }, "An epoch recovery document must not name the property 'note'!");
    const CONTEXT = "The JSON-LD context of an epoch recovery document must be 'https://open.charging.cloud/contexts/wwcp/roamingNetwork/epochRecovery/v1'!";
    content('without-context',         'Refuses an epoch recovery without its @context.', one => without(one, '@context'), CONTEXT);
    content('another-context',         'Refuses an epoch recovery of the @context of an evidence record.', one => { one['@context'] = one['@context'].replace('epochRecovery', 'checkpointEvidenceRecord'); }, CONTEXT);

    const NETWORK = 'Invalid roamingNetworkId in epoch recovery document!';
    content('without-network',         'Refuses an epoch recovery naming no roaming network.', one => without(one, 'roamingNetworkId'), NETWORK);
    content('empty-network',           'Refuses an epoch recovery naming its roaming network with an empty text.', one => { one.roamingNetworkId = ''; }, NETWORK);
    content('network-with-a-space',    'Refuses an epoch recovery naming its roaming network with a space at its end.', one => { one.roamingNetworkId = 'rn-life '; }, NETWORK);
    content('network-129-characters',  'Refuses an epoch recovery naming its roaming network with 129 characters, one more than the 128 there may be.', one => { one.roamingNetworkId = 'r'.repeat(129); }, NETWORK);

    const ABANDONED = 'Invalid abandonedEpoch in epoch recovery document!';
    content('abandoned-epoch-0',       'Refuses an epoch recovery abandoning the epoch 0: epochs begin with 1.', one => { one.abandonedEpoch = 0; one.newEpoch.epoch = 1; }, ABANDONED);
    content('without-abandoned-epoch', 'Refuses an epoch recovery naming no abandoned epoch.', one => without(one, 'abandonedEpoch'), ABANDONED);
    content('abandoned-epoch-text',    'Refuses an epoch recovery whose abandoned epoch is the text "1".', one => { one.abandonedEpoch = '1'; }, ABANDONED);
    content('abandoned-epoch-1.5',     'Refuses an epoch recovery whose abandoned epoch is 1.5.', one => { one.abandonedEpoch = parseRaw('1.5'); }, ABANDONED);
    content('abandoned-epoch-2-32-plus-1', 'Refuses an epoch recovery abandoning the epoch 4294967297, which its last 32 bits make 1, for the new epoch 2: not one after it.', one => { one.abandonedEpoch = 4294967297; }, ABANDONED, 'epoch-recovery-abandoned-epoch-32-bit');
    content('abandoned-epoch-beyond-64-bit', 'Refuses an epoch recovery whose abandoned epoch is 10^20, more than 64 bits hold.', one => { one.abandonedEpoch = parseRaw('100000000000000000000'); }, ABANDONED, 'epoch-recovery-number-beyond-64-bit');

    part('without-new-epoch',          'Refuses an epoch recovery naming no new epoch.', one => without(one, 'newEpoch'), 'An epoch must be { epoch, profiles }, its number from 1 on!');
    part('new-epoch-unknown-property', 'Refuses an epoch recovery whose new epoch names a property epochs do not have.', one => { one.newEpoch.note = 'x'; }, "must not name the property 'note'!");
    content('same-epoch',              'Refuses an epoch recovery whose new epoch is the abandoned one.', one => { one.newEpoch.epoch = 1; }, 'Epoch recovery newEpoch must equal abandonedEpoch + 1!');


    // ---- Its anchor checkpoint

    const FIELDS = 'Invalid anchorCheckpoint fields in epoch recovery document!';
    const ref    = (id, description, change, reason = FIELDS, name = undefined) => content(`anchor-${id}`, description, one => { one.anchorCheckpoint = changed(one.anchorCheckpoint, change); }, reason, name);

    content('without-anchor',          'Refuses an epoch recovery naming no anchor checkpoint.', one => without(one, 'anchorCheckpoint'), 'Invalid anchorCheckpoint in epoch recovery document!');
    ref('unknown-property',            'Refuses an anchor checkpoint naming its epoch, which it does not.', one => { one.epoch = 1; }, "An anchorCheckpoint reference must not name the property 'epoch'!");
    ref('without-checkpoint-id',       'Refuses an anchor checkpoint without its checkpointId.', one => without(one, 'checkpointId'));
    ref('checkpoint-id-uppercase',     'Refuses an anchor checkpoint whose checkpointId is in uppercase.', one => { one.checkpointId = one.checkpointId.toUpperCase(); });
    ref('checkpoint-id-62-digits',     'Refuses an anchor checkpoint whose checkpointId has 62 digits.', one => { one.checkpointId = one.checkpointId.slice(2); });
    ref('commit-id-uppercase',         'Refuses an anchor checkpoint whose commitId is in uppercase.', one => { one.commitId = one.commitId.toUpperCase(); });
    ref('without-sequence',            'Refuses an anchor checkpoint without its sequence.', one => without(one, 'sequence'));
    ref('sequence-negative',           'Refuses an anchor checkpoint of the sequence -1.', one => { one.sequence = -1; });
    ref('sequence-text',               'Refuses an anchor checkpoint whose sequence is the text "0".', one => { one.sequence = '0'; });
    ref('sequence-beyond-64-bit',      'Refuses an anchor checkpoint whose sequence is 10^20, more than 64 bits hold.', one => { one.sequence = parseRaw('100000000000000000000'); }, FIELDS, 'epoch-recovery-number-beyond-64-bit');
    ref('revision-negative',           'Refuses an anchor checkpoint of the revision -1.', one => { one.revision = -1; });
    ref('without-etags',               'Refuses an anchor checkpoint without its eTags.', one => without(one, 'eTags'));
    ref('empty-etags',                 'Refuses an anchor checkpoint whose eTags are empty.', one => { one.eTags = []; });
    part('anchor-etag-no-etag',        'Refuses an anchor checkpoint whose first ETag is a text.', one => { one.anchorCheckpoint.eTags[0] = 'x'; },
         [ 'A JSON ETag must be [format, algorithm, encoding, encodedDigest].', 'An ETag is written as [ format, hash algorithm, encoding, digest ]!' ]);

    const OTHER = 'Supplied anchor checkpoint does not match epoch recovery anchorCheckpoint!';
    ref('another-checkpoint-id',       'Refuses an epoch recovery whose anchor names another checkpointId than the checkpoint supplied.', one => { one.checkpointId = otherCheckpoint['@id']; }, OTHER);
    ref('another-sequence',            'Refuses an epoch recovery whose anchor names another sequence than the checkpoint supplied.', one => { one.sequence = 1; }, OTHER);
    ref('another-commit-id',           'Refuses an epoch recovery whose anchor names another commitId than the checkpoint supplied.', one => { one.commitId = otherCheckpoint.commitId; }, OTHER);
    ref('another-revision',            'Refuses an epoch recovery whose anchor names another revision than the checkpoint supplied.', one => { one.revision = 2; }, OTHER);
    ref('another-etags',               'Refuses an epoch recovery whose anchor names the eTags of another version than the checkpoint supplied.', one => { one.eTags = otherCheckpoint.eTags; }, OTHER);
    refused('another-checkpoint',      'Refuses an epoch recovery with the checkpoint after its anchor supplied.', { anchorCheckpoint: canonical(otherCheckpoint) }, OTHER);
    refused('checkpoint-of-another-epoch', 'Refuses an epoch recovery abandoning the epoch 2 for the epoch 3, whose anchor checkpoint is one of the epoch 1.',
            { recovery: canonical(build({ newEpoch: { epoch: 3, profiles }, recoveryGenesis: identified({ epoch: 3 }), change: one => ({ ...one, abandonedEpoch: 2 }) }).full) }, OTHER);


    // ---- Its new anchor

    const EMBEDDED = "Epoch recovery newAnchor must be an embedded trust anchor without '@context'!";
    const PUBLIC   = 'Epoch recovery newAnchor must match roamingNetworkId and declare public HTTPS URLs!';
    const WRITTEN  = 'Epoch recovery newAnchor is not in canonical written form!';
    const anchorOf = (id, description, change, reason, name) => content(`new-anchor-${id}`, description, one => { one.newAnchor = changed(one.newAnchor, change); }, reason, name);

    content('without-new-anchor',      'Refuses an epoch recovery naming no new anchor.', one => without(one, 'newAnchor'), EMBEDDED);
    anchorOf('with-context',           'Refuses an epoch recovery whose new anchor names its @context: it is embedded.', one => { one['@context'] = 'https://open.charging.cloud/contexts/wwcp/roamingNetwork/trustAnchor/v1'; }, EMBEDDED);
    part('new-anchor-without-keys',    'Refuses an epoch recovery whose new anchor names no keys.', one => { one.newAnchor = without(one.newAnchor, 'keys'); },
         [ 'A trust anchor names the identity keys of the roaming network operator by their @ids, per holder!', 'The keys of a trust anchor must be a JSON array!' ]);
    anchorOf('of-another-network',     'Refuses an epoch recovery whose new anchor is one of another roaming network.', one => { one['@id'] = 'rn-other'; one.urls = [ 'https://poi.example.org/RNs/rn-other' ]; }, PUBLIC);
    anchorOf('http',                   'Refuses an epoch recovery whose new anchor names a URL of the scheme http.', one => { one.urls = [ 'http://poi.example.org/RNs/rn-life' ]; }, PUBLIC);
    anchorOf('localhost',              'Refuses an epoch recovery whose new anchor names a URL of localhost.', one => { one.urls = [ 'https://localhost/RNs/rn-life' ]; }, PUBLIC);
    anchorOf('second-url-ipv4',        'Refuses an epoch recovery whose new anchor names, second, a URL of an IPv4 address.', one => { one.urls.push('https://192.0.2.1/RNs/rn-life'); }, PUBLIC);
    anchorOf('holder-as-array-of-one', 'Refuses an epoch recovery whose new anchor names the one key of its first holder within an array.', one => { one.keys[0] = [ one.keys[0] ]; }, WRITTEN);
    taken('new-anchor-name-as-given',  'Verifies an epoch recovery whose new anchor has a name with a space at its end: its texts are held as given.', {}, build({ change: one => ({ ...one, newAnchor: { ...one.newAnchor, name: { en: 'Recovered ' } } }) }));


    // ---- Its genesis

    const GENESIS = 'Epoch recovery recoveryGenesis must be a valid genesis commit of newEpoch!';
    const genesis = (id, description, more, reason = GENESIS) =>
        refused(`genesis-${id}`, description, { recovery: canonical(build({ recoveryGenesis: identified(more) }).full) }, reason);

    part('without-genesis',            'Refuses an epoch recovery without its recovery genesis.', one => without(one, 'recoveryGenesis'), 'Invalid recoveryGenesis in epoch recovery document!');
    genesis('of-another-network',      'Refuses an epoch recovery whose genesis is one of another roaming network.', { roamingNetworkId: 'rn-other' });
    genesis('of-another-epoch',        'Refuses an epoch recovery whose genesis is one of the epoch 3, its new epoch being 2.', { epoch: 3 });
    genesis('of-other-profiles',       'Refuses an epoch recovery whose genesis is of profiles accepting Ed25519 alone, its new epoch being of others.', { profiles: { ...profiles, signatureAlgorithms: [ 'Ed25519' ] } });
    const later = identified({ revision: 1, parentIds: [ genesisBefore['@id'] ] });
    read.push(vectorOf('genesis-of-another-revision', 'Refuses an epoch recovery whose genesis is a commit of the revision 1, following the genesis of the epoch 1.', { recovery: canonical(build({ recoveryGenesis: later }).full) },
                       [ `The genesis of an epoch after the first one names the profiles of the epoch, no other commit does: '${later['@id']}'!`, `The commit '${later['@id']}' must have parents and a change set, or neither, as a genesis commit!` ], base));
    content('genesis-of-epoch-1',      'Refuses an epoch recovery whose genesis is the one of the abandoned epoch.', one => { one.recoveryGenesis = genesisBefore; }, GENESIS);


    // ---- Its new operator

    const ONE_OF_TWO = 'The key statement is signed by trusted identity keys of 1 holder, not of 2!';
    const holders = (more) => newOperatorOf({ identityKeys: [ alphaId, gammaId ], certified: [ [ alphaSig, alphaId ], [ gammaSig, gammaId ] ], ...more });

    part('without-new-operator',       'Refuses an epoch recovery naming no new operator.', one => without(one, 'newOperator'), 'Invalid newOperator in epoch recovery document!');
    part('new-operator-without-key-statement', 'Refuses an epoch recovery whose new operator carries no key statement.', one => { one.newOperator = without(one.newOperator, 'keyStatement'); }, 'Epoch recovery newOperator keyStatement does not satisfy newAnchor quorum!');
    for (const [ id, description, made, reason ] of [
             [ 'new-operator-key-statement-one-holder', 'Refuses an epoch recovery whose new operator carries a key statement signed by Alpha alone: newAnchor asks for 2 holders.', holders({ ksSigners: [ alphaId ] }),
               `The key statement of the roaming network operator 'DE*RNO' is not signed by identity keys of 2 of its holders: ${ONE_OF_TWO}` ],
             [ 'new-operator-key-statement-other-keys', 'Refuses an epoch recovery whose new operator is the one of the abandoned epoch, whose key statement names Alpha and Beta: Beta is no holder of newAnchor.', { ...holders(), operator: operatorOfAnchor },
               ONE_OF_TWO ] ])
        read.push(vectorOf(id, description, { recovery: canonical(build({ newOf: made }).full), recoveryVersion: canonical({ ...network, operator: made.operator }) }, reason, base));


    // ---- Its reason and its window

    const REASON = 'Epoch recovery reason must be a non-empty trimmed string!';
    const WINDOW = 'Invalid signedAt / validUntil window on epoch recovery document!';

    content('without-reason',          'Refuses an epoch recovery naming no reason.', one => without(one, 'reason'), REASON);
    content('empty-reason',            'Refuses an epoch recovery whose reason is empty.', one => { one.reason = ''; }, REASON);
    content('reason-with-a-space',     'Refuses an epoch recovery whose reason begins with a space.', one => { one.reason = ` ${one.reason}`; }, REASON);
    content('reason-with-a-line-feed', 'Refuses an epoch recovery whose reason holds a line feed.', one => { one.reason = 'Loss of\nBeta'; }, REASON);
    content('reason-1025-characters',  'Refuses an epoch recovery whose reason has 1025 characters, one more than the 1024 there may be.', one => { one.reason = 'r'.repeat(1025); }, REASON);
    content('reason-number',           'Refuses an epoch recovery whose reason is the number 5.', one => { one.reason = 5; }, REASON, TEXT);
    content('reason-boolean',          'Refuses an epoch recovery whose reason is true.', one => { one.reason = true; }, REASON, TEXT);
    content('reason-object',           'Refuses an epoch recovery whose reason is an object of languages.', one => { one.reason = { en: one.reason }; }, REASON, TEXT);
    taken('reason-1024-characters',    'Verifies an epoch recovery whose reason has 1024 characters, the most there may be.', {}, build({ change: one => ({ ...one, reason: 'r'.repeat(1024) }) }));

    content('without-valid-until',     'Refuses an epoch recovery naming no validUntil.', one => without(one, 'validUntil'), WINDOW);
    content('valid-until-signed-at',   'Refuses an epoch recovery whose validUntil is its signedAt.', one => { one.validUntil = one.signedAt; }, WINDOW);
    content('valid-until-before',      'Refuses an epoch recovery whose validUntil is before its signedAt.', one => { one.validUntil = '2026-10-20T12:14:59.999Z'; }, WINDOW);
    content('valid-until-without-milliseconds', 'Refuses an epoch recovery whose validUntil has no milliseconds.', one => { one.validUntil = validUntil.replace('.000Z', 'Z'); }, WINDOW);
    content('valid-until-with-offset', 'Refuses an epoch recovery whose validUntil is of another offset than UTC.', one => { one.validUntil = validUntil.replace('Z', '+00:00'); }, WINDOW);


    // ---- Its signatures, as they are written

    const HOLDER  = 'Invalid or duplicate surviving holder signature!';
    const WITNESS = 'Invalid or duplicate recovery witness signature!';
    const ENTRIES = 'Epoch recovery witnessSignatures must hold 1 to 32 entries!';
    const holder  = (id, description, change, reason = HOLDER, name = undefined)  => signatures(`holder-signature-${id}`,  description, one => { one.survivingHolderSignatures[0] = changed(one.survivingHolderSignatures[0], change); }, reason, name);
    const witness = (id, description, change, reason = WITNESS, name = undefined) => signatures(`witness-signature-${id}`, description, one => { one.witnessSignatures[1] = changed(one.witnessSignatures[1], change); }, reason, name);
    // Keys nobody holds: 33 signatures, each by another key.
    const someKeyId = (index) => index.toString(16).padStart(64, '0');

    signatures('holder-signatures-no-array', 'Refuses an epoch recovery whose survivingHolderSignatures are one signature, not an array.', one => { [ one.survivingHolderSignatures ] = one.survivingHolderSignatures; }, 'Invalid survivingHolderSignatures array!');
    signatures('holder-signatures-33', 'Refuses an epoch recovery of 33 signatures of surviving holders, one more than the 32 there may be.',
               one => { one.survivingHolderSignatures.push(...Array.from({ length: 32 }, (_, index) => ({ ...one.survivingHolderSignatures[0], keyId: someKeyId(index) }))); }, 'Invalid survivingHolderSignatures array!');
    signatures('holder-signature-text', 'Refuses an epoch recovery whose signature of a surviving holder is a text.', one => { one.survivingHolderSignatures[0] = one.survivingHolderSignatures[0].value; }, 'Invalid surviving holder signature!');
    holder('unknown-property',         'Refuses a signature of a surviving holder naming its role, which it does not.', one => { one.role = 'survivingHolder'; }, "A surviving holder signature must not name the property 'role'!");
    holder('without-algorithm',        'Refuses a signature of a surviving holder without its algorithm.', one => without(one, 'algorithm'));
    holder('without-value',            'Refuses a signature of a surviving holder without its value.', one => without(one, 'value'));
    holder('blank-value',              'Refuses a signature of a surviving holder whose value is a space.', one => { one.value = ' '; });
    holder('key-id-uppercase',         'Refuses a signature of a surviving holder whose keyId is in uppercase.', one => { one.keyId = one.keyId.toUpperCase(); });
    signatures('holder-signature-twice', 'Refuses an epoch recovery naming the signature of its surviving holder twice.', one => { one.survivingHolderSignatures.push(one.survivingHolderSignatures[0]); }, HOLDER);

    signatures('without-witness-signatures', 'Refuses an epoch recovery without witnessSignatures.', one => without(one, 'witnessSignatures'), ENTRIES);
    signatures('empty-witness-signatures', 'Refuses an epoch recovery whose witnessSignatures are empty.', one => { one.witnessSignatures = []; }, ENTRIES);
    signatures('witness-signatures-33', 'Refuses an epoch recovery of 33 signatures of witnesses, one more than the 32 there may be.',
               one => { one.witnessSignatures.push(...Array.from({ length: 31 }, (_, index) => ({ ...one.witnessSignatures[0], keyId: someKeyId(index) }))); }, ENTRIES);
    signatures('witness-signature-text', 'Refuses an epoch recovery whose second signature of a witness is a text.', one => { one.witnessSignatures[1] = one.witnessSignatures[1].value; }, 'Invalid recovery witness signature!');
    witness('unknown-property',        'Refuses a signature of a witness naming its role, which it does not.', one => { one.role = 'witness'; }, "A recovery witness signature must not name the property 'role'!");
    witness('without-witness',         'Refuses a signature of a witness not naming the witness.', one => without(one, 'witness'));
    witness('witness-with-a-space',    'Refuses a signature of a witness naming the witness with a space at its end.', one => { one.witness += ' '; });
    witness('without-algorithm',       'Refuses a signature of a witness without its algorithm.', one => without(one, 'algorithm'));
    witness('key-id-62-digits',        'Refuses a signature of a witness whose keyId has 62 digits.', one => { one.keyId = one.keyId.slice(2); });
    witness('without-value',           'Refuses a signature of a witness without its value.', one => without(one, 'value'));
    witness('without-signed-at',       'Refuses a signature of a witness without its signedAt.', one => without(one, 'signedAt'));
    witness('signed-at-without-milliseconds', 'Refuses a signature of a witness whose signedAt has no milliseconds.', one => { one.signedAt = one.signedAt.replace('.000Z', 'Z'); });
    signatures('witness-signature-twice', 'Refuses an epoch recovery naming a signature of a witness twice.', one => { one.witnessSignatures.push(one.witnessSignatures[0]); }, WITNESS);
    signatures('witness-signature-witness-number', 'Refuses an epoch recovery whose third signature, of a key the verifier does not know, names its witness as the number 5.',
               one => { one.witnessSignatures.push({ ...one.witnessSignatures[0], witness: 5, keyId: someKeyId(1) }); }, WITNESS, TEXT);


    // ---- What the verifier asks for

    const POLICY = 'Epoch recovery requires at least 1 anchor witness and 1 recovery witness!';
    const TIME   = 'Epoch recovery ceremony is not valid at the evaluation timestamp!';

    refused('required-holders-negative',   'Refuses an epoch recovery where the verifier asks for -1 surviving holders, also where it allows for none.', { requiredSurvivingHolders: -1, allowZeroSurvivingHolders: true }, 'Zero surviving holders require explicit AllowZeroSurvivingHolders policy override!');
    refused('required-anchor-witnesses-0', 'Refuses an epoch recovery where the verifier asks for no witness of the anchor.', { requiredAnchorWitnesses: 0 }, POLICY);
    refused('required-recovery-witnesses-0', 'Refuses an epoch recovery where the verifier asks for no witness of the recovery.', { requiredRecoveryWitnesses: 0 }, POLICY);
    refused('before-signed-at',            'Refuses an epoch recovery verified a millisecond before its signedAt.', { at: '2026-10-20T12:14:59.999Z' }, TIME);
    refused('after-valid-until',           'Refuses an epoch recovery verified a millisecond after its validUntil.', { at: '2026-10-27T12:15:00.001Z' }, TIME);
    taken('at-signed-at',                  'Verifies an epoch recovery at its signedAt.', { at: signedAt });
    taken('at-valid-until',                'Verifies an epoch recovery at its validUntil.', { at: validUntil });
    const otherAnchor = changed(JSON.parse(base.oldAnchor), one => { one['@id'] = 'rn-other'; one.urls = [ 'https://poi.example.org/RNs/rn-other' ]; });
    refused('trust-anchor-of-another-network', 'Refuses an epoch recovery where the trust anchor of the verifier is one of another roaming network.', { oldAnchor: canonical(otherAnchor) }, 'Epoch recovery roamingNetworkId does not match the local pre-loss trust anchor!');


    // ---- The versions

    refused('another-anchor-version',      'Refuses an epoch recovery with the version before the one of its anchor checkpoint.', { anchorVersion: canonical(networkBefore) }, 'anchorVersion does not match anchorCheckpoint ETags!');
    refused('another-recovery-version',    'Refuses an epoch recovery with the version of its anchor checkpoint as the one of its genesis.', { recoveryVersion: base.anchorVersion }, 'recoveryVersion does not match recoveryGenesis ETags!');
    const signedTwice = holders({ certified: [ [ alphaSig, alphaId ], [ gammaSig, gammaId ], [ alphaSig2, alphaId ] ] });
    content('operator-not-of-recovery-version', 'Refuses an epoch recovery whose new operator certifies a signing key more than the one of the recovery version.', one => { one.newOperator = signedTwice.operator; }, 'RecoveryVersion operator does not match epoch recovery newOperator!');


    // ---- The signatures of its genesis, each one by a key the new operator certifies

    const ofOperator = (made, more = {}) => ({ recovery: canonical(build({ newOf: made, ...more }).full), recoveryVersion: canonical(made.network) });
    const INVALID    = (key, why) => `Invalid roamingNetworkOperator signature of the recovery genesis by '${key.id}': ${why}!`;
    const NOT_VALID  = (key) => INVALID(key, `its key '${key.id}' is not valid at its signedAt or not for signing as a party`);

    refused('genesis-one-holder-twice',    'Refuses an epoch recovery whose genesis is signed by two signing keys of Alpha: 1 of 2 holders of newAnchor.', ofOperator(signedTwice, { genesisSigners: [ { key: alphaSig }, { key: alphaSig2 } ] }),
            'Recovery genesis carries roamingNetworkOperator signatures of 1 holder(s) of newAnchor, requiring 2!', { control: { ...base, ...ofOperator(signedTwice) } });
    const ofValues = holders({ certified: [ [ alphaSig, alphaId ], [ gammaSig, gammaId ], [ gammaValues, gammaId ] ] });
    refused('genesis-key-of-another-usage', 'Refuses an epoch recovery whose genesis is signed by Gamma with a key for price statements alone.', ofOperator(ofValues, { genesisSigners: [ { key: alphaSig }, { key: gammaValues } ] }),
            NOT_VALID(gammaValues), { control: { ...base, ...ofOperator(ofValues) } });
    const ofLate = holders({ certified: [ [ alphaSig, alphaId ], [ gammaSig, gammaId ], [ gammaLate, gammaId ] ] });
    refused('genesis-key-not-yet-valid',   'Refuses an epoch recovery whose genesis is signed by Gamma with a key valid from an hour later on.', ofOperator(ofLate, { genesisSigners: [ { key: alphaSig }, { key: gammaLate } ] }),
            NOT_VALID(gammaLate), { control: { ...base, ...ofOperator(ofLate) } });
    const ofEpsilon = newOperatorOf({ identityKeys: [ alphaId, gammaId, epsilonId ], ksSigners: [ alphaId, gammaId ], certified: [ [ alphaSig, alphaId ], [ gammaSig, gammaId ], [ epsilonSig, epsilonId ] ] });
    const ofTwo     = { ...ofEpsilon, anchor: { ...ofEpsilon.anchor, keys: ofEpsilon.anchor.keys.filter(id => id !== epsilonId.id) } };
    refused('genesis-key-of-a-holder-not-of-new-anchor', 'Refuses an epoch recovery whose genesis is signed besides by a key of Epsilon, whose identity key the new operator holds and newAnchor does not name.',
            ofOperator(ofTwo, { genesisSigners: [ { key: alphaSig }, { key: gammaSig }, { key: epsilonSig } ] }),
            INVALID(epsilonSig, `The signing key '${epsilonSig.id}' is certified by the identity key '${epsilonId.id}', which is not trusted!`), { control: { ...base, ...ofOperator(ofTwo) } });


    // ---- The surviving holders and the witnesses

    const holdersOf = (count, required) => `Epoch recovery carries ${count} surviving holder signature(s), requiring ${required}!`;
    const orgsOf    = (count, required) => `Epoch recovery is signed by ${count} trusted witness organization(s), requiring ${required}!`;
    const keyGiven  = (list, key, more) => list.map(text => JSON.parse(text)['@id'] === key.id ? canonical({ ...JSON.parse(text), ...more }) : text);
    const witnessGiven = (name, more) => base.witnesses.map(one => one.witness === name ? { ...one, ...more } : one);
    const signedBy  = (...signers) => ({ recovery: canonical(build({ witnessSigners: signers }).full) });
    const W1 = { witness: 'WITNESS-1', key: wit1 }, W2 = { witness: 'WITNESS-2', key: wit2 }, W3 = { witness: 'WITNESS-3', key: wit3 };

    refused('holder-signature-not-verifying', 'Refuses an epoch recovery whose signature of its surviving holder is one over another recovery.', { recovery: canonical(changed(build({}).full, one => { one.survivingHolderSignatures = build({ change: other => ({ ...other, reason: 'Another one' }) }).full.survivingHolderSignatures; })) },
            'Invalid surviving holder signature on epoch recovery!');
    refused('holder-key-expired',          'Refuses an epoch recovery whose surviving holder signs with an identity key not valid any more at its signedAt.', { oldIdentityKeys: keyGiven(base.oldIdentityKeys, alphaId, { notAfter: '2026-10-20T12:14:59.999Z' }) },
            `Surviving holder identity key '${alphaId.id}' was not valid at signedAt!`);
    refused('holder-key-not-given',        'Refuses an epoch recovery where the verifier does not hold the identity key of the surviving holder: its signature is passed over.', { oldIdentityKeys: base.oldIdentityKeys.filter(text => JSON.parse(text)['@id'] !== alphaId.id) }, holdersOf(0, 1));
    refused('holder-of-new-anchor-only',   'Refuses an epoch recovery signed by Gamma as its surviving holder, a holder of the new anchor and none of the old one, also where the verifier holds its key.',
            { recovery: canonical(build({ survivingSigners: [ gammaId ] }).full), oldIdentityKeys: [ ...base.oldIdentityKeys, canonical(gammaId.json) ] }, holdersOf(0, 1));
    const both     = build({ survivingSigners: [ alphaId, betaId ] });
    const oneOfTwo = changed(JSON.parse(base.oldAnchor), one => { one.keys = [ [ ...one.keys ] ]; delete one.minConsensus; });
    refused('two-keys-of-one-holder',      'Refuses an epoch recovery signed by two keys of the old trust anchor, which one holder holds: 1 vote, the verifier asking for 2.', { recovery: canonical(both.full), oldAnchor: canonical(oneOfTwo), requiredSurvivingHolders: 2 }, holdersOf(1, 2),
            { control: { ...base, recovery: canonical(both.full), requiredSurvivingHolders: 2 } });
    taken('two-surviving-holders',         'Verifies an epoch recovery signed by both holders of the old trust anchor, as many as the verifier asks for.', { requiredSurvivingHolders: 2 }, both, { signedBySurvivingHolderIds: [ 0, 1 ] });
    taken('signature-of-no-holder-passed-over', 'Verifies an epoch recovery signed by Gamma besides its surviving holder: a key the old trust anchor does not name is passed over.', {}, build({ survivingSigners: [ alphaId, gammaId ] }));

    refused('witness-signature-not-verifying', 'Refuses an epoch recovery whose signature of WITNESS-2 is one over another recovery.', { recovery: canonical(changed(build({}).full, one => { one.witnessSignatures[1] = build({ change: other => ({ ...other, reason: 'Another one' }) }).full.witnessSignatures[1]; })) },
            'Invalid witness signature on epoch recovery!');
    refused('witness-key-expired',         'Refuses an epoch recovery whose WITNESS-2 signs with a key valid when it signed the anchor checkpoint, and not any more.', { witnesses: witnessGiven('WITNESS-2', { key: canonical({ ...wit2.json, notAfter: '2026-10-20T12:10:00.000Z' }) }) },
            `Recovery witness key '${wit2.id}' is not valid or authorized for 'party'!`);
    refused('witness-key-of-another-usage', 'Refuses an epoch recovery whose WITNESS-2 signs with a key for price statements alone, one witness of the anchor asked for.', { witnesses: witnessGiven('WITNESS-2', { key: canonical({ ...wit2.json, usages: [ 'priceStatements' ] }) }), requiredAnchorWitnesses: 1 },
            `Recovery witness key '${wit2.id}' is not valid or authorized for 'party'!`, { control: { ...base, requiredAnchorWitnesses: 1 } });
    refused('anchor-witness-key-not-yet-valid', 'Refuses an epoch recovery whose anchor checkpoint WITNESS-2 signed with a key valid from a minute later on.', { witnesses: witnessGiven('WITNESS-2', { key: canonical({ ...wit2.json, notBefore: '2026-10-20T12:05:00.000Z' }) }) },
            'Anchor checkpoint carries 1 trusted witness organization(s), requiring 2!');
    refused('witness-signature-not-trusted', 'Refuses an epoch recovery signed by WITNESS-1 and by a witness the verifier does not trust, which is passed over.', signedBy(W1, { witness: 'WITNESS-9', key: wit2 }), orgsOf(1, 2));
    refused('witness-signature-of-another-key', 'Refuses an epoch recovery signed by WITNESS-1 and, as WITNESS-2, with the key of WITNESS-3: passed over.', signedBy(W1, { witness: 'WITNESS-2', key: wit3 }), orgsOf(1, 2));
    refused('witnesses-of-one-organization', 'Refuses an epoch recovery signed by WITNESS-1 and WITNESS-3 of one organization, its anchor by two.', { ...signedBy(W1, W3), witnesses: witnessGiven('WITNESS-3', { organization: base.witnesses[0].organization }) }, orgsOf(1, 2),
            { control: { ...base, ...signedBy(W1, W3) } });
    refused('witness-signed-after-valid-until', 'Refuses an epoch recovery WITNESS-2 signed a millisecond after its validUntil: passed over.', signedBy(W1, { ...W2, signedAt: '2026-10-27T12:15:00.001Z' }), orgsOf(1, 2));
    taken('witness-signed-at-valid-until', 'Verifies an epoch recovery WITNESS-2 signed at its validUntil.', {}, build({ witnessSigners: [ W1, { ...W2, signedAt: validUntil } ] }));
    taken('witnesses-without-organizations', 'Verifies an epoch recovery whose witnesses name no organization: each is one of its own.', { witnesses: base.witnesses.map(one => without(one, 'organization')) });
    taken('witness-signatures-32',         'Verifies an epoch recovery of 32 signatures of witnesses, the most there may be, 30 of them of keys the verifier does not know.', {},
          { ...build({}), full: changed(build({}).full, one => { one.witnessSignatures.push(...Array.from({ length: 30 }, (_, index) => ({ ...one.witnessSignatures[0], keyId: someKeyId(index) }))); }) });

    return { vectors, read };

}
