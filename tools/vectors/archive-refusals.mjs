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
import { utf8 } from '../lib/crypto.mjs';
import { canonical, copyOf, eTagsOf, hashOf, mth } from '../lib/encoding.mjs';
import { quoted } from '../lib/io.mjs';
import { changeSetIdOf, commitIdOf } from '../lib/poi.mjs';

/**
 * What an archive segment (10.6) is refused for, unredacted or redacted, one change of it each, and what is taken at the
 * edges. `segment` is the unredacted segment of the genesis commit and two commits, `redacted` the same with DE*GEF*S2
 * erased from its base and its first commit, `checkpoints` the two of its commits, `makeCheckpoint` signs another one.
 */
export function archiveRefusals({ basis, segment, redacted, checkpoints, makeCheckpoint }) {

    quoted(SPEC, 'digests, `base.prunedRoamingNetwork` still computes', 'the pruned base of a redacted segment, 10.6');
    quoted(SPEC, 'hashed with `hashAlgorithm`, default the first', 'the hash algorithm of a pruned base not given, 10.6');
    quoted(SPEC, '(both omitted when empty so', 'that empty archived statement batches are omitted, 10.6');
    quoted(SPEC, 'text, never fetches it, and MUST refuse a context it does not know', 'that an unknown context is refused, 1.1');
    quoted(SPEC, 'The **archive** of a history has one **segment** per compaction, numbered from 1', 'the numbers of segments, 10.6');

    const vectors = [];
    const given   = (value, more = {}) => ({ segment: canonical(value), checkpoints: checkpoints.map(checkpoint => canonical(checkpoint)), ...more });
    const changed = (value, change) => { const copy = copyOf(value); return change(copy) ?? copy; };

    const [ c1, c2 ]   = segment.commits;
    const [ cp0, cp1 ] = checkpoints;
    const root         = segment.base.commit;

    const resultOf = (more = {}) => ({
        segmentNumber:                 1,
        baseRedacted:                  true,
        redactedCommitIds:             [ c1['@id'] ],
        verifiedCheckpointIds:         [ cp0['@id'], cp1['@id'] ],
        archivedPriceCheckpointCount:  1,
        archivedStatusCheckpointCount: 1,
        ...more,
    });
    const UNREDACTED = { baseRedacted: false, redactedCommitIds: [] };

    const taken = (id, description, inputs, result, name) =>
        vectors.push({ id: `lifecycle-archive-${id}`, description, basis, expected: 'accepted', ...(name === undefined ? {} : deviation(name)), ...inputs, result });

    /** `reason` as both word it, or [ WWCP_POI3, WWCP_POI.TS ]. */
    const refusedOf = (control) => (id, description, inputs, reason, name) =>
        vectors.push({ id: `lifecycle-archive-refused-${id}`, description, basis, expected: 'refused',
                       ...(Array.isArray(reason) ? { reasons: { [CSHARP]: reason[0], [TYPESCRIPT]: reason[1] } } : { reason }),
                       ...(name === undefined ? {} : deviation(name)), ...inputs, control });

    const ofWhole    = refusedOf(given(segment));
    const ofRedacted = refusedOf(given(redacted));

    /** The unredacted segment changed, refused. */
    const whole   = (id, description, change, reason, name) => ofWhole(id, description, given(changed(segment, change)), reason, name);
    /** The redacted segment changed, refused. */
    const erased  = (id, description, change, reason, name) => ofRedacted(id, description, given(changed(redacted, change)), reason, name);
    /** The redacted commit changed, refused. */
    const stub    = (id, description, change, reason, name) => erased(`redacted-commit-${id}`, description, one => { one.commits[0] = changed(one.commits[0], change); }, reason, name);
    /** What it names as redacted changed, refused. */
    const marker  = (id, description, change, reason, name) => stub(`marker-${id}`, description, one => { one.redacted = changed(one.redacted, change); }, reason, name);


    // ---- The segment and its information

    const INFO    = 'Invalid information of an archive segment!';
    const NAMES   = (commits, end, size, endId) => `The archive segment 1 names ${commits} commits, ending with '${end}', not ${size} ending with its end '${endId}'!`;
    const COUNT   = 'Archive segment commits do not match info.commitIds count!';
    const CONTEXT = 'https://open.charging.cloud/contexts/wwcp/roamingNetwork/archiveSegment/v2';

    taken('without-context', 'Verifies the unredacted segment without its @context.', given(without(segment, '@context')), resultOf(UNREDACTED));

    whole('unknown-property',      'Refuses a segment naming a property segments do not have.', one => { one.note = 'x'; }, "An archive segment must not name the property 'note'!");
    whole('another-context',       'Refuses a segment of another @context.', one => { one['@context'] = CONTEXT; }, 'Invalid archive segment @context!');
    whole('without-info',          'Refuses a segment without its info.', one => without(one, 'info'), [ 'Invalid archive segment info!', 'The information of an archive segment must be a JSON object!' ]);
    whole('info-another-context',  'Refuses a segment whose info is of the @context of a segment.', one => { one.info['@context'] = one['@context']; }, 'The JSON-LD context of the information of an archive segment must be');
    whole('info-number-zero',      'Refuses the segment 0: segments are numbered from 1.', one => { one.info.number = 0; }, "The property 'number' must be a whole number from 1 to 9007199254740991!", 'archive-info-as-written');
    whole('info-another-size',     'Refuses an info of the size 3 naming two commits.', one => { one.info.size = 3; }, NAMES(2, c2['@id'], 3, c2['@id']), 'archive-info-as-written');
    whole('info-another-root',     'Refuses a segment whose base commit is not the rootId of its info.', one => { one.info.rootId = c1['@id']; },
          [ 'Archive segment base commit does not match info.rootId and info.fromRevision!', 'Archive segment base commit does not match info rootId / fromRevision!' ]);
    whole('info-another-from-revision', 'Refuses a segment whose base commit is not at the fromRevision of its info.', one => { one.info.fromRevision = 1; },
          [ 'Archive segment base commit does not match info.rootId and info.fromRevision!', 'Archive segment base commit does not match info rootId / fromRevision!' ]);
    whole('info-another-end',      'Refuses a segment whose last commit is not the endId of its info.', one => { one.info.endId = c1['@id']; },
          [ 'Archive segment last commitId must equal info.endId!', NAMES(2, c2['@id'], 2, c1['@id']) ]);
    whole('info-another-to-revision', 'Refuses a segment whose last commit is not at the toRevision of its info.', one => { one.info.toRevision = 3; }, 'Archive segment does not terminate at info.endId / info.toRevision!');
    whole('info-one-commit-id',    'Refuses a segment of two commits whose info names the last one alone.', one => { one.info.commitIds = [ c2['@id'] ]; one.info.size = 1; },
          [ COUNT, 'Archive segment commits count (2) does not match info.size (1)!' ]);
    whole('info-archived-at-without-milliseconds', 'Refuses an archivedAt without milliseconds.', one => { one.info.archivedAt = '2026-10-20T12:06:00Z'; }, "The timestamp 'archivedAt'", 'archive-info-as-written');


    // ---- Its base

    const BASE   = 'Invalid base commit in archive segment!';
    const EITHER = 'Archive segment base must carry either roamingNetwork or prunedRoamingNetwork!';

    whole('without-base',          'Refuses a segment without its base.', one => without(one, 'base'), [ BASE, 'Archive segment base must be a JSON object!' ]);
    whole('base-without-commit',   'Refuses a base without its commit.', one => { delete one.base.commit; }, [ BASE, 'must be a JSON object!' ]);
    whole('base-without-network',  'Refuses a base of its commit alone.', one => { delete one.base.roamingNetwork; }, EITHER);
    whole('base-another-network',  'Refuses a base whose roaming network is not the one of its commit.', one => { one.base.roamingNetwork.name.en = 'Another Name'; }, 'Archive segment base roamingNetwork does not match base commit ETags!');
    erased('base-unknown-hash-algorithm',  'Refuses a pruned base of the hash algorithm md5.', one => { one.base.hashAlgorithm = 'md5'; }, [ 'Invalid prunedRoamingNetwork in archive segment base!', "Redacted archive segment base requires a valid 'hashAlgorithm'!" ]);
    erased('base-another-hash-algorithm',  'Refuses a pruned base of the hash algorithm sha512, which its commit names no effectiveTree ETag of.', one => { one.base.hashAlgorithm = 'sha512'; },
           [ 'its audit path must be an array of lowercase hexadecimal digests of sha512!', 'must be 128 lowercase hexadecimal digits!' ]);
    erased('base-hash-algorithm-null', 'Refuses a pruned base of the hashAlgorithm null: null is not left out.', one => { one.base.hashAlgorithm = null; }, "Redacted archive segment base requires a valid 'hashAlgorithm'!", 'archive-hash-algorithm-null');
    erased('base-pruned-text',     'Refuses a pruned base that is a text.', one => { one.base.prunedRoamingNetwork = 'x'; }, [ 'Invalid prunedRoamingNetwork in archive segment base!', 'Archive segment base prunedRoamingNetwork must be a JSON object!' ]);

    taken('pruned-base-without-hash-algorithm', 'Verifies a pruned base giving no hashAlgorithm: it is the one of the first effectiveTree ETag of its commit, sha256.',
          given(changed(redacted, one => { delete one.base.hashAlgorithm; })), resultOf(), 'archive-hash-algorithm-default');


    // ---- Its commits

    /** A commit after the root, the first one changed and identified anew. */
    const commitOf = (change, before = c1) => {
        const body = changed(without(before, '@id'), change);
        return { '@id': commitIdOf(body, 'sha256'), ...body };
    };
    /** The segment of the root and one commit alone, without archived statements and checkpoints. */
    const alone    = (commit, base = segment.base) => ({
        '@context': segment['@context'],
        info:       { ...segment.info, rootId: base.commit['@id'], endId: commit['@id'], toRevision: commit.revision, size: 1, commitIds: [ commit['@id'] ] },
        base,
        commits:    [ commit ],
    });
    const CHAIN    = (commit) => `Unredacted commit '${commit['@id']}' violates segment chain invariants!`;
    const ofOne    = refusedOf({ segment: canonical(alone(c1)), checkpoints: [] });
    const chained  = (id, description, change) => {
        const commit = commitOf(change);
        ofOne(id, description, { segment: canonical(alone(commit)), checkpoints: [] }, CHAIN(commit));
    };

    whole('without-commits',       'Refuses a segment without its commits.', one => without(one, 'commits'), [ COUNT, 'Archive segment commits must be a JSON array!' ]);
    whole('a-commit-missing',      'Refuses a segment without its last commit.', one => { one.commits.pop(); }, [ COUNT, 'Archive segment commits count (1) does not match info.size (2)!' ]);
    whole('commit-no-object',      'Refuses a segment giving the identification of a commit in its place.', one => { one.commits[0] = c1['@id']; }, 'Archive segment commit 0 must be a JSON object!');
    whole('commits-out-of-order',  'Refuses the commits of a segment the last one first.', one => { one.commits.reverse(); },
          [ `Archive segment commit 0 id '${c2['@id']}' does not match info.commitIds[0] '${c1['@id']}'!`, CHAIN(c2) ]);
    chained('commit-of-another-network', 'Refuses a commit of another roaming network.', one => { one.roamingNetworkId = 'rn-other'; one.changeSet.roamingNetworkId = 'rn-other'; one.changeSet['@id'] = changeSetIdOf(without(one.changeSet, '@id')); });
    chained('commit-of-revision-two',    'Refuses a commit of the revision 2 after the root of the revision 0.', one => { one.revision = 2; });
    chained('commit-of-another-parent',  'Refuses a commit whose parent is not the commit before it.', one => { one.parentIds = [ c2['@id'] ]; });


    // ---- A redacted commit: identified by the info, its ETags and revision proven by a checkpoint, the rest as it was

    const STUB = `Invalid redacted commit '${c1['@id']}'!`;

    stub('with-signatures',      'Refuses a redacted commit giving signatures, an empty array.', one => { one.signatures = []; }, `Redacted commit '${c1['@id']}' must omit changeSet and signatures!`);
    stub('unknown-property',     'Refuses a redacted commit naming a property it does not have.', one => { one.note = 'x'; }, "A redacted archive commit must not name the property 'note'!");
    stub('another-context',      'Refuses a redacted commit of another @context.', one => { one['@context'] = one['@context'].replace('/v3', '/v2'); }, 'Invalid @context on redacted archived commit!', 'archive-redacted-commit-context');
    stub('another-id',           'Refuses a redacted commit of another @id than its info names.', one => { one['@id'] = c2['@id']; }, [ STUB, `Redacted commit @id '${c2['@id']}' does not match info.commitIds[0]!` ]);
    stub('another-network',      'Refuses a redacted commit of another roaming network.', one => { one.roamingNetworkId = 'rn-other'; }, 'Redacted commit roamingNetworkId mismatch!');
    stub('revision-two',         'Refuses a redacted commit of the revision 2 after the root of the revision 0.', one => { one.revision = 2; }, `Redacted commit '${c1['@id']}' revision mismatch!`);
    stub('revision-text',        'Refuses a redacted commit whose revision is a text.', one => { one.revision = '1'; }, [ STUB, "The property 'revision' must be a whole number from 1 to 9007199254740991!" ]);
    stub('another-parent',       'Refuses a redacted commit whose parent is not the commit before it.', one => { one.parentIds = [ c2['@id'] ]; }, `Redacted commit '${c1['@id']}' parentIds do not reference previous commit!`);
    stub('no-parents',           'Refuses a redacted commit of no parents.', one => { one.parentIds = []; }, `Redacted commit '${c1['@id']}' parentIds do not reference previous commit!`);
    stub('without-parents',      'Refuses a redacted commit without its parentIds.', one => without(one, 'parentIds'), [ `Redacted commit '${c1['@id']}' parentIds do not reference previous commit!`, 'Redacted commit parentIds must be a JSON array!' ]);
    stub('parent-number',        'Refuses a redacted commit naming the number 1 as a parent beside the commit before it.', one => { one.parentIds.push(1); }, "The property 'p' must be a text!", 'archive-other-elements');
    stub('no-etags',             'Refuses a redacted commit of no ETags.', one => { one.eTags = []; }, [ 'Commit eTags must be non-empty!', `Redacted commit '${c1['@id']}' must carry hex eTags!` ]);
    stub('without-etags',        'Refuses a redacted commit without its eTags.', one => without(one, 'eTags'), [ STUB, 'Redacted commit eTags must be a JSON array!' ]);
    stub('etag-in-base64',       'Refuses a redacted commit giving an ETag in Base64.', one => { one.eTags[0] = [ 'json', 'sha256', 'base64', Buffer.from(one.eTags[0][3], 'hex').toString('base64') ]; }, "must be written in hex, not in 'base64'");
    stub('etag-of-md5',          'Refuses a redacted commit giving an ETag of md5.', one => { one.eTags[0][1] = 'md5'; }, 'Unsupported ETag hash algorithm.');


    // ---- What a redacted commit names as redacted

    const ERASED_AT = 'Redaction erasedAt must be an ISO-8601 millisecond UTC timestamp!';
    const ENTITIES  = 'Redaction entities must be a non-empty array!';
    const REFERENCE = 'Invalid redacted entity reference!';
    const TEXT      = (property) => `The property '${property}' must be a text!`;
    const REASON    = 'Redaction reason must be a non-empty string when present!';

    marker('unknown-property',            'Refuses a redaction naming who made it.', one => { one.by = 'x'; }, "must not name the property 'by'!");
    marker('without-erased-at',           'Refuses a redaction not telling when.', one => without(one, 'erasedAt'), [ ERASED_AT, 'Redaction erasedAt must be a text!' ]);
    marker('erased-at-without-milliseconds', 'Refuses a redaction whose erasedAt has no milliseconds.', one => { one.erasedAt = '2026-10-20T12:10:00Z'; }, [ ERASED_AT, 'Redaction erasedAt' ]);
    marker('erased-at-with-offset',       'Refuses a redaction whose erasedAt is of another offset than UTC.', one => { one.erasedAt = '2026-10-20T14:10:00.000+02:00'; }, [ ERASED_AT, 'Redaction erasedAt' ]);
    marker('without-entities',            'Refuses a redaction not telling of what.', one => without(one, 'entities'), [ ENTITIES, 'Redaction entities must be a JSON array!' ]);
    marker('no-entities',                 'Refuses a redaction of no entities.', one => { one.entities = []; }, ENTITIES);
    marker('entity-text',                 'Refuses a redaction of an entity given as a text.', one => { one.entities = [ 'DE*GEF*S2' ]; }, [ REFERENCE, 'A redacted entity reference must be a JSON object!' ]);
    marker('entity-unknown-property',     'Refuses a redaction giving the name of what it redacted.', one => { one.entities[0].name = 'x'; }, "A redacted entity reference must not name the property 'name'!");
    marker('entity-without-type',         'Refuses a redaction of an entity without its type.', one => { delete one.entities[0].entityType; }, [ REFERENCE, TEXT('entityType') ]);
    marker('entity-type-space',           'Refuses a redaction of an entity whose type is a space.', one => { one.entities[0].entityType = ' '; }, REFERENCE);
    marker('entity-without-id',           'Refuses a redaction of an entity without its identification.', one => { delete one.entities[0].entityId; }, [ REFERENCE, TEXT('entityId') ]);
    marker('entity-id-empty',             'Refuses a redaction of an entity of an empty identification.', one => { one.entities[0].entityId = ''; }, REFERENCE);
    marker('entity-id-number',            'Refuses a redaction of an entity whose identification is a number.', one => { one.entities[0].entityId = 2; }, TEXT('entityId'), 'archive-texts-of-another-type');
    marker('entity-type-object',          'Refuses a redaction of an entity whose type is an object.', one => { one.entities[0].entityType = {}; }, TEXT('entityType'), 'archive-texts-of-another-type');
    marker('reason-empty',                'Refuses a redaction for an empty reason.', one => { one.reason = ''; }, REASON);
    marker('reason-number',               'Refuses a redaction whose reason is the number 17.', one => { one.reason = 17; }, [ REASON, TEXT('reason') ]);


    // ---- The checkpoints given: each covers the commits since the one before

    /** A checkpoint of a commit the segment does not hold. */
    const elsewhere = makeCheckpoint({ ...without(cp1, '@id', 'signatures', 'commits'), sequence: 7, commitId: 'a'.repeat(64), revision: 40, commits: cp1.commits });

    taken('first-checkpoint-alone',   'Verifies the redacted segment against its first checkpoint alone: it proves the one redacted commit.', given(redacted, { checkpoints: [ canonical(cp0) ] }), resultOf({ verifiedCheckpointIds: [ cp0['@id'] ] }));
    taken('checkpoints-out-of-order', 'Verifies the redacted segment against its checkpoints, the last one first.', given(redacted, { checkpoints: [ canonical(cp1), canonical(cp0) ] }), resultOf());
    taken('checkpoint-elsewhere',     'Verifies the redacted segment given a checkpoint of a commit it does not hold beside its own.', given(redacted, { checkpoints: [ cp0, cp1, elsewhere ].map(checkpoint => canonical(checkpoint)) }), resultOf());
    taken('checkpoint-elsewhere-twice', 'Verifies the redacted segment given a checkpoint of a commit it does not hold twice beside its own.', given(redacted, { checkpoints: [ cp0, cp1, elsewhere, elsewhere ].map(checkpoint => canonical(checkpoint)) }), resultOf(), 'archive-checkpoint-twice');

    ofRedacted('second-checkpoint-alone', 'Refuses the redacted segment given its second checkpoint alone: it proves the second commit, not both.', given(redacted, { checkpoints: [ canonical(cp1) ] }), `Checkpoint '${cp1['@id']}' commits size 1 does not match segment slice size 2!`);
    ofRedacted('checkpoint-twice',        'Refuses the redacted segment given its first checkpoint twice.', given(redacted, { checkpoints: [ cp0, cp0, cp1 ].map(checkpoint => canonical(checkpoint)) }), `Checkpoint '${cp0['@id']}' commits size 2 does not match segment slice size 1!`);


    // ---- The statements archived of a checkpoint, of prices and of status alike

    for (const [ kind, list, field, count ] of [ [ 'price',  'checkpointPriceStatements',  'priceStatements',  'archivedPriceCheckpointCount'  ],
                                                 [ 'status', 'checkpointStatusStatements', 'statusStatements', 'archivedStatusCheckpointCount' ] ]) {

        const batch  = (change) => one => { one[list][0] = changed(one[list][0], change); };
        const ENTRY  = (id) => `Invalid ${field} entry for checkpoint '${id}'!`;

        taken(`${kind}-statements-of-another-checkpoint`, `Verifies the segment with ${field} of a checkpoint not given beside: they are read and counted, their root is not checked.`,
              given(changed(segment, one => { one[list].push({ checkpointId: elsewhere['@id'], [field]: one[list][0][field] }); })), resultOf({ ...UNREDACTED, [count]: 2 }));

        taken(`${kind}-statement-twice`, `Verifies the segment giving one of its ${field} twice: the tree of a checkpoint holds each once.`,
              given(changed(segment, batch(one => { one[field].push(one[field][0]); }))), resultOf(UNREDACTED));

        whole(`${kind}-batches-empty`,          `Refuses a segment giving ${list} as an empty array: they are omitted when empty.`, one => { one[list] = []; }, `${list} must be a non-empty array when present!`, 'archive-empty-statement-batches');
        whole(`${kind}-batches-object`,         `Refuses a segment giving ${list} as an object.`, one => { one[list] = one[list][0]; }, [ `${list} must be a non-empty array when present!`, `${list} must be a JSON array!` ]);
        whole(`${kind}-batch-text`,             `Refuses a segment giving a text beside a batch of ${field}.`, one => { one[list].push('x'); }, `An archived ${field} entry must be a JSON object!`, 'archive-other-elements');
        whole(`${kind}-batch-without-checkpoint`, `Refuses a batch of ${field} not telling its checkpoint.`, batch(one => without(one, 'checkpointId')), TEXT('checkpointId'), 'archive-batch-without-checkpoint');
        whole(`${kind}-batch-without-statements`, `Refuses a batch without its ${field}.`, batch(one => without(one, field)), [ ENTRY(cp0['@id']), `Archived ${field} must be a JSON array!` ]);
        whole(`${kind}-batch-of-no-statements`, `Refuses a batch of no ${field}.`, batch(one => { one[field] = []; }), [ ENTRY(cp0['@id']), `Archived ${field} for checkpoint '${cp0['@id']}' must be non-empty!` ]);
        whole(`${kind}-statement-text`,         `Refuses a batch giving a text beside one of its ${field}.`, batch(one => { one[field].push('x'); }), 'must be a JSON object!', 'archive-other-elements');
        whole(`${kind}-batch-of-another-checkpoint`, `Refuses ${field} given as those of the second checkpoint, which names none.`, batch(one => { one.checkpointId = cp1['@id']; }), `Archived ${field} root mismatch for checkpoint '${cp1['@id']}'!`);

    }

    whole('status-statement-of-another-status', 'Refuses an archived status statement of another status: its root is not the one of its checkpoint.', one => { one.checkpointStatusStatements[0].statusStatements[0].status = 'available'; }, `Archived statusStatements root mismatch for checkpoint '${cp0['@id']}'!`);


    // ---- Redacting

    const S2       = { entityType: 'ChargingStation', entityId: 'DE*GEF*S2' };
    const TARGET   = 'Invalid archive redaction target!';
    const redact   = (value, redactTargets) => given(value, { redactTargets, erasedAt: '2026-10-20T12:10:00.000Z' });
    const ofRedact = refusedOf(redact(segment, [ S2 ]));

    taken('redacted-every-child', 'Redacts both charging stations of DE*GEF*P1, all it has: the array is given pruned, by its root and size.', redact(segment, [ S2, { entityType: 'ChargingStation', entityId: 'DE*GEF*S1' } ]), resultOf());
    taken('redacted-nothing',     'Redacts a charging station the segment does not hold: it stays as it was.', redact(segment, [ { entityType: 'ChargingStation', entityId: 'DE*GEF*S7' } ]), resultOf(UNREDACTED));

    ofRedact('redact-no-targets',       'Refuses to redact nothing.', redact(segment, []), [ 'Archive redaction requires a segment JSON object and at least one target!', 'Archive redaction requires at least one target!' ]);
    ofRedact('redact-target-without-type', 'Refuses to redact an entity of an empty type.', redact(segment, [ { ...S2, entityType: '' } ]), TARGET);
    ofRedact('redact-target-without-id', 'Refuses to redact an entity whose identification is a space.', redact(segment, [ { ...S2, entityId: ' ' } ]), TARGET);
    ofRedact('redact-target-untrimmed', 'Refuses to redact an entity with a space behind its identification: it would erase nothing.', redact(segment, [ { ...S2, entityId: 'DE*GEF*S2 ' } ]), TARGET);
    ofRedact('redact-without-base',     'Refuses to redact a segment without its base.', redact(without(segment, 'base'), [ S2 ]), [ BASE, 'The base of an archive segment must be a JSON object!' ]);
    ofRedact('redact-without-commits',  'Refuses to redact a segment without its commits.', redact(without(segment, 'commits'), [ S2 ]), 'Archive segment commits must be a JSON array!');
    ofRedact('redact-commit-text',      'Refuses to redact a segment giving the identification of a commit in its place.', redact(changed(segment, one => { one.commits[1] = c2['@id']; }), [ S2 ]), 'Commit 1 in archive segment must be a JSON object!');

    // What is erased is erased with all below it (Achim, 2026-12-30, O15): a commit touches it where it touches an entity below
    // it, at any depth, in the version before or the one after the commit, whether the change names the parent or not.

    const POOL    = { entityType: 'ChargingPool',    entityId: 'DE*GEF*P1' };
    const S1      = { entityType: 'ChargingStation', entityId: 'DE*GEF*S1' };
    const poolIn  = (network) => network.chargingStationOperators[0].chargingPools[0];

    /** A commit after another one, of the network after it and its one change. */
    const commitAfter = (before, network, change) => commitOf(one => {
        const body    = { ...without(one.changeSet, '@id', 'signatures'), changes: [ change ] };
        one.eTags     = eTagsOf(network);
        if (body.afterETags !== undefined)
            body.afterETags = one.eTags.slice(0, body.afterETags.length);
        if (body.beforeETags !== undefined)
            body.beforeETags = before.eTags.slice(0, body.beforeETags.length);
        one.revision  = before.revision + 1;
        one.parentIds = [ before['@id'] ];
        one.changeSet = { '@id': changeSetIdOf(body), ...body };
        delete one.signatures;
    });

    /** The segment of these commits after the root, without archived statements, and the checkpoint of its last one, of all of them. */
    const redactOf = (commits, redactTargets) => {
        const last       = commits.at(-1);
        const leaves     = [ root, ...commits ].map(one => utf8(canonical({ commitId: one['@id'], eTags: one.eTags, revision: one.revision })));
        const checkpoint = makeCheckpoint({
            ...without(cp0, '@id', 'signatures', 'priceStatements', 'statusStatements'),
            commitId: last['@id'], revision: last.revision, eTags: last.eTags,
            commits:  { '@merkleRoot': mth(hashOf('sha256'), leaves).toString('hex'), '@size': leaves.length },
        });
        const one        = alone(last);
        return {
            inputs: { segment: canonical({ ...one, info: { ...one.info, size: commits.length, commitIds: commits.map(commit => commit['@id']) }, commits }),
                      checkpoints: [ canonical(checkpoint) ], redactTargets, erasedAt: '2026-10-20T12:10:00.000Z' },
            result: (redactedCommits) => ({ segmentNumber: 1, baseRedacted: true, redactedCommitIds: redactedCommits.map(commit => commit['@id']), verifiedCheckpointIds: [ checkpoint['@id'] ],
                                            archivedPriceCheckpointCount: 0, archivedStatusCheckpointCount: 0 }),
        };
    };
    const redacts = (id, description, commits, targets, redactedCommits, name) => {
        const { inputs, result } = redactOf(commits, targets);
        taken(`redacted-${id}`, description, inputs, result(redactedCommits), name);
    };

    const EVSE_CHANGED  = changed(segment.base.roamingNetwork, one => { poolIn(one).chargingStations[0].EVSEs[0].maxPower = 22000; });
    const evseChanged   = commitAfter(root, EVSE_CHANGED, { kind: 'UpdateProperty', entityType: 'EVSE', entityId: 'DE*GEF*E1*1', propertyName: 'maxPower', newValue: 22000 });
    const station       = { ...without(poolIn(segment.base.roamingNetwork).chargingStations[1], 'EVSEs'), '@id': 'DE*GEF*S3' };
    const STATION_ADDED = changed(segment.base.roamingNetwork, one => { poolIn(one).chargingStations.push(copyOf(station)); });
    const stationAdded  = commitAfter(root, STATION_ADDED, { kind: 'Add', entityType: 'ChargingStation', entityId: station['@id'], parentEntityType: 'ChargingPool', parentEntityId: 'DE*GEF*P1', newValue: station });
    const STATION_NAMED = changed(STATION_ADDED, one => { poolIn(one).chargingStations[2].name = { en: 'Garage of Jane Doe' }; });
    const stationNamed  = commitAfter(stationAdded, STATION_NAMED, { kind: 'UpdateProperty', entityType: 'ChargingStation', entityId: station['@id'], propertyName: 'name', newValue: { en: 'Garage of Jane Doe' } });

    redacts('station-below-the-pool',     'Redacts the charging pool DE*GEF*P1, and with it the commit removing its station DE*GEF*S2, which holds the whole station as its oldValue.', [ c1 ], [ POOL ], [ c1 ], 'archive-redaction-below');
    redacts('station-below-the-operator', 'Redacts the operator DE*GEF, and with it the commit removing a station of its charging pool: two levels below.', [ c1 ], [ { entityType: 'ChargingStationOperator', entityId: 'DE*GEF' } ], [ c1 ], 'archive-redaction-below');
    redacts('evse-below-the-station',     'Redacts the charging station DE*GEF*S1, and with it the commit changing its EVSE DE*GEF*E1*1: the change names no parent, the version before the commit has it below the station.', [ evseChanged ], [ S1 ], [ evseChanged ], 'archive-redaction-below');
    redacts('station-added-below-the-pool', 'Redacts the charging pool DE*GEF*P1, and with it the commit adding the station DE*GEF*S3 to it and the one naming that station, which the base does not have.', [ stationAdded, stationNamed ], [ POOL ], [ stationAdded, stationNamed ], 'archive-redaction-below');
    redacts('sibling-alone',              'Redacts the charging station DE*GEF*S1 alone: the commit removing DE*GEF*S2 beside it stays.', [ c1 ], [ S1 ], []);
    redacts('evse-of-a-removed-station',  'Redacts the EVSE DE*GEF*E2*1, and with it the commit removing its station, which holds it.', [ c1 ], [ { entityType: 'EVSE', entityId: 'DE*GEF*E2*1' } ], [ c1 ]);

    // Redacting once more: the base is pruned already, without DE*GEF*S2, and is pruned further (Achim, 2026-12-30, O16). The
    // harnesses look that the base no longer names what is erased.

    const again = (id, description, target, name) => taken(`redacted-again-${id}`, description, redact(redacted, [ target ]), resultOf(), name);

    again('station',          'Redacts DE*GEF*S1 of a segment DE*GEF*S2 is erased from already: no station is left, their array is given by its root and size.', S1, 'archive-redaction-again');
    again('evse',             'Redacts the EVSE DE*GEF*E1*3 of a segment DE*GEF*S2 is erased from already: its station stays, with its other EVSEs.', { entityType: 'EVSE', entityId: 'DE*GEF*E1*3' }, 'archive-redaction-again');
    again('pool',             'Redacts the charging pool DE*GEF*P1 of a segment one of its stations is erased from already.', POOL, 'archive-redaction-again');
    again('the-same',         'Redacts DE*GEF*S2 of a segment it is erased from already: the segment stays valid.', S2);
    again('nothing',          'Redacts a charging station a redacted segment does not hold: the segment stays valid.', { entityType: 'ChargingStation', entityId: 'DE*GEF*S7' });

    // A base of the tree hash algorithm sha384 alone, its hashAlgorithm not given: the default is the one its commit names.
    const network384 = { ...segment.base.roamingNetwork, treeHashAlgorithms: [ 'sha384' ] };
    const root384    = commitOf(one => { one.eTags = eTagsOf(network384); }, root);
    const commit384  = commitOf(one => { one.parentIds = [ root384['@id'] ]; });
    taken('pruned-base-of-sha384-without-hash-algorithm', 'Verifies a base given as prunedRoamingNetwork, nothing erased, without its hashAlgorithm: it is the one of the first effectiveTree ETag of its commit, sha384.',
          { segment: canonical(alone(commit384, { commit: root384, prunedRoamingNetwork: network384 })), checkpoints: [] },
          { segmentNumber: 1, baseRedacted: true, redactedCommitIds: [], verifiedCheckpointIds: [], archivedPriceCheckpointCount: 0, archivedStatusCheckpointCount: 0 }, 'archive-hash-algorithm-default-of-the-commit');

    return vectors;

}
