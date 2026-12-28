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

// Historical meter evidence (SPECIFICATION.md 14.2), what a reader and a verifier refuse of it: its form, the checkpoint its
// inclusion proof names, foreign, of another epoch, a head beside another one or proving another version, and the keys
// a verifier was told are compromised. The documents (chargy/POIPrices/historical-meter-evidence.json) are the evidence of
// POIHistory of ChargyWebApp changed, checkpoints signed again with its public seeds: 42 and 44 of the operator, 151 of the
// witness. A document is given along with what it changes from another one, which verifierVectors() checks.

import { CONTEXT, CONTEXTS, CSHARP, SPEC, TYPESCRIPT, deviation, without } from '../lib/config.mjs';
import { ed25519, sha256 } from '../lib/crypto.mjs';
import { copyOf, hashOf, mth } from '../lib/encoding.mjs';
import { quoted } from '../lib/io.mjs';
import { checkpointAsSigned, checkpointIdOf, commitLeafOf, roleSignatureInput } from '../lib/poi.mjs';

const FILE = 'POIPrices/historical-meter-evidence.json';

/** The documents, by their names: the evidence of sessions of POIHistory, their checkpoints made anew where changed. */
function historicalEvidenceDocuments({ archived, plain, rotation }) {

    const [ base ]   = archived.versions;
    const [ entry ]  = base.checkpoints;
    const operator   = entry.operator;
    const signed     = without(entry.checkpoint, '@id', 'signatures');
    const ed         = (byte) => ed25519(Buffer.alloc(32, byte).toString('hex'));

    /** A checkpoint of the given content, identified and signed by both holders and the witness when it was made. */
    const checkpointOf = (content) => {
        const identified = { '@id': checkpointIdOf(content, 'sha256'), ...content };
        const signatures = entry.checkpoint.signatures.map((given, index) => {
            const signature = { ...without(given, 'value'), signedAt: content.createdAt };
            return { ...signature, value: ed([ 42, 44, 151 ][index]).sign(roleSignatureInput(CONTEXTS.checkpointSignature, signature, 'checkpoint', checkpointAsSigned(identified))) };
        });
        return { ...identified, signatures };
    };

    /** The inclusion proof of the commit at an index of the commits of a checkpoint, of one or two of them. */
    const proofOf = (checkpoint, commits, index = 0) => ({
        '@context': `${CONTEXT}checkpointProof/v1`, checkpointId: checkpoint['@id'],
        leaf:       { commitId: commits[index]['@id'], eTags: commits[index].eTags, revision: commits[index].revision },
        '@index': index, '@size': commits.length,
        '@auditPath': commits.length === 1 ? [] : [ mth(hashOf('sha256'), [ commitLeafOf(commits[1 - index]) ]).toString('hex') ],
    });

    const commitsOf    = (commits) => ({ '@merkleRoot': mth(hashOf('sha256'), commits.map(commit => commitLeafOf(commit))).toString('hex'), '@size': commits.length });
    const commitOf     = (proof) => ({ '@id': proof.commitId, eTags: [ proof.attestations[0].eTag ], revision: proof.revision });
    const entryOf      = (checkpoint) => ({ checkpoint, operator: copyOf(operator) });
    /** The archived evidence, its checkpoint one of a changed content, which its inclusion proof names. */
    const reissued     = (change) => {
        const checkpoint = checkpointOf(change(copyOf(signed)));
        return { ...archived, versions: [ { ...base, commitProof: { ...base.commitProof, checkpointId: checkpoint['@id'] }, checkpoints: [ entryOf(checkpoint) ] } ] };
    };
    /** The archived evidence, the version its checkpoint proves given other ETags. */
    const provingETags = (eTags) => {
        const commit     = { '@id': signed.commitId, eTags, revision: signed.revision };
        const checkpoint = checkpointOf({ ...signed, eTags, commits: commitsOf([ commit ]) });
        return { ...archived, versions: [ { ...base, commitProof: proofOf(checkpoint, [ commit ]), checkpoints: [ entryOf(checkpoint) ] } ] };
    };

    // The versions of the key rotation, each published: the first in the checkpoint of sequence 0, the second in the next.
    const commits     = rotation.versions.map(version => commitOf(version.chargingStationProof));
    const headOf      = (index, more) => ({ ...without(signed, 'priceStatements'), commitId: commits[index]['@id'], revision: commits[index].revision, eTags: commits[index].eTags, ...more });
    const first       = checkpointOf(headOf(0, { sequence: 0, commits: commitsOf([ commits[0] ]) }));
    const next        = checkpointOf(headOf(1, { sequence: 1, previousId: first['@id'], commits: commitsOf([ commits[1] ]) }));
    const beside      = checkpointOf(headOf(1, { sequence: 0, commits: commitsOf(commits) }));
    const published   = (second) => ({ ...rotation, versions: [ { ...rotation.versions[0], commitProof: proofOf(first, [ commits[0] ]), checkpoints: [ entryOf(first) ] }, { ...rotation.versions[1], ...second } ] });

    const ofPlain     = (change) => change(copyOf(plain));
    const ofVersion   = (evidence, change) => { const copy = copyOf(evidence); return { ...copy, versions: [ change(copy.versions[0]) ] }; };
    const ofEntry     = (change) => ofVersion(archived, version => ({ ...version, checkpoints: [ change(version.checkpoints[0]) ] }));

    return {
        plain, archived, rotation,
        array:                    [ copyOf(plain) ],
        propertyUnknown:          ofPlain(evidence => ({ ...evidence, comment: 'more' })),
        contextOther:             ofPlain(evidence => ({ ...evidence, '@context': evidence['@context'].replace('/v1', '/v2') })),
        contextMissing:           ofPlain(evidence => without(evidence, '@context')),
        evseMissing:              ofPlain(evidence => without(evidence, 'EVSEId')),
        versionsMissing:          ofPlain(evidence => without(evidence, 'versions')),
        versionsNoArray:          ofPlain(evidence => ({ ...evidence, versions: evidence.versions[0] })),
        versionsEmpty:            ofPlain(evidence => ({ ...evidence, versions: [] })),
        versionNoObject:          ofPlain(evidence => ({ ...evidence, versions: [ ...evidence.versions, 'none' ] })),
        versionPropertyUnknown:   ofVersion(plain, version => ({ ...version, comment: 'more' })),
        stationProofMissing:      ofVersion(plain, version => without(version, 'chargingStationProof')),
        commitProofNoObject:      ofVersion(plain, version => ({ ...version, commitProof: 'none' })),
        unusedCommitProof:        { ...rotation, versions: [ rotation.versions[0], { ...rotation.versions[1], commitProof: 'none' } ] },
        checkpointsNoArray:       ofVersion(archived, version => ({ ...version, checkpoints: version.checkpoints[0] })),
        entryNoObject:            ofEntry(() => 'none'),
        entryPropertyUnknown:     ofEntry(item => ({ ...item, comment: 'more' })),
        entryCheckpointMissing:   ofEntry(item => without(item, 'checkpoint')),
        entryOperatorMissing:     ofEntry(item => without(item, 'operator')),

        operatorOther:            ofVersion(plain, version => { version.chargingStationProof.roamingNetwork.operator['@id'] = 'CHARGY-OTHER-RNO'; return version; }),
        statementOfOtherNetwork:  ofVersion(plain, version => { version.chargingStationProof.roamingNetwork.operator.keyStatement.roamingNetworkId = 'CHARGY-OTHER'; return version; }),
        statementMissing:         ofVersion(plain, version => { delete version.chargingStationProof.roamingNetwork.operator.keyStatement; return version; }),

        commitProofMissing:       ofVersion(archived, version => without(version, 'commitProof')),
        checkpointsMissing:       ofVersion(archived, version => without(version, 'checkpoints')),
        checkpointOther:          { ...archived, versions: [ { ...base, checkpoints: [ entryOf(first) ] } ] },
        checkpointForeign:        reissued(content => ({ ...content, roamingNetworkId: 'CHARGY-OTHER' })),
        checkpointOfOtherEpoch:   reissued(content => ({ ...content, epoch: 2, previous: { epoch: 1, checkpointId: entry.checkpoint['@id'], eTags: signed.eTags } })),
        etagOther:                provingETags(signed.eTags.map(eTag => eTag[0] === 'effectiveTree' ? [ ...eTag.slice(0, 3), sha256('another version') ] : eTag)),
        etagMissing:              provingETags(signed.eTags.filter(eTag => eTag[0] !== 'effectiveTree')),

        published:                published({ commitProof: proofOf(next, [ commits[1] ]), checkpoints: [ entryOf(next) ] }),
        headBeside:               published({ commitProof: proofOf(beside, commits, 1), checkpoints: [ entryOf(beside) ] }),
        commitProofOfOther:       published({ commitProof: proofOf(first, [ commits[0] ]), checkpoints: [ entryOf(first) ] }),
    };

}

/** The vectors of the documents: what both refuse, each with its control, and what both take beside it. */
function historicalEvidenceVectors({ accept, refuse, ref, at, bootstrapOf, basis, history, evse, serial, meterKeys, witnesses }) {

    const ARCHIVED   = 'POIHistory/archived-session.chargy';
    const B          = basis('Historical meter evidence', 'HistoricalMeterEvidence.cs');
    const CURRENT    = bootstrapOf(ARCHIVED, history.evaluatedAt);
    const SAVED      = (time) => bootstrapOf(ARCHIVED, time, 'historical', '/poiEvidence/historicalEvidence/versions/0/chargingStationProof/roamingNetwork/operator/keyStatement');
    const S          = (text, what) => quoted(SPEC, text, what);
    const document   = (name) => at(FILE, `/${name}`);
    const later      = (time, ms) => new Date(Date.parse(time) + ms).toISOString();
    const caseOf     = (name, { trust = CURRENT, policy, ...request } = {}) =>
        ({ trust, evidence: typeof name === 'string' ? ref(FILE, `/${name}`) : name, request: { evseId: evse, meterSerialNumber: serial, measurementTimes: [ history.begin, history.end ], keyFormat: 'spki-der', ...request },
           ...(policy === undefined ? {} : { policy }) });
    const refused    = (id, description, name, control, reason, documentChanges, more = {}, deviates) =>
        refuse({ id: `historical-${id}`, kind: 'historicalMeterEvidence', basis: B, description, ...caseOf(name, more), control: caseOf(control, more),
                 ...(typeof reason === 'string' ? { reason } : { reasons: reason }), changes: [ '/evidence/pointer' ], documentChanges, ...(deviates === undefined ? {} : deviation(deviates)) });
    const keyOf      = (name, index) => document(name).versions[index].chargingStationProof.roamingNetwork.chargingStationOperators[0].chargingPools[0].chargingStations['@leaves'][0]['@entity'].EVSEs[0].energyMeter.publicKeys[0]['@id'];
    const taken      = (id, description, given, publications, keyIds, meterId = 'DE*POI*M1') =>
        accept({ id: `historical-${id}`, kind: 'historicalMeterEvidence', basis: B, description, ...given,
                 result: { bindings: keyIds.map(keyId => ({ meterId, keyId, association: 'historical-attestation' })), publications, independentTime: 'not-proven' } });
    const by         = (csharp, typescript) => ({ [CSHARP]: csharp, [TYPESCRIPT]: typescript });
    const coverage   = (time, why) => `No historical EVSE/meter/key coverage at ${time}: ${why}`;

    // ---- What a reader refuses of the evidence, a version and a checkpoint entry.
    S('A reader MUST refuse unknown properties on the envelope (`@context`, `EVSEId`, `versions`), on a version', 'what a reader of historical meter evidence refuses');
    refused('evidence-array',                'Evidence given as an array of one evidence.',                 'array',                  'plain',    'Historical meter evidence must be a JSON object', [ '' ]);
    refused('evidence-property-unknown',     'Evidence with a further property.',                           'propertyUnknown',        'plain',    "Historical meter evidence must not name the property 'comment'!", [ '/comment' ]);
    refused('evidence-context-other',        'Evidence of the version 2 of its context.',                   'contextOther',           'plain',    'Unsupported historical meter evidence', [ '/@context' ]);
    refused('evidence-context-missing',      'Evidence without a context.',                                 'contextMissing',         'plain',    'Unsupported historical meter evidence', [ '/@context' ]);
    refused('evidence-evse-missing',         'Evidence naming no EVSE.',                                    'evseMissing',            'plain',    by('Historical meter evidence names its EVSEId and its versions!', 'The property \'EVSEId\' must be a text!'), [ '/EVSEId' ]);
    refused('evidence-versions-missing',     'Evidence without versions.',                                  'versionsMissing',        'plain',    by('Historical meter evidence names its EVSEId and its versions!', 'Historical station versions must be a JSON array!'), [ '/versions' ]);
    refused('evidence-versions-no-array',    'Evidence whose versions are one object, no array.',           'versionsNoArray',        'plain',    by('Historical meter evidence names its EVSEId and its versions!', 'Historical station versions must be a JSON array!'), [ '/versions' ]);
    refused('evidence-versions-empty',       'Evidence of no version.',                                     'versionsEmpty',          'plain',    'Historical station evidence is empty', [ '/versions/0' ]);
    refused('version-no-object',             'A further version that is a text.',                           'versionNoObject',        'plain',    'A historical station version must be a JSON object!', [ '/versions/1' ]);
    refused('version-property-unknown',      'A version with a further property.',                          'versionPropertyUnknown', 'plain',    "A historical station version must not name the property 'comment'!", [ '/versions/0/comment' ]);
    refused('version-proof-missing',         'A version without the proof of its station.',                 'stationProofMissing',    'plain',    by('A historical station version gives the proof of its station!', 'A historical station proof must be a JSON object!'), [ '/versions/0/chargingStationProof' ]);
    refused('version-commit-proof-text',     'A version whose commit proof is a text.',                     'commitProofNoObject',    'plain',    by('The commit proof of a historical station version must be a JSON object!', 'A proof of a commit must be a JSON object!'), [ '/versions/0/commitProof' ]);
    refused('version-commit-proof-text-unused', 'A version no reading is of, its commit proof a text: the evidence is refused as a whole.', 'unusedCommitProof', 'rotation', 'The commit proof of a historical station version must be a JSON object!', [ '/versions/1/commitProof' ], { measurementTimes: [ history.begin ] }, 'historical-commit-proof-unread');
    refused('version-checkpoints-no-array',  'A version whose checkpoints are one entry, no array.',        'checkpointsNoArray',     'archived', 'Historical checkpoints must be a JSON array!', [ '/versions/0/checkpoints' ]);
    refused('checkpoint-entry-no-object',    'A checkpoint entry that is a text.',                          'entryNoObject',          'archived', by('A checkpoint entry must be a JSON object!', 'A checkpoint with its signing authority must be a JSON object!'), [ '/versions/0/checkpoints/0' ]);
    refused('checkpoint-entry-property-unknown', 'A checkpoint entry with a further property.',             'entryPropertyUnknown',   'archived', "checkpoint entry must not name the property 'comment'!", [ '/versions/0/checkpoints/0/comment' ]);
    refused('checkpoint-entry-checkpoint-missing', 'A checkpoint entry without its checkpoint.',            'entryCheckpointMissing', 'archived', by('A checkpoint entry gives the checkpoint and the operator that signed it!', 'A checkpoint must be a JSON object!'), [ '/versions/0/checkpoints/0/checkpoint' ]);
    refused('checkpoint-entry-operator-missing', 'A checkpoint entry without the operator that signed it.', 'entryOperatorMissing',   'archived', by('A checkpoint entry gives the checkpoint and the operator that signed it!', 'Its operator must be a JSON object!'), [ '/versions/0/checkpoints/0/operator' ]);

    // ---- The operator the proof of the time gives is the one of the local trust.
    const FOREIGN = coverage(history.begin, 'The historical statement belongs to another authorized network/operator');
    refused('operator-other',                'The operator of the proof of that time is another one than the local trust is of.',       'operatorOther',           'plain', FOREIGN, [ '/versions/0/chargingStationProof/roamingNetwork/operator/@id' ]);
    refused('statement-of-other-network',    'The key statement of the operator of that time is one of another roaming network.',       'statementOfOtherNetwork', 'plain', FOREIGN, [ '/versions/0/chargingStationProof/roamingNetwork/operator/keyStatement/roamingNetworkId' ]);
    refused('statement-missing',             'The operator of the proof of that time gives no key statement.',                          'statementMissing',        'plain', { [CSHARP]: coverage(history.begin, 'A historical roaming network operator must give its key statement!'), [TYPESCRIPT]: coverage(history.begin, 'A key statement must be a JSON object!') }, [ '/versions/0/chargingStationProof/roamingNetwork/operator/keyStatement' ]);

    // ---- The times of the readings.
    S('timestamp after `current.evaluatedAt`.', 'the times of historical readings');
    const NO_TIMES = 'non-future original measurement times';
    refuse({ id: 'historical-times-empty', kind: 'historicalMeterEvidence', basis: B, description: 'Asked for the keys at no time at all.',
             ...caseOf('plain', { measurementTimes: [] }), control: caseOf('plain'), reason: NO_TIMES, changes: [ '/request/measurementTimes/0', '/request/measurementTimes/1' ] });
    refuse({ id: 'historical-time-after-evaluation', kind: 'historicalMeterEvidence', basis: B, description: 'Verified 1 ms before the time of the second reading.',
             ...caseOf('plain', { trust: SAVED(later(history.end, -1)) }), control: caseOf('plain', { trust: SAVED(history.end) }), reason: NO_TIMES, changes: [ '/trust/at' ] });
    taken('time-of-evaluation',              'Verified at the time of the second reading itself.',          caseOf('plain', { trust: SAVED(history.end) }), [ 'missing' ], [ keyOf('plain', 0), keyOf('plain', 0) ]);
    taken('times-twice',                     'Asked for the time of the first reading twice: each time is verified once.', caseOf('plain', { measurementTimes: [ history.begin, history.begin, history.end ] }), [ 'missing' ], [ keyOf('plain', 0), keyOf('plain', 0) ]);

    // ---- The checkpoint the inclusion proof of a version names (10.4).
    S('`requirePublication` is `true`, or `requiredWitnesses` > `0`, and otherwise records `publication:', 'a version without a commit proof');
    S('with another used checkpoint at the same `epoch:sequence`, MUST verify as an authorized checkpoint, and', 'the checkpoints of the versions used');
    refused('commit-proof-missing',          'A checkpoint without the proof that it includes the commit.', 'commitProofMissing',     'archived', 'Required historical commit inclusion evidence is missing', [ '/versions/0/commitProof' ]);
    refused('checkpoints-missing',           'An inclusion proof without any checkpoint.',                  'checkpointsMissing',     'archived', 'The checkpoint of the historical commit proof is missing', [ '/versions/0/checkpoints' ]);
    refused('checkpoint-other',              'The checkpoint given is another one than the inclusion proof names.', 'checkpointOther', 'archived', 'The checkpoint of the historical commit proof is missing', [ '/versions/0/checkpoints/0/checkpoint' ]);
    refused('checkpoint-foreign',            'A checkpoint of another roaming network, signed by the keys of this one.', 'checkpointForeign', 'archived', 'Foreign or future historical checkpoint',
            [ '/versions/0/commitProof/checkpointId', '/versions/0/checkpoints/0/checkpoint' ]);
    refused('checkpoint-of-other-epoch',     'A checkpoint of the epoch 2, which the local trust does not know.', 'checkpointOfOtherEpoch', 'archived', 'The checkpoint epoch has no verified transition from the local policy',
            [ '/versions/0/commitProof/checkpointId', '/versions/0/checkpoints/0/checkpoint' ]);
    refuse({ id: 'historical-checkpoint-after-evaluation', kind: 'historicalMeterEvidence', basis: B, description: 'Verified 1 ms before the checkpoint was made.',
             ...caseOf('archived', { trust: SAVED(later(history.checkpointAt, -1)) }), control: caseOf('archived', { trust: SAVED(history.checkpointAt) }), reason: 'Foreign or future historical checkpoint', changes: [ '/trust/at' ] });
    refused('commit-of-other-version',       'The second version proven by the inclusion proof of the first one.', 'commitProofOfOther', 'published',
            `The proof of the commit is one of '${document('rotation').versions[0].chargingStationProof.commitId}', not of '${document('rotation').versions[1].chargingStationProof.commitId}'!`,
            [ '/versions/1/commitProof', '/versions/1/checkpoints/0/checkpoint' ]);
    refused('commit-etag-other',             'The checkpoint proves the commit with another effectiveTree ETag than the proof of the station leads to.', 'etagOther', 'archived',
            `not to effectiveTree:sha256:hex:${sha256('another version')}!`, [ '/versions/0/commitProof', '/versions/0/checkpoints/0/checkpoint' ]);
    refused('commit-etag-missing',           'The checkpoint proves the commit without an effectiveTree ETag.', 'etagMissing',         'archived', 'The commit names no effectiveTree ETag of sha256, the hash algorithm of the proof!',
            [ '/versions/0/commitProof', '/versions/0/checkpoints/0/checkpoint' ]);
    refused('checkpoint-heads-conflicting',  'The checkpoints of both versions are of the sequence 0 of the epoch 1, and not the same.', 'headBeside', 'published', 'Conflicting historical checkpoint heads',
            [ '/versions/1/commitProof', '/versions/1/checkpoints/0/checkpoint' ]);
    taken('versions-published',              'Both versions of the key rotation published, the first in the checkpoint of sequence 0, the second in the next one.', caseOf('published'), [ 'rno-checkpoint', 'rno-checkpoint' ],
          [ keyOf('rotation', 0), keyOf('rotation', 1) ]);

    // ---- Keys the verifier was told are compromised: at and after invalidFrom, not before it.
    S('at timestamps `t` ≥ `invalidFrom`.', 'since when a key is compromised');
    const REVOKED     = 'Historical keys are affected by a caller-authorized compromise';
    const QUORUM      = 'Historical checkpoint lacks the locally required RNO/witness quorum';
    const [ version ] = document('archived').versions;
    const attested    = version.chargingStationProof.attestations[0];
    const checkpoint  = version.checkpoints[0].checkpoint;
    const identityOf  = (operator, keyId) => operator.signingKeyCertificates.find(item => item.signingKey['@id'] === keyId).keyId;
    const since       = (keyId, invalidFrom, more = {}) => ({ ...more, revocations: [ { keyId, invalidFrom } ] });
    const compromised = (id, description, keyId, time, reason, { name = 'archived', policy = {}, ...request } = {}) =>
        refuse({ id: `historical-compromised-${id}`, kind: 'historicalMeterEvidence', basis: B, description, ...caseOf(name, { ...request, policy: since(keyId, time, policy) }),
                 control: caseOf(name, { ...request, policy: since(keyId, later(time, 1), policy) }), reason, changes: [ '/policy/revocations/0/invalidFrom' ] });
    compromised('attester',          'The key of an attestation of the proof compromised since it signed it: one holder of two is left.', attested.keyId, attested.signedAt, coverage(history.begin, REVOKED));
    compromised('attester-identity', 'The identity key certifying the key of an attestation compromised since it was signed.', identityOf(version.chargingStationProof.roamingNetwork.operator, attested.keyId), attested.signedAt, coverage(history.begin, REVOKED), { name: 'plain' });
    compromised('meter',             'The key of the meter compromised since the second reading.', keyOf('archived', 0), history.end, coverage(history.end, REVOKED));
    compromised('meter-canonical',   'The same, the key of the meter named by its canonical identification, its COSE thumbprint.', meterKeys.canonicalOf(document('archived')), history.end, coverage(history.end, REVOKED));
    compromised('meter-certificate', 'The certificate of the key of a station meter compromised since the second reading, named by its SHA-256.', meterKeys.certificateId, history.end, coverage(history.end, REVOKED),
                { name: meterKeys.stationEvidence, ...meterKeys.station });
    compromised('checkpoint-signer', 'The key of a signature of the checkpoint compromised since it signed it.', checkpoint.signatures[0].keyId, checkpoint.signatures[0].signedAt, QUORUM);
    compromised('checkpoint-identity', 'The identity key certifying the key of a signature of the checkpoint compromised since it signed it.', identityOf(version.checkpoints[0].operator, checkpoint.signatures[0].keyId), checkpoint.signatures[0].signedAt, QUORUM);
    compromised('witness',           'The key of the one witness required compromised since it signed the checkpoint.', checkpoint.signatures[2].keyId, checkpoint.signatures[2].signedAt, QUORUM, { policy: { witnesses, requiredWitnesses: 1 } });

}

export { FILE as HISTORICAL_EVIDENCE_FILE, historicalEvidenceDocuments, historicalEvidenceVectors };
