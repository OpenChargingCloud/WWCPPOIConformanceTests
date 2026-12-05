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

import { AT, RUN, RUN_DIR, SPEC, anchor, fail } from '../lib/config.mjs';
import { decodeCbor, fromBase45, sha256, utf8, verifiesWith } from '../lib/crypto.mjs';
import { RAW, canonical, etagText, parseRaw } from '../lib/encoding.mjs';
import { ids, jsonRun, rawRun, readRun, runFile, vectorFile, walk } from '../lib/io.mjs';
import { chainControlOf, trustAnchorOfQRCode } from '../lib/poi.mjs';


// =====================================================================================================================
//  5. What the C# examples published: the frozen run
// =====================================================================================================================


function historyVectors() {

    const files = walk(RUN_DIR).map(runFile);

    const versions          = [];
    const commits           = [];
    const checkpoints       = [];
    const checkpointProofs  = [];
    const priceStatements   = [];
    const trustAnchors      = [];
    const stationProofs     = [];

    const commitsById       = new Map();
    const checkpointsById   = new Map();

    const addCommit = (file, pointer, commit) => {
        const epoch = commit.epoch ?? 1;
        commits.push({ id: `commit:${file}#${pointer}`, file, pointer, commitId: commit['@id'], roamingNetworkId: commit.roamingNetworkId, epoch, revision: commit.revision,
                       hashAlgorithm: commit['@id'].length === 128 ? 'sha512' : commit['@id'].length === 96 ? 'sha384' : 'sha256',
                       eTags: commit.eTags.map((eTag, index) => etagText(eTag, `${file}#${pointer}/eTags/${index}`)) });
        commitsById.set(commit['@id'], commit);
    };

    const addCheckpoint = (file, pointer, checkpoint) => {
        if (checkpointsById.has(checkpoint['@id']))
            return;
        checkpoints.push({ id: `checkpoint:${file}#${pointer}`, file, pointer, checkpointId: checkpoint['@id'], roamingNetworkId: checkpoint.roamingNetworkId,
                           epoch: checkpoint.epoch ?? 1, sequence: checkpoint.sequence, revision: checkpoint.revision, commitId: checkpoint.commitId, final: checkpoint.final === true });
        checkpointsById.set(checkpoint['@id'], { file, pointer });
    };

    /** A version: a roaming network with its commit; the ETags its commit names, which those it lists must equal. */
    const addVersion = (file, pointer, network, commit) => {
        const listed = network.eTags?.map((eTag, index) => etagText(eTag, `${file}#${pointer}/eTags/${index}`));
        const named  = commit?.eTags.map((eTag, index) => etagText(eTag, `${file}: the commit's eTags/${index}`));
        if (listed !== undefined && named !== undefined && listed.join() !== named.join())
            fail(`${file}#${pointer}: the ETags the roaming network lists are not those of its commit`);
        versions.push({ id: `version:${file}#${pointer}`, file, pointer, roamingNetworkId: network['@id'],
                        ...(commit === undefined ? {} : { commitId: commit['@id'], epoch: commit.epoch ?? 1, revision: commit.revision }),
                        eTags: named ?? listed });
    };

    for (const file of files) {

        if (file.endsWith('.txt') && file.includes('trustAnchor')) {
            const text    = readRun(file).trim();
            const decoded = trustAnchorOfQRCode(text);
            trustAnchors.push({ id: `trustAnchor:${file}`, file, roamingNetworkId: decoded['@id'], urls: decoded.urls, keys: decoded.keys, minConsensus: decoded.minConsensus ?? 1, json: canonical(parseRaw(JSON.stringify(decoded))) });
            continue;
        }

        if (!file.endsWith('.json'))
            continue;

        const json = jsonRun(file);
        const name = file.split('/').pop();

        // Snapshots, the genesis and archive segments: a version with its commit, maybe a checkpoint.
        if (json.roamingNetwork !== undefined && json.commit !== undefined && json.hashAlgorithm === undefined) {
            addVersion(file, '/roamingNetwork', json.roamingNetwork, json.commit);
            addCommit (file, '/commit', json.commit);
            if (json.checkpoint !== undefined)
                addCheckpoint(file, '/checkpoint', json.checkpoint);
        }

        if (json.base !== undefined && json.info !== undefined) {
            addVersion(file, '/base/roamingNetwork', json.base.roamingNetwork, json.base.commit);
            addCommit (file, '/base/commit', json.base.commit);
            json.commits.forEach((commit, index) => addCommit(file, `/commits/${index}`, commit));
        }

        if (name === 'QA.json')
            addVersion(file, '', json, undefined);

        if (name.startsWith('QA-commit') || name.includes('commits-since') || name.includes('commits-to-head')) {
            if (Array.isArray(json)) json.forEach((commit, index) => addCommit(file, `/${index}`, commit));
            else                     addCommit(file, '', json);
        }

        if (/^QA-(epoch-2-)?checkpoint-\d+\.json$/.test(name))
            addCheckpoint(file, '', json);

        // The evidence of a charging session the app gets; that of an EV Taler session (example A16) gives its station
        // proof and no checkpoints.
        if (name.startsWith('evidence-') && !name.endsWith('-evTaler.json'))
            json.checkpoints.forEach((checkpoint, index) => addCheckpoint(file, `/checkpoints/${index}`, checkpoint));

    }

    // Checkpoint proofs (10.4), each against the checkpoint it names.
    for (const file of files.filter(file => /proof-revision-\d+(-archived)?\.json$/.test(file))) {
        const proof = jsonRun(file);
        const at    = checkpointsById.get(proof.checkpointId) ?? fail(`${file}: no checkpoint ${proof.checkpointId} in the run`);
        checkpointProofs.push({ id: `checkpointProof:${file}`, file, pointer: '', checkpoint: at, checkpointId: proof.checkpointId, commitId: proof.leaf.commitId, revision: proof.leaf.revision, index: proof['@index'], size: proof['@size'] });
    }
    {
        const file  = 'driver/evidence-DE_GEF_E1_1.json';
        const proof = jsonRun(file).commitProof;
        checkpointProofs.push({ id: `checkpointProof:${file}#/commitProof`, file, pointer: '/commitProof', checkpoint: checkpointsById.get(proof.checkpointId) ?? fail(`${file}: no checkpoint of its commit proof`),
                                checkpointId: proof.checkpointId, commitId: proof.leaf.commitId, revision: proof.leaf.revision, index: proof['@index'], size: proof['@size'] });
    }

    // Price statements (12): their digests, re-derived here, anchored on the `previous` of every next statement.
    const statementFiles = files.filter(file => /priceStatements(-DE_GEF_E1_1)?\.json$/.test(file) || file.endsWith('malleated-twin.json') || file.startsWith('driver/evidence-'));
    const byDigest       = new Map();

    for (const file of statementFiles) {
        const raw  = rawRun(file);
        const list = Array.isArray(raw) ? raw.map((statement, index) => [ `/${index}`, statement ])
                   : raw.priceStatements !== undefined ? raw.priceStatements.map((statement, index) => [ `/priceStatements/${index}`, statement ])
                   : [ [ '', raw ] ];
        for (const [ pointer, statement ] of list) {
            // The signature input (12.1): the statement with its @context, "value" left out.
            const { value: _value, ...signed } = statement;
            const withContext = { '@context': 'https://open.charging.cloud/contexts/wwcp/roamingNetwork/priceStatement/v1', ...signed };
            const digest      = sha256(utf8(canonical(withContext)));
            byDigest.set(digest, true);
            priceStatements.push({ id: `priceStatement:${file}#${pointer}`, file, pointer, roamingNetworkId: statement.roamingNetworkId, entityType: statement.entityType, entityId: statement.entityId,
                                   sequence: Number(statement.sequence[RAW]), algorithm: statement.algorithm, keyId: statement.keyId, digest,
                                   ...(statement.previous === undefined ? {} : { previous: statement.previous }) });
        }
    }

    for (const statement of priceStatements.filter(statement => statement.previous !== undefined))
        if (!byDigest.has(statement.previous))
            fail(`anchor: the previous ${statement.previous} of ${statement.id} is the digest of no price statement of the run`);

    // Station proofs (8.4): the root they lead to, and that they verify against the trust anchor of their epoch at AT.
    const anchorOfEpoch = (epoch) => epoch === 1 ? 'published/QA-trustAnchor.txt' : 'published/QA-trustAnchor-mldsa.txt';
    for (const file of files.filter(file => file.endsWith('-proof.json') || /proofs\/QA-proof-(station|evse)-/.test(file))) {
        const proof    = jsonRun(file);
        const commit   = commitsById.get(proof.commitId) ?? fail(`${file}: the commit ${proof.commitId} of the proof is not in the run`);
        const tree     = commit.eTags.find(eTag => eTag[0] === 'effectiveTree' && eTag[1] === proof.hashAlgorithm) ?? fail(`${file}: the commit names no tree of ${proof.hashAlgorithm}`);
        const complete = [];
        const walkProof = (node) => { for (const [ key, value ] of Object.entries(node)) {
            if (key === 'chargingStations' && value['@leaves'] !== undefined) for (const leaf of value['@leaves']) if (Array.isArray(leaf['@entity'].EVSEs)) complete.push({ chargingStationId: leaf['@entity']['@id'], evseIds: leaf['@entity'].EVSEs.map(evse => evse['@id']) });
            if (value !== null && typeof value === 'object') walkProof(value); } };
        walkProof(proof.roamingNetwork);
        stationProofs.push({ id: `stationProof:${file}`, file, pointer: '', trustAnchor: anchorOfEpoch(commit.epoch ?? 1), at: AT, commitId: proof.commitId, revision: proof.revision,
                             hashAlgorithm: proof.hashAlgorithm, root: etagText(tree, file), chargingStations: complete, expected: 'accepted' });
    }
    {
        const file     = 'driver/evidence-DE_GEF_E1_1.json';
        const evidence = jsonRun(file);
        const proof    = evidence.chargingStationProof;
        const commit   = commitsById.get(proof.commitId) ?? fail(`${file}: the commit of its proof is not in the run`);
        stationProofs.push({ id: `stationProof:${file}#/chargingStationProof`, file, pointer: '/chargingStationProof', trustAnchor: anchorOfEpoch(commit.epoch ?? 1), at: evidence.chargingStarted,
                             commitId: proof.commitId, revision: proof.revision, hashAlgorithm: proof.hashAlgorithm,
                             root: etagText(commit.eTags.find(eTag => eTag[0] === 'effectiveTree' && eTag[1] === proof.hashAlgorithm), file), chargingStations: [ { chargingStationId: null, evseIds: [ evidence.EVSEId ] } ], expected: 'accepted' });
    }

    // The whole history, commit by commit (examples A4 to A13): epoch 1 from its genesis with every checkpoint, the
    // genesis of epoch 2 every server makes from the final checkpoint, epoch 2 up to the head QA.json is.
    const epoch1 = [ 'published/QA-commits-since-genesis.json', 'published/QA-commits-since-checkpoint-2.json', 'published/QA-commits-since-checkpoint-4.json', 'published/QA-commits-since-checkpoint-5.json' ];
    // The head of epoch 2: the last commit MakeProofs gave, revision 11 since example A15 - QA.json and QA-commit.json are
    // the head examples A13 and A14 left, revision 8, one of the commits before it.
    const toHead = jsonRun('proofs/QA-epoch-2-commits-to-head.json');
    const head   = toHead.at(-1);
    const shown  = jsonRun('published/QA-commit.json');
    if (!toHead.some(commit => commit['@id'] === shown['@id'] && commit.revision === shown.revision))
        fail('proofs/QA-epoch-2-commits-to-head.json: QA-commit.json is none of its commits');
    const replays = [ {
        id:           'replay-QA-both-epochs',
        description:  'The history of QA from its genesis: every commit of epoch 1 with its change set applied and its owners checked, the checkpoints 0 to 6 (6 the final one), the genesis of epoch 2, and every commit of epoch 2 with its checkpoint 0, up to the head.',
        // What the replay checks is the content: change sets, the signatures of their owners, ETags, identifications,
        // checkpoint lines, epochs. Who may sign commits and checkpoints is a matter of trust, the verifier's (examples
        // A6 and A11); the signatures of commits and checkpoints are taken unchecked.
        commitAndCheckpointSignatures: 'unchecked',
        steps: [
            { op: 'fromSnapshot',    file: 'published/QA-genesis.json' },
            ...epoch1.map(file => ({ op: 'append', file })),
            ...[ 0, 1, 2, 3, 4, 5, 6 ].map(sequence => ({ op: 'takeCheckpoint', file: `published/QA-checkpoint-${sequence}.json` })),
            { op: 'expectHead',      epoch: 1, revision: 18, commitId: jsonRun('published/QA-checkpoint-6.json').commitId },
            { op: 'startNextEpoch',  genesisCommitId: jsonRun('published/QA-epoch-2-genesis.json').commit['@id'] },
            { op: 'append',          file: 'proofs/QA-epoch-2-commits-to-head.json' },
            { op: 'takeCheckpoint',  file: 'published/QA-epoch-2-checkpoint-0.json' },
            { op: 'expectHead',      epoch: 2, revision: head.revision, commitId: head['@id'], eTags: head.eTags.map((eTag, index) => etagText(eTag, `QA-epoch-2-commits-to-head.json/${toHead.length - 1}/eTags/${index}`)) },
        ],
    } ];

    // The key statements of OCC one after the other (8.6, Succession), against each trust anchor of the run: a trust
    // anchor from before the holders changed leads to the keys of today. Each is calculated here first.
    const keyStatementChains = [];
    {
        const file        = 'published/QA-keyStatements.json';
        const statements  = jsonRun(file).keyStatements;
        const control     = chainControlOf((identityKey, signature, input) => verifiesWith(signature.algorithm, identityKey.key, input, signature.value) === true);
        const holders     = (anchorFile) => { const map = decodeCbor(fromBase45(readRun(anchorFile).trim().slice('WWCP/TA-2:'.length)));
                                              return { trustedHolders: map.keys.map(key => Array.isArray(key) ? key.map(id => Buffer.from(id).toString('hex')) : [ Buffer.from(key).toString('hex') ]), minConsensus: map.minConsensus ?? 1 }; };
        const chainOf     = (id, description, anchorFile, expected) => {
            const { trustedHolders, minConsensus } = holders(anchorFile);
            let holderOf, error;
            try { holderOf = control(statements, trustedHolders, { minConsensus, at: AT }); }
            catch (thrown) { error = thrown.message; }
            if ((error === undefined) !== (expected === 'accepted'))
                fail(`history keyStatementChain ${id}: expected ${expected}, the control ${error === undefined ? 'takes it' : `refuses it: ${error}`}`);
            keyStatementChains.push({ id: `keyStatementChain:${id}`, description, basis: `${SPEC}, 8.6, Succession; WWCP_POI3 RoamingNetworkKeyStatement.TryVerifyChain`, expected,
                                      ...(error === undefined ? {} : { reason: error }), file, pointer: '', trustAnchor: anchorFile, at: AT,
                                      ...(holderOf === undefined ? {} : { holderOf }) });
        };
        if (statements.length !== 3)
            fail(`${file}: ${statements.length} key statements, not the three of AlphaOrg alone, BetaOrg joining and GammaOrg joining`);
        chainOf('revision0', 'The key statements of OCC, three, against the trust anchor of revision 0, AlphaOrg alone: it leads to the keys of the three holders of today.', 'published/QA-trustAnchor-revision0.txt', 'accepted');
        chainOf('revision1', 'Against the trust anchor of revision 1, AlphaOrg and BetaOrg, two of two: the first statement is passed over.',                                 'published/QA-trustAnchor-revision1.txt', 'accepted');
        chainOf('revision2', 'Against the trust anchor of revision 2, the three holders, two of three.',                                                                  'published/QA-trustAnchor-revision2.txt', 'accepted');
        chainOf('today',     'Against the trust anchor of the end of epoch 1, the three holders, two of three.',                                                          'published/QA-trustAnchor.txt',           'accepted');
        chainOf('epoch2',    'Against the trust anchor of epoch 2, which names the ML-DSA identity keys of the three holders: none of the statements of epoch 1 names one of them.', 'published/QA-trustAnchor-mldsa.txt', 'refused');
    }

    for (const [ name, list ] of Object.entries({ versions, commits, checkpoints, checkpointProofs, priceStatements, trustAnchors, stationProofs, keyStatementChains }))
        ids(list, `history (${name})`);

    return vectorFile(
        `WWCP POI 3 (libs/WWCP_POI), as its C# examples A1 to A16 published it in one run: test-vectors/runs/${RUN}`,
        'What a roaming network, its servers, its witnesses and a driver\'s app published, public data only, frozen as the reference implementation wrote it. Each entry names a document of the run (file and JSON pointer) and what an implementation must calculate of it, or that it must accept it.',
        { run: `runs/${RUN}`, at: AT, versions, commits, checkpoints, checkpointProofs, priceStatements, trustAnchors, stationProofs, keyStatementChains, replays });

}


export { historyVectors };
