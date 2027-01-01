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

import { CONTEXTS, fail } from './config.mjs';
import { verifiesWith } from './crypto.mjs';
import { canonical } from './encoding.mjs';
import { ownershipErrorOf } from './ownership-control.mjs';
import { attestationSignatureInput, checkpointAsSigned, commitSignatureInput, roleSignatureInput } from './poi.mjs';


// =====================================================================================================================
//  The control of a head selection (5.3, Conflicting tips and quorum-anchored head selection): which tip leads, of the
//  documents of its history alone, every signature verified with node:crypto
// =====================================================================================================================
//
// As IsCommitOperatorQuorumBacked of WWCP_POI3 counts it: a commit is backed by the quorum of the operator where
// minConsensus distinct holders vouch for it, by RNO commit signatures, RNO signatures of a checkpoint of it, or RNO
// root attestations of it valid at the time - each by a signing key the operator certified, that may sign for the party,
// valid when it signed (an attestation's also at the time), its signature verifying. A tip ranks by the highest revision
// of it and its ancestors so backed (none lowest), then in the canonical order of commits: the higher revision first,
// then the lower @id.

const time    = (text) => Date.parse(text);
const validAt = (key, t) => (key.notBefore === undefined || time(key.notBefore) <= t) && (key.notAfter === undefined || t <= time(key.notAfter));
const maySign = (key, usage) => (key.usages ?? []).length === 0 || key.usages.includes(usage);

/**
 * Commits or checkpoints as a history holds them: one given again is held once, with the signatures of both, one of each
 * key and role (5.4, 10.2). Given again with other signatures of its change set, it is none of these vectors.
 */
function heldOnce(id, given) {
    const held = new Map();
    for (const item of given) {
        const before = held.get(item['@id']);
        if (before !== undefined && canonical({ ...before, signatures: [] }) !== canonical({ ...item, signatures: [] }))
            fail(`control: ${id} gives '${item['@id']}' again otherwise than but for its signatures`);
        const signatures = before?.signatures ?? [];
        held.set(item['@id'], before === undefined ? item
                                                   : { ...before, signatures: [ ...signatures, ...(item.signatures ?? []).filter(signature => !signatures.some(other => other.keyId === signature.keyId && other.role === signature.role)) ] });
    }
    return [ ...held.values() ];
}

/** The result of a head selection vector: its head and its tips, ranked. `documents` are the texts of its history. */
export function headSelectionControl(vector, documents) {

    const genesis     = JSON.parse(documents[vector.root]);
    const commits     = heldOnce(vector.id, [ genesis.commit, ...vector.commits.map(name => JSON.parse(documents[name])) ]);
    const checkpoints = heldOnce(vector.id, (vector.checkpoints ?? []).map(name => JSON.parse(documents[name])));
    const attests     = vector.attestations === undefined ? [] : JSON.parse(documents[vector.attestations]);
    const at          = time(vector.at);

    // The operator of every version is the one of the genesis: none of these commits changes it.
    for (const commit of commits)
        if ((commit.changeSet?.changes ?? []).some(change => change.entityType === 'RoamingNetworkOperator'))
            fail(`control: a commit of ${vector.id} changes the operator, whose keys the control takes of the genesis`);

    const operator = genesis.roamingNetwork.operator;
    const keys     = (operator.signingKeyCertificates ?? []).length > 0 ? operator.signingKeyCertificates.map(certificate => certificate.signingKey) : (operator.signingKeys ?? []);
    const quorum   = operator.minConsensus ?? 1;

    const byId = new Map(commits.map(commit => [ commit['@id'], commit ]));

    const holderOf = (signature, signedAt, alsoAt) => {
        const key = keys.find(candidate => candidate['@id'] === signature.keyId);
        if (key === undefined || !maySign(key, 'party') || !validAt(key, time(signedAt)) || (alsoAt !== undefined && !validAt(key, alsoAt)))
            return undefined;
        return key;
    };

    // Whether a commit signature counts for the signatures of the change set it covers, as CoveredError of WWCP_POI3 asks
    // it (5.4): one naming none (commitSignature/v1) covers every one; one naming them (v2) only of the commit of a change
    // set, neither a genesis nor a merge, and only ones the commit holds. Naming every one it holds, in any order, it
    // counts. Naming some of them, they must suffice for the change set by the keys of the version it applies to: where
    // that version is not held, the root of a history started from a snapshot, it does not count; where it is, by
    // TryCheckOwnership (ownershipErrorOf), of the genesis alone, whose content the documents hold. Where they do not
    // suffice, the commit is refused as it is taken (CoveredError), before any head is selected: no head selection holds
    // it, and the control refuses one that does.
    const coversChangeSet = (commit, signature) => {
        const named = signature.changeSetSignatures;
        if (named === undefined)
            return true;
        if (commit.changeSet === undefined || (commit.parentIds ?? []).length !== 1)
            return false;
        const held = (commit.changeSet.signatures ?? []).map(held => held.keyId);
        if (named.some(keyId => !held.includes(keyId)))
            return false;
        if (named.length === held.length && held.every(keyId => named.includes(keyId)))
            return true;
        if (!byId.has(commit.parentIds[0]))
            return false;
        if (commit.parentIds[0] !== genesis.commit['@id'])
            fail(`control: a signature of the commit '${commit['@id']}' names some of the signatures of its change set, whether they suffice for a version other than the genesis the control of a head selection does not calculate`);
        const covered = named.map(keyId => commit.changeSet.signatures.find(held => held.keyId === keyId));
        const error   = ownershipErrorOf(genesis.roamingNetwork, { ...commit.changeSet, signatures: covered });
        if (error !== undefined)
            fail(`control: a signature of the commit '${commit['@id']}' covers signatures of its change set that do not suffice, which refuses the commit as it is taken: ${error}`);
        return true;
    };

    const backed = (commit) => {

        const holders = new Set();
        const count   = (key, input, signature) => {
            if (key !== undefined && verifiesWith(signature.algorithm, key.key, input, signature.value) === true)
                holders.add(key.holder ?? '');
            return holders.size >= quorum;
        };

        for (const signature of commit.signatures ?? [])
            if (signature.role === 'roamingNetworkOperator' &&
                coversChangeSet(commit, signature) &&
                count(holderOf(signature, signature.signedAt), commitSignatureInput(signature, commit), signature))
                return true;

        for (const checkpoint of checkpoints.filter(checkpoint => checkpoint.commitId === commit['@id']))
            for (const signature of checkpoint.signatures ?? [])
                if (signature.role === 'roamingNetworkOperator' &&
                    count(holderOf(signature, signature.signedAt), roleSignatureInput(CONTEXTS.checkpointSignature, signature, 'checkpoint', checkpointAsSigned(checkpoint)), signature))
                    return true;

        for (const attestation of attests)
            if (attestation.commitId === commit['@id'] && attestation.subject === undefined && attestation.role === 'roamingNetworkOperator' &&
                time(attestation.signedAt) <= at && at <= time(attestation.validUntil) &&
                commit.eTags.some(eTag => eTag[0] === 'effectiveTree' && canonical(eTag) === canonical(attestation.eTag)) &&
                count(holderOf(attestation, attestation.signedAt, at), attestationSignatureInput(attestation), attestation))
                return true;

        return false;

    };

    const ancestors = (id) => {
        const seen = new Set();
        for (const queue = [ id ]; queue.length > 0;) {
            const next = queue.pop();
            if (seen.has(next) || !byId.has(next))
                continue;
            seen.add(next);
            queue.push(...(byId.get(next).parentIds ?? []));
        }
        return [ ...seen ].map(ancestor => byId.get(ancestor));
    };
    const canonicalOrder = (a, b) => b.revision - a.revision || (a['@id'] < b['@id'] ? -1 : a['@id'] > b['@id'] ? 1 : 0);

    const anchoredRevisionOf = (id) => ancestors(id).sort(canonicalOrder).find(backed)?.revision ?? null;

    const parents = new Set(commits.flatMap(commit => commit.parentIds ?? []));
    const tips    = commits.filter(commit => !parents.has(commit['@id']))
                           .map(commit => ({ commit, anchored: anchoredRevisionOf(commit['@id']) }))
                           .sort((a, b) => (b.anchored ?? -1) - (a.anchored ?? -1) || canonicalOrder(a.commit, b.commit))
                           .map(({ commit, anchored }) => ({ commitId: commit['@id'], revision: commit.revision, quorumAnchoredRevision: anchored }));

    return {
        headCommitId:               tips[0].commitId,
        headRevision:               tips[0].revision,
        headQuorumAnchoredRevision: tips[0].quorumAnchoredRevision,
        tips,
    };

}
